package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/vmihailenco/msgpack/v5"
)

const (
	maxWebOrigin  = "https://web.max.ru"
	maxWebSocket  = "wss://api.oneme.ru/websocket"
	maxAppAddress = "api.oneme.ru:443"
	maxFrameLimit = 4 << 20
	maxDecoded    = 8 << 20
	// maxPushFramesPerReply bounds the provider events skipped while waiting for one reply.
	maxPushFramesPerReply = 4096
)

const maxDesktopAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"

// The web client profile as web.max.ru sends it in INIT (opcode 6). The session is
// bound to deviceId only, so the phone WebView metadata is not needed here.
var maxWebAgent = map[string]any{
	"deviceType": "WEB", "pushDeviceType": "WEBPUSH", "locale": "ru", "deviceLocale": "ru",
	"osVersion": "Windows", "deviceName": "Chrome", "headerUserAgent": maxDesktopAgent, "isPwa": false,
	"appVersion": "26.12.1", "screen": "1080x1920 1.0x", "timezone": "Europe/Moscow",
}

var errMAXLogin = errors.New("MAX: session refused; reconnect the account")
var errMAXSocket = errors.New("MAX websocket unavailable")
var errMAXInit = errors.New("MAX INIT failed")
var errMAXSession = errors.New("MAX LOGIN failed")
var errMAXCallToken = errors.New("MAX call token missing")

type maxAuthTransport struct {
	webURL  string
	http    *http.Client
	dialApp func(context.Context) (net.Conn, error)
}

func dialMAXApp(ctx context.Context) (net.Conn, error) {
	dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12}}
	return dialer.DialContext(ctx, "tcp", maxAppAddress)
}

type maxWSMessage struct {
	Version int            `json:"ver"`
	Command int            `json:"cmd"`
	Seq     uint16         `json:"seq"`
	Opcode  uint16         `json:"opcode"`
	Payload map[string]any `json:"payload"`
}

// The provider binds the session to its original device; the account supplies
// the same device ID and client metadata on each exchange.
func (t maxAuthTransport) callToken(ctx context.Context, account maxAccount, rotate func(string) error) (string, error) {
	hello := map[string]any{"deviceId": account.DeviceID, "userAgent": account.UserAgent}
	if account.Transport == "web" {
		hello["userAgent"] = maxWebAgent
	}
	login := map[string]any{
		"token": account.Token, "interactive": true, "chatsCount": 0,
		"chatsSync": 0, "contactsSync": 0, "presenceSync": 0, "draftsSync": 0,
	}
	var exchange func(uint16, map[string]any) (map[string]any, error)
	switch account.Transport {
	case "web":
		options := &websocket.DialOptions{
			HTTPClient: t.http,
			HTTPHeader: http.Header{"Origin": []string{maxWebOrigin}},
		}
		options.HTTPHeader.Set("User-Agent", maxDesktopAgent)
		conn, _, err := websocket.Dial(ctx, t.webURL, options)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errMAXSocket, err)
		}
		defer conn.CloseNow()
		conn.SetReadLimit(maxDecoded)
		// web.max.ru now speaks the application framing (10-byte header + msgpack)
		// in binary WebSocket messages; JSON text frames are closed after INIT.
		hello["clientSessionId"] = time.Now().UnixMilli()
		session := &maxAppSession{conn: websocket.NetConn(ctx, conn, websocket.MessageBinary)}
		exchange = session.exchange
	case "app":
		conn, err := t.dialApp(ctx)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errMAXSocket, err)
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		if deadline, ok := ctx.Deadline(); ok {
			if err := conn.SetDeadline(deadline); err != nil {
				return "", err
			}
		}
		hello["clientSessionId"] = time.Now().UnixMilli()
		session := &maxAppSession{conn: conn}
		exchange = session.exchange
	default:
		return "", errors.New("MAX: unknown account transport")
	}
	if _, err := exchange(6, hello); err != nil {
		return "", fmt.Errorf("%w: %w", errMAXInit, err)
	}
	response, err := exchange(19, login)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errMAXSession, err)
	}
	tokenAttrs, _ := response["tokenAttrs"].(map[string]any)
	attrs, _ := tokenAttrs["LOGIN"].(map[string]any)
	next, _ := attrs["token"].(string)
	if next == "" {
		next, _ = response["token"].(string)
	}
	if next != "" && next != account.Token {
		if err := rotate(next); err != nil {
			return "", fmt.Errorf("MAX: save rotated account session: %w", err)
		}
	}
	if account.Transport == "app" {
		if _, err := exchange(8, map[string]any{}); err != nil {
			return "", fmt.Errorf("%w: %w", errMAXSession, err)
		}
	}
	response, err = exchange(158, map[string]any{})
	if err != nil {
		return "", fmt.Errorf("%w: %w", errMAXCallToken, err)
	}
	token, _ := response["token"].(string)
	if len(token) == 0 || len(token) > 8192 || token == account.Token || token == next {
		return "", errMAXCallToken
	}
	return token, nil
}

type maxAppSession struct {
	conn net.Conn
	seq  uint16
}

func (s *maxAppSession) exchange(op uint16, request map[string]any) (map[string]any, error) {
	body, err := msgpack.Marshal(request)
	if err != nil {
		return nil, err
	}
	s.seq++
	frame := make([]byte, 10, 10+len(body))
	frame[0] = 10
	binary.BigEndian.PutUint16(frame[2:4], s.seq)
	binary.BigEndian.PutUint16(frame[4:6], op)
	binary.BigEndian.PutUint32(frame[6:10], uint32(len(body)))
	frame = append(frame, body...)
	if _, err := io.Copy(s.conn, bytes.NewReader(frame)); err != nil {
		return nil, err
	}
	// While the account is in use MAX pushes its events (new messages, typing,
	// read marks, presence) into this session between our request and its
	// reply. 32 frames ran out when the owner was writing in MAX, and the
	// exchange failed as if the session was gone. The conn carries the
	// lease deadline, so the bound only guards against an endless stream.
	for i := 0; i < maxPushFramesPerReply; i++ {
		var header [10]byte
		if _, err := io.ReadFull(s.conn, header[:]); err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint32(header[6:10]) & 0xFFFFFF
		if header[0] != 10 || length > maxFrameLimit {
			return nil, errors.New("MAX: invalid application frame")
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(s.conn, body); err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(header[4:6]) != op || binary.BigEndian.Uint16(header[2:4]) != s.seq {
			continue
		}
		switch header[1] {
		case 1:
			return decodeMAXAppBody(header[6], body)
		case 3:
			// Only a refused session (login.*) asks the owner to rebind; other refusals name the step.
			refusal, err := decodeMAXAppBody(header[6], body)
			if err != nil {
				return nil, fmt.Errorf("MAX refused opcode %d: invalid response: %w", op, err)
			}
			name, _ := refusal["error"].(string)
			if strings.HasPrefix(name, "login.") {
				return nil, errMAXLogin
			}
			return nil, fmt.Errorf("MAX refused opcode %d", op)
		}
	}
	return nil, errors.New("MAX: expected application response did not arrive")
}

func decodeMAXAppBody(flag byte, data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return map[string]any{}, nil
	}
	switch flag {
	case 0:
	case 0xff:
		decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecoded))
		if err != nil {
			return nil, err
		}
		defer decoder.Close()
		data, err = decoder.DecodeAll(data, nil)
		if err != nil {
			return nil, err
		}
	default:
		// The flag is the compression ratio; the body is a raw LZ4 block (as web.max.ru decodes it).
		output := make([]byte, maxDecoded)
		n, err := lz4.UncompressBlock(data, output)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("MAX: cannot decode LZ4 response: %v", err)
		}
		data = output[:n]
	}
	return unmarshalMAX(data)
}

// maxBigInt carries msgpack extension 1, which MAX uses for 64-bit numbers (JS bigint).
type maxBigInt string

func init() {
	msgpack.RegisterExtDecoder(1, maxBigInt(""), func(d *msgpack.Decoder, v reflect.Value, n int) error {
		raw := make([]byte, n)
		if err := d.ReadFull(raw); err != nil {
			return err
		}
		var inner any
		if err := msgpack.Unmarshal(raw, &inner); err != nil {
			return err
		}
		v.SetString(fmt.Sprint(inner))
		return nil
	})
}

func unmarshalMAX(data []byte) (map[string]any, error) {
	// MAX maps can have integer keys (chat IDs), so decode keys of any type.
	decoder := msgpack.NewDecoder(bytes.NewReader(data))
	decoder.SetMapDecoder(func(d *msgpack.Decoder) (any, error) { return d.DecodeUntypedMap() })
	decoded, err := decoder.DecodeInterface()
	if err != nil {
		return nil, fmt.Errorf("MAX: invalid response body: %v", err)
	}
	if decoded == nil {
		return map[string]any{}, nil
	}
	payload, ok := normalizeMAX(decoded).(map[string]any)
	if !ok {
		return nil, errors.New("MAX: response body is not an object")
	}
	return payload, nil
}

// normalizeMAX turns maps with numeric keys into string-keyed maps, so nested
// fields such as tokenAttrs.LOGIN.token read the same way at every level.
func normalizeMAX(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			v[key] = normalizeMAX(item)
		}
		return v
	case map[any]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[fmt.Sprint(key)] = normalizeMAX(item)
		}
		return out
	case []any:
		for i, item := range v {
			v[i] = normalizeMAX(item)
		}
		return v
	case maxBigInt:
		return string(v)
	}
	return value
}
