package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/vmihailenco/msgpack/v5"
)

func TestMAXIgnoresIncompletePreferredTURN(t *testing.T) {
	var response map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"turn_server":{"username":"incomplete"},"iceServers":[{"urls":["turn:relay.example.test:3478"],"username":"user","credential":"password"}]}`), &response); err != nil {
		t.Fatal(err)
	}
	lease := parseCallsTURNParameters(response)
	if lease.Username != "user" || lease.Password != "password" || len(lease.URLs) != 1 {
		t.Fatal("expected usable TURN fallback")
	}
}

func TestMAXBindingUsesAssignedAccountAndRotatesEncryptedSession(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := openMAXAccountStore(dir, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	const conversation = "0e99a16f-d56b-403e-ad5e-a5387514bc58"
	for _, id := range []string{"assigned", "other"} {
		account := maxAccount{
			Transport: "web", Token: "token-" + id, DeviceID: "device-" + id,
			UserAgent: map[string]string{"deviceType": "WEB", "headerUserAgent": "MRTT test user agent"}, ConversationID: conversation,
		}
		body, _ := json.Marshal(account)
		if err := store.importAccount(id, bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}

	fakeMAX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/websocket" {
			if r.UserAgent() != maxDesktopAgent {
				t.Error("WebSocket must present the desktop web profile MAX accepts")
			}
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"web.max.ru"}})
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.CloseNow()
			// web.max.ru framing: 10-byte header + msgpack in binary messages.
			for _, opcode := range []uint16{6, 19, 158} {
				typ, frame, err := conn.Read(r.Context())
				if err != nil || typ != websocket.MessageBinary || len(frame) < 10 || frame[0] != 10 || frame[1] != 0 ||
					binary.BigEndian.Uint16(frame[4:6]) != opcode {
					t.Error("unexpected MAX web request")
					return
				}
				var request map[string]any
				if err := msgpack.Unmarshal(frame[10:], &request); err != nil {
					t.Error(err)
					return
				}
				var reply map[any]any
				switch opcode {
				case 6:
					agent, _ := request["userAgent"].(map[string]any)
					if request["deviceId"] != "device-assigned" || agent["deviceType"] != "WEB" || agent["appVersion"] != "26.12.1" {
						t.Error("INIT must carry the assigned device and the web profile")
					}
				case 19:
					if request["token"] != "token-assigned" {
						t.Error("wrong account")
					}
					// Real LOGIN replies are LZ4-compressed and carry integer-keyed maps.
					reply = map[any]any{"token": "token-rotated", "chats": map[any]any{int64(-71128136): "group"},
						"padding": strings.Repeat("x", 200)}
				case 158:
					reply = map[any]any{"token": "call-token"}
				}
				body, _ := msgpack.Marshal(reply)
				flag := byte(0)
				if opcode == 19 {
					packed := make([]byte, lz4.CompressBlockBound(len(body)))
					n, err := lz4.CompressBlock(body, packed, nil)
					if err != nil || n == 0 {
						t.Error("lz4", err)
						return
					}
					flag = byte((len(body) + n - 1) / n)
					body = packed[:n]
				}
				header := []byte{10, 1, frame[2], frame[3], frame[4], frame[5], flag, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
				if err := conn.Write(r.Context(), websocket.MessageBinary, append(header, body...)); err != nil {
					t.Error(err)
					return
				}
			}
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Referer() != maxWebOrigin+"/" || r.Header.Get("Sec-Fetch-Site") != "cross-site" {
			t.Error("Calls request is missing MAX web origin metadata")
		}
		switch r.Form.Get("method") {
		case "auth.anonymLogin":
			var data map[string]any
			if json.Unmarshal([]byte(r.Form.Get("session_data")), &data) != nil ||
				data["auth_token"] != "call-token" || data["device_id"] != "device-assigned" {
				t.Error("Calls exchange was not authorized by assigned MAX session")
			}
			io.WriteString(w, `{"session_key":"private-calls-session"}`)
		case "vchat.getConversationParams":
			if r.Form.Get("conversationId") != conversation || r.Form.Get("session_key") != "private-calls-session" {
				t.Error("wrong conversation or Calls account")
			}
			io.WriteString(w, `{"iceServers":[{"urls":"stun:ignored.test"},{"urls":["turn:relay.example.test:3478"],"username":"turn-user","credential":"turn-secret"}]}`)
		default:
			t.Error("unexpected Calls request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer fakeMAX.Close()

	provider := newAccountBindingProvider(store)
	provider.auth.webURL = "ws" + strings.TrimPrefix(fakeMAX.URL, "http") + "/websocket"
	provider.calls = fakeMAX.URL
	secret := bytes.Repeat([]byte{7}, 32)
	digest := sha256.Sum256(secret)
	registry := bindingRegistry{Grants: map[string]bindingGrant{
		hex.EncodeToString(digest[:]): {Provider: "max", Account: "assigned", Peer: "vpn.example.test:56000", ExpiresAt: time.Now().Add(time.Hour).Unix()},
	}}
	raw, _ := json.Marshal(registry)
	registryPath := filepath.Join(dir, "bindings.json")
	if err := os.WriteFile(registryPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/turn-binding",
		strings.NewReader(`{"provider":"max","peer":"vpn.example.test:56000","account":"other","call_slot":1}`))
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secret))
	res := httptest.NewRecorder()
	turnBindingHandler(registryPath, provider).ServeHTTP(res, req)
	var lease bindingLease
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &lease) != nil ||
		lease.Password != "turn-secret" || lease.MAXLeaseSlots != vkCallSlots || lease.VKCallSlots != 0 ||
		strings.Contains(res.Body.String(), "private-calls-session") || strings.Contains(res.Body.String(), "token-") {
		t.Fatalf("unexpected binding response status %d", res.Code)
	}
	assigned, err := store.load("assigned")
	other, otherErr := store.load("other")
	if err != nil || otherErr != nil || assigned.Token != "token-rotated" || other.Token != "token-other" {
		t.Fatal("account rotation did not update only the assigned account")
	}
	encrypted, err := os.ReadFile(filepath.Join(dir, "assigned.enc"))
	if err != nil || bytes.Contains(encrypted, []byte(assigned.Token)) {
		t.Fatal("account rotation stored plaintext")
	}
	if err := os.WriteFile(filepath.Join(dir, "other.enc"), encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.load("other"); err == nil {
		t.Fatal("encrypted record accepted under a different account ID")
	}
}

func TestMAXAppTransportAndLoginRefusal(t *testing.T) {
	for _, refused := range []bool{false, true} {
		client, server := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		transport := maxAuthTransport{dialApp: func(context.Context) (net.Conn, error) { return client, nil }}
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			done <- fakeMAXApp(server, refused)
		}()
		account := maxAccount{
			Transport: "app", Token: "original-app-token", DeviceID: "app-device",
			UserAgent: map[string]string{"deviceType": "ANDROID"},
		}
		token, err := transport.callToken(ctx, account, func(string) error { return nil })
		cancel()
		if fakeErr := <-done; fakeErr != nil {
			t.Fatal(fakeErr)
		}
		if refused && !errors.Is(err, errMAXLogin) || !refused && (err != nil || token != "app-call-token") {
			t.Fatalf("unexpected application exchange outcome: %v", err)
		}
	}
}

// The owner writing in MAX makes the provider push events into the binding
// session between a request and its reply; they must not break the exchange.
func TestMAXExchangeSkipsProviderPushes(t *testing.T) {
	client, server := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	transport := maxAuthTransport{dialApp: func(context.Context) (net.Conn, error) { return client, nil }}
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- fakeMAXAppWithPushes(server, false, 100)
	}()
	account := maxAccount{
		Transport: "app", Token: "original-app-token", DeviceID: "app-device",
		UserAgent: map[string]string{"deviceType": "ANDROID"},
	}
	token, err := transport.callToken(ctx, account, func(string) error { return nil })
	if fakeErr := <-done; fakeErr != nil {
		t.Fatal(fakeErr)
	}
	if err != nil || token != "app-call-token" {
		t.Fatalf("exchange broken by provider pushes: %q %v", token, err)
	}
}

func fakeMAXApp(conn net.Conn, refused bool) error {
	return fakeMAXAppWithPushes(conn, refused, 0)
}

func fakeMAXAppWithPushes(conn net.Conn, refused bool, pushes int) error {
	for _, opcode := range []uint16{6, 19, 8, 158} {
		var header [10]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(header[6:])
		if header[0] != 10 || header[1] != 0 || binary.BigEndian.Uint16(header[4:]) != opcode || n > 4096 {
			return errors.New("invalid request frame")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(conn, body); err != nil {
			return err
		}
		var request map[string]any
		if err := msgpack.Unmarshal(body, &request); err != nil {
			return err
		}
		if opcode == 6 && request["deviceId"] != "app-device" || opcode == 19 && request["token"] != "original-app-token" {
			return errors.New("wrong MAX app account")
		}
		header[1] = 1
		reply := map[string]string{}
		if opcode == 19 && refused {
			header[1] = 3
			reply["error"] = "login.cred"
		}
		if opcode == 158 {
			reply["token"] = "app-call-token"
		}
		body, _ = msgpack.Marshal(reply)
		binary.BigEndian.PutUint32(header[6:], uint32(len(body)))
		if opcode == 158 {
			enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
			if err != nil {
				return err
			}
			body = enc.EncodeAll(body, nil)
			enc.Close()
			binary.BigEndian.PutUint32(header[6:], uint32(len(body))|0xff000000)
		}
		for i := 0; i < pushes; i++ {
			// A new-message event (cmd 0, opcode 128) with an undecodable zstd body
			// and the same seq as the pending request.
			push := []byte{10, 0, header[2], header[3], 0, 128, 0xff, 0, 0, 4, 1, 2, 3, 4}
			if _, err := conn.Write(push); err != nil {
				return err
			}
		}
		if _, err := conn.Write(append(header[:], body...)); err != nil {
			return err
		}
		if header[1] == 3 {
			return nil
		}
	}
	return nil
}
