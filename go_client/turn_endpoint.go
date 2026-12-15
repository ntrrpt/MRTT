package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/pion/turn/v5"
)

const (
	turnTransportUDP = "udp"
	turnTransportTCP = "tcp"

	defaultTURNPort = "3478"
	turnDialTimeout = 10 * time.Second
)

func normalizeTurnTransport(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), turnTransportTCP) {
		return turnTransportTCP
	}
	return turnTransportUDP
}

// Keep the advertised scheme and transport until a worker chooses its relay.
func normalizeTurnURLs(urls []string) []string {
	var addresses []string
	for _, entry := range urls {
		entry = strings.TrimSpace(entry)
		scheme, _, _ := strings.Cut(entry, ":")
		if entry != "" && !strings.EqualFold(scheme, "stun") && !strings.EqualFold(scheme, "stuns") {
			addresses = append(addresses, entry)
		}
	}
	return addresses
}

// splitHostPortDefault — net.SplitHostPort, но допускает адрес без порта.
func splitHostPortDefault(s, defPort string) (string, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", fmt.Errorf("пустой адрес")
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return "", "", fmt.Errorf("пустой хост в %q", s)
		}
		return host, port, nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if strings.ContainsAny(host, "[]") {
		return "", "", fmt.Errorf("некорректный адрес %q", s)
	}
	return host, defPort, nil
}

// parseTurnHosts разбирает список своих TURN-адресов из -turn
// ("1.2.3.4, 5.6.7.8:3478, [2001:db8::1]:443").
func parseTurnHosts(s string) []string {
	var hosts []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	}) {
		if part = strings.TrimSpace(part); part != "" {
			hosts = append(hosts, part)
		}
	}
	return hosts
}

// turnTarget — куда и как подключаться к TURN для одной сессии.
type turnTarget struct {
	Addr      string // host:port для dial и для turn.ClientConfig
	Transport string
	TLS       bool
	TLSName   string // optional override of the name checked against the certificate
}

// selectTurnTarget выбирает TURN-адрес для сессии idx: адреса VK по кругу.
// Свои адреса (tp.Hosts) заменяют хост VK, тоже по кругу между сессиями;
// порт из своего адреса важнее -port, а -port важнее порта VK.
func selectTurnTarget(tp *TurnParams, entries []string, idx int) (turnTarget, error) {
	if len(entries) == 0 {
		return turnTarget{}, fmt.Errorf("нет TURN URL в учетных данных")
	}
	if idx < 0 {
		idx = -idx
	}
	entry := entries[idx%len(entries)]
	address, query, _ := strings.Cut(entry, "?")
	scheme, endpoint, _ := strings.Cut(address, ":")
	secure := strings.EqualFold(scheme, "turns")
	if secure || strings.EqualFold(scheme, "turn") {
		address = endpoint
	}
	transport := normalizeTurnTransport(tp.Transport)
	defaultPort := defaultTURNPort
	if secure {
		transport = turnTransportTCP
		defaultPort = "5349"
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		return turnTarget{}, fmt.Errorf("неверные параметры TURN URL: %w", err)
	}
	switch requested := strings.ToLower(params.Get("transport")); requested {
	case "":
	case turnTransportTCP, turnTransportUDP:
		transport = requested
	default:
		return turnTarget{}, fmt.Errorf("неподдерживаемый транспорт TURN %q", requested)
	}
	if secure && transport != turnTransportTCP {
		return turnTarget{}, fmt.Errorf("эта сборка не поддерживает DTLS до TURN-сервера (turns: с transport=udp)")
	}
	host, port, err := splitHostPortDefault(address, defaultPort)
	if err != nil {
		return turnTarget{}, fmt.Errorf("разбор TURN URL: %w", err)
	}
	if tp.Port != "" {
		port = tp.Port
	}
	var tlsName string
	if len(tp.Hosts) > 0 {
		override := tp.Hosts[idx%len(tp.Hosts)]
		if name, address, ok := strings.Cut(override, "@"); ok {
			// A numeric dial address can still use the provider's DNS identity.
			if !secure || name == "" || strings.ContainsAny(name, ":/\\@[]") || strings.Contains(address, "@") {
				return turnTarget{}, fmt.Errorf("ожидается TLS-имя@адрес для TURN через TLS")
			}
			tlsName, override = name, address
		}
		h, p, err := splitHostPortDefault(override, "")
		if err != nil {
			return turnTarget{}, fmt.Errorf("свой TURN-адрес: %w", err)
		}
		host = h
		if p != "" {
			port = p
		}
	}
	return turnTarget{
		Addr:      net.JoinHostPort(host, port),
		Transport: transport,
		TLS:       secure,
		TLSName:   tlsName,
	}, nil
}

// connectedUDPConn — обёртка для connected UDP socket → PacketConn
type connectedUDPConn struct{ *net.UDPConn }

func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

// dialTURNConn открывает сокет до TURN-сервера и оборачивает его в
// net.PacketConn, которого ждёт turn.ClientConfig.Conn.
//
// TCP использует штатный turn.NewSTUNConn из pion/turn (см.
// examples/turn-client/tcp): он сам разбирает STUN/ChannelData framing поверх
// потока. Нужен на сетях (замечено на Ростелекоме), где UDP до TURN-relay
// душится, а TCP проходит — сравни github.com/anton48/vk-turn-proxy-ios,
// который к той же VK/OK TURN-инфре по умолчанию ходит через TCP.
// dialPreferIPv4 — для имени с A и AAAA сначала IPv4, затем IPv6. Обычный
// Dial сортирует адреса по RFC 6724 (IPv6 первым), а для UDP не проверяет
// достижимость: на сети с неработающим IPv6 все потоки уходили на AAAA и
// падали по таймауту Allocate при рабочем IPv4. Peer и RequestedAddressFamily
// тоже IPv4, так что IPv4 — ожидаемое семейство.
func dialPreferIPv4(ctx context.Context, network, addr string,
	dial func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return dial(ctx, network, addr)
	}
	c, err4 := dial(ctx, network+"4", addr)
	if err4 == nil || ctx.Err() != nil {
		return c, err4
	}
	c, err6 := dial(ctx, network+"6", addr)
	if err6 != nil {
		return nil, err4
	}
	return c, nil
}

func dialTURNConn(ctx context.Context, t turnTarget) (net.PacketConn, io.Closer, error) {
	d := net.Dialer{Timeout: turnDialTimeout}
	if t.Transport == turnTransportTCP {
		var c net.Conn
		var err error
		if t.TLS {
			tlsDialer := tls.Dialer{NetDialer: &d, Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.TLSName}}
			c, err = dialPreferIPv4(ctx, "tcp", t.Addr, tlsDialer.DialContext)
		} else {
			c, err = dialPreferIPv4(ctx, "tcp", t.Addr, d.DialContext)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("подключение TURN TCP: %w", err)
		}
		return turn.NewSTUNConn(c), c, nil
	}
	socket, err := dialPreferIPv4(ctx, "udp", t.Addr, d.DialContext)
	if err != nil {
		return nil, nil, fmt.Errorf("подключение TURN UDP: %w", err)
	}
	c := socket.(*net.UDPConn)
	_ = c.SetReadBuffer(socketBufSize)
	_ = c.SetWriteBuffer(socketBufSize)
	return &connectedUDPConn{c}, c, nil
}
