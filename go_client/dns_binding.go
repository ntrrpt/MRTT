// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// When a config has a DNS tunnel, every binding request goes through MDTT
// (mdtt/, based on MasterDnsVPN) in TCP mode: on whitelisted networks the VPS
// is never reachable over HTTPS directly. The server side
// forwards that one stream to its own binding endpoint, so the DNS tunnel only
// ever carries the pinned HTTPS exchange for TURN credentials, never traffic.

var dnsDomainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

type dnsTunnel struct {
	domain    string
	key       string
	binary    string
	resolvers []string
	upstreams []dnsUpstream

	mu        sync.Mutex
	endpoint  string
	childDone <-chan struct{}
	kill      func()
	failures  int
	retryAt   time.Time
	announced string
}

// mdttStallFailures — сколько запросов подряд через живой MDTT могут не
// получить ответа, прежде чем клиент MDTT перезапускается. Процесс может
// остаться жив с мёртвой DNS-сессией (смена сети, перезапуск mdtt-server),
// и раньше все запросы уходили в него до перезапуска всего клиента.
const mdttStallFailures = 2

// running возвращает адрес уже поднятого MDTT, не запуская его и не ожидая
// идущего запуска; "" — туннеля сейчас нет.
func (t *dnsTunnel) running() string {
	if !t.mu.TryLock() {
		return "" // идёт запуск: фоновый запрос подождёт следующего раза
	}
	defer t.mu.Unlock()
	if t.endpoint == "" {
		return ""
	}
	select {
	case <-t.childDone:
		return ""
	default:
		return t.endpoint
	}
}

// mdttStalled решает, пора ли перезапускать MDTT: таймаут запроса (45 с)
// сам по себе значит зависший туннель, прочие отказы — только подряд.
func mdttStalled(failures int, timeout bool) bool {
	return timeout || failures >= mdttStallFailures
}

// noteResult учитывает исход запроса через туннель endpoint.
func (t *dnsTunnel) noteResult(endpoint string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.endpoint != endpoint {
		return // туннель уже перезапущен
	}
	if err == nil {
		t.failures = 0
		return
	}
	var netErr net.Error
	timeout := errors.As(err, &netErr) && netErr.Timeout()
	if t.failures++; mdttStalled(t.failures, timeout) && t.kill != nil {
		log.Printf("[MDTT] Туннель не отвечает (%d запроса подряд) — перезапускаю MDTT", t.failures)
		t.kill()
		t.kill = nil
		t.failures = 0
		// Следующий запрос сразу поднимает новый MDTT, а не получает адрес
		// убитого, пока его горутина ещё не закрыла done.
		t.endpoint = ""
		t.childDone = nil
	}
}

// loadDNSTunnel reads the tunnel from the binding environment; nil when the
// config has none.
func loadDNSTunnel(resolvers []string) (*dnsTunnel, error) {
	domain := strings.ToLower(strings.TrimSpace(os.Getenv("MRTT_BINDING_DNS_DOMAIN")))
	key := os.Getenv("MRTT_BINDING_DNS_KEY")
	os.Unsetenv("MRTT_BINDING_DNS_KEY")
	binary := os.Getenv("MRTT_DNS_TUNNEL_BIN")
	if domain == "" && key == "" {
		return nil, nil
	}
	if !dnsDomainPattern.MatchString(domain) || len(domain) > 120 || len(key) < 16 || len(key) > 128 {
		return nil, errors.New("неверные параметры MDTT в профиле")
	}
	if binary == "" {
		return nil, errors.New("профиль требует MDTT, но не указан путь к клиенту MRTT_DNS_TUNNEL_BIN")
	}
	// The app passes the resolvers chosen in Transport; otherwise the network's own.
	if chosen := os.Getenv("MRTT_DNS_TUNNEL_RESOLVERS"); chosen != "" {
		upstreams := parseCustomDNS(chosen)
		if len(upstreams) == 0 {
			return nil, errors.New("MDTT: неверные адреса DNS")
		}
		return &dnsTunnel{domain: domain, key: key, binary: binary, upstreams: upstreams}, nil
	}
	return &dnsTunnel{domain: domain, key: key, binary: binary, resolvers: dnsTunnelResolvers(resolvers)}, nil
}

// dnsTunnelResolvers: the network's own resolvers first (they are what a
// whitelisted operator lets through), then Yandex as a fallback.
func dnsTunnelResolvers(network []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, address := range append(network, "77.88.8.8", "77.88.8.1") {
		host := strings.TrimSpace(address)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); ip == nil || ip.IsLoopback() || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}

// follow reports a moved tunnel domain to the app, which stores it in the
// config; this session keeps the domain it started with (the server answers both).
func (t *dnsTunnel) follow(domain string) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	t.mu.Lock()
	defer t.mu.Unlock()
	if domain == "" || domain == t.domain || domain == t.announced || !dnsDomainPattern.MatchString(domain) || len(domain) > 120 {
		return
	}
	previous := t.announced
	if previous == "" {
		previous = t.domain
	}
	t.announced = domain
	fmt.Printf("MRTT_DNS_DOMAIN|%s|%s\n", previous, domain)
	log.Printf("[MDTT] Сервер сменил домен MDTT на %s: конфиг обновится", domain)
}

// start launches the tunnel once and returns the local HTTPS endpoint that
// reaches the binding server through DNS.
func (t *dnsTunnel) start(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.endpoint != "" {
		select {
		case <-t.childDone:
			t.endpoint = ""
			t.childDone = nil
		default:
			return t.endpoint, nil
		}
	}
	if time.Now().Before(t.retryAt) {
		return "", errors.New("MDTT: повторный запуск после ошибки ещё не готов")
	}
	defer func() {
		if t.endpoint == "" {
			t.retryAt = time.Now().Add(time.Second)
		}
	}()
	resolvers := t.resolvers
	stopDNS := func() {}
	if len(t.upstreams) > 0 {
		proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return "", fmt.Errorf("MDTT: локальный DNS: %w", err)
		}
		proxyCtx, cancel := context.WithCancel(context.Background())
		stopDNS = func() { cancel(); proxy.Close() }
		go serveMDTTDNS(proxyCtx, proxy, newDNSChain("MDTT", t.upstreams))
		resolvers = []string{proxy.LocalAddr().String()}
	}
	defer func() {
		if t.endpoint == "" {
			stopDNS()
		}
	}()
	if len(resolvers) == 0 {
		return "", errors.New("MDTT: нет DNS-серверов")
	}
	// The working directory is the app's private files dir; Android has no /tmp.
	dir, err := os.MkdirTemp(".", "mdtt-")
	if err != nil {
		return "", err
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	// The files hold the shared key only until the client has read them.
	defer os.RemoveAll(dir)
	config, _ := json.Marshal(map[string]any{
		"DOMAINS": []string{t.domain}, "DATA_ENCRYPTION_METHOD": 5, "ENCRYPTION_KEY": t.key,
		"PROTOCOL_TYPE": "TCP", "LISTEN_IP": "127.0.0.1", "LISTEN_PORT": 0,
		"LOCAL_DNS_ENABLED": false, "LOCAL_DNS_CACHE_PERSIST_TO_FILE": false,
		"AUTO_SAVE_RANKED_RESOLVERS": false, "SAVE_MTU_SERVERS_TO_FILE": false, "LOG_LEVEL": "WARN",
		// One short HTTPS exchange, not a long tunnel: skip the throughput probes
		// and retry the session setup quickly, so credentials arrive in seconds.
		"MTU_TEST_RETRIES": 1, "MTU_TEST_TIMEOUT": 1.5, "MICRO_BURST_TEST_ENABLED": false,
		"RECHECK_BURST_TEST_ENABLED": false, "SESSION_INIT_RETRY_BASE_SECONDS": 0.3,
		"SESSION_INIT_RETRY_STEP_SECONDS": 0.3, "SESSION_INIT_RETRY_MAX_SECONDS": 3.0,
	})
	configPath := filepath.Join(dir, "client.json")
	resolversPath := filepath.Join(dir, "resolvers.txt")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(resolversPath, []byte(strings.Join(resolvers, "\n")+"\n"), 0o600); err != nil {
		return "", err
	}
	cmd := exec.Command(t.binary, "-json", configPath, "-resolvers", resolversPath)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "MRTT_MDTT_READY=1")
	setChildDeathSignal(cmd)
	output, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("MDTT не запустился: %w", err)
	}
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stopDNS()
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if address, ok := strings.CutPrefix(line, "MRTT_MDTT_READY|"); ok {
				host, port, err := net.SplitHostPort(address)
				if err == nil && host == "127.0.0.1" && port != "0" {
					select {
					case ready <- address:
					default:
					}
				}
			} else if line != "" {
				log.Printf("[MDTT] %s", strings.ReplaceAll(line, "MasterDnsVPN Client", "MDTT Client"))
			}
		}
		_, _ = io.Copy(io.Discard, output)
		_ = cmd.Wait()
	}()

	startup := time.NewTimer(20 * time.Second)
	defer startup.Stop()
	select {
	case address := <-ready:
		select {
		case <-done:
			return "", errors.New("MDTT завершился во время запуска")
		default:
		}
		log.Printf("[MDTT] Туннель для выдачи TURN поднят через %s (%d DNS-серверов)", t.domain, len(t.resolvers)+len(t.upstreams))
		t.endpoint = "https://" + address + "/api/turn-binding"
		t.childDone = done
		t.failures = 0
		t.kill = func() { _ = cmd.Process.Kill() }
		return t.endpoint, nil
	case <-done:
		return "", errors.New("MDTT завершился до запуска локального сервера")
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return "", ctx.Err()
	case <-startup.C:
		_ = cmd.Process.Kill()
		return "", errors.New("MDTT не поднялся: проверьте домен MDTT и его NS-запись")
	}
}

func serveMDTTDNS(ctx context.Context, conn *net.UDPConn, chain *dnsChain) {
	buf := make([]byte, 65535)
	pending := make(chan struct{}, 64)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		select {
		case pending <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-pending }()
			request, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			reply, err := chain.resolve(request, query)
			if err == nil {
				_, _ = conn.WriteToUDPAddrPort(reply, from)
			}
		}()
	}
}
