package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type turnBinding struct {
	provider    string
	endpoint    string
	grant       string
	peer        string
	callSession string
	client      *http.Client
	// dns, when the config has a DNS tunnel, carries every binding request:
	// on whitelisted networks the VPS is never reachable over HTTPS directly.
	dns *dnsTunnel

	requestSlot  chan struct{}
	leases       [maxVKCallSlots]bindingLeaseCache
	callSlots    atomic.Int32
	workers      bindingClientBudget
	allocateOnce sync.Once
	allocateTick <-chan time.Time
}

const maxVKCallSlots = 100 / workersPerGroup

type bindingLeaseCache struct {
	mu           sync.Mutex
	recent       Credentials
	reuseUntil   time.Time
	refreshUntil time.Time
	refreshErr   error
	busyUntil    time.Time
	busyErr      error
}

var activeTurnBinding *turnBinding
var errBindingBusy = errors.New("сервер привязки TURN временно занят")

func loadTurnBinding(peer string, networkDNS []string) (*turnBinding, error) {
	provider := os.Getenv("MRTT_BINDING_PROVIDER")
	endpoint := os.Getenv("MRTT_BINDING_URL")
	grant := os.Getenv("MRTT_BINDING_GRANT")
	os.Unsetenv("MRTT_BINDING_GRANT")
	if provider == "" && endpoint == "" && grant == "" {
		return nil, nil
	}
	parsed, err := url.Parse(endpoint)
	secret, decodeErr := base64.RawURLEncoding.Strict().DecodeString(grant)
	if (provider != "vk" && provider != "max") || err != nil ||
		parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Path != "/api/turn-binding" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		decodeErr != nil || len(secret) != 32 || peer == "" {
		return nil, errors.New("неверная конфигурация серверной привязки TURN")
	}
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if pin := os.Getenv("MRTT_BINDING_PIN"); pin != "" {
		digest, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(pin, "sha256/"))
		if !strings.HasPrefix(pin, "sha256/") || err != nil || len(digest) != sha256.Size {
			return nil, errors.New("неверный отпечаток сервера привязки")
		}
		// App-managed deployments pin the certificate DER; key pins are also supported.
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return errors.New("сервер не предъявил сертификат")
				}
				cert := state.PeerCertificates[0]
				now := time.Now()
				key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				certificate := sha256.Sum256(cert.Raw)
				matches := subtle.ConstantTimeCompare(digest, certificate[:]) | subtle.ConstantTimeCompare(digest, key[:])
				if now.Before(cert.NotBefore) || now.After(cert.NotAfter) || matches != 1 {
					return errors.New("сертификат сервера привязки не совпадает с профилем")
				}
				return nil
			},
		}
		client.Transport = transport
	}
	dns, err := loadDNSTunnel(networkDNS)
	if err != nil {
		return nil, err
	}
	if dns != nil {
		if os.Getenv("MRTT_BINDING_PIN") == "" {
			// Without the pinned certificate nothing proves the DNS path ends at our server.
			return nil, errors.New("для MDTT в профиле нет отпечатка сертификата сервера")
		}
		// MDTT reports ready only after its DNS session is up, so this covers
		// one HTTPS exchange: the server bounds the provider call to 25 s.
		// A stall past it restarts MDTT (noteResult) within the start window.
		client.Timeout = 45 * time.Second
	}
	var callSession string
	if provider == "vk" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
		callSession = base64.RawURLEncoding.EncodeToString(id[:])
	}
	return &turnBinding{provider: provider, endpoint: endpoint, grant: grant, peer: peer, callSession: callSession, client: client, dns: dns,
		requestSlot: make(chan struct{}, 1)}, nil
}

// warmUp raises the DNS tunnel ahead of time, so its setup is not counted as
// latency by whatever measures the first request.
func (b *turnBinding) warmUp(ctx context.Context) error {
	if b == nil || b.dns == nil {
		return nil
	}
	_, err := b.dns.start(ctx)
	return err
}

func (b *turnBinding) credentials(ctx context.Context) (string, string, []string, error) {
	return b.requestCredentials(ctx, false)
}

func (b *turnBinding) allocateGate(ctx context.Context) <-chan time.Time {
	b.allocateOnce.Do(func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		b.allocateTick = ticker.C
		go func() {
			<-ctx.Done()
			ticker.Stop()
		}()
	})
	return b.allocateTick
}

func (b *turnBinding) requestCredentials(ctx context.Context, fresh bool) (string, string, []string, error) {
	return b.requestCallCredentials(ctx, fresh, 0)
}

func (b *turnBinding) requestCallCredentials(ctx context.Context, fresh bool, slot int) (_ string, _ string, _ []string, requestErr error) {
	if slot < 0 || slot >= len(b.leases) {
		return "", "", nil, errors.New("неверный номер группы TURN")
	}
	if b.requestSlot != nil {
		select {
		case b.requestSlot <- struct{}{}:
			defer func() { <-b.requestSlot }()
		case <-ctx.Done():
			return "", "", nil, ctx.Err()
		}
	}
	if slot >= int(b.callSlots.Load()) {
		slot = 0
	}
	cache := &b.leases[slot]
	cache.mu.Lock()
	cacheNow := time.Now()
	if (!fresh && cacheNow.Before(cache.reuseUntil)) || (fresh && cacheNow.Before(cache.refreshUntil)) {
		cached, err := cache.recent, cache.refreshErr
		cache.mu.Unlock()
		if fresh && err != nil {
			return "", "", nil, err
		}
		return cached.User, cached.Pass, cloneStringSlice(cached.TurnURLs), nil
	}
	if cacheNow.Before(cache.busyUntil) {
		err := cache.busyErr
		cache.mu.Unlock()
		return "", "", nil, err
	}
	cache.mu.Unlock()
	defer func() {
		if requestErr == nil || ctx.Err() != nil {
			return
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if errors.Is(requestErr, errBindingBusy) {
			cache.busyUntil = time.Now().Add(3 * time.Second)
			cache.busyErr = requestErr
		}
		if fresh {
			cache.refreshUntil = time.Now().Add(15 * time.Second)
			cache.refreshErr = requestErr
		}
	}()
	report := b.workers.report(false)
	report.CallSlot = slot
	report.CallSession = b.callSession
	resp, err := b.request(ctx, report)
	if err != nil {
		var startErr *mdttStartError
		if errors.As(err, &startErr) {
			// Причина (MDTT не поднялся: домен/NS, DNS-серверы) видна в логе,
			// а не только общая фраза про TLS.
			return "", "", nil, fmt.Errorf("сервер не выдал TURN: туннель MDTT не поднялся (%v)", startErr.err)
		}
		if b.dns != nil {
			return "", "", nil, errors.New("сервер не выдал TURN через MDTT или не прошёл проверку TLS")
		}
		return "", "", nil, errors.New("сервер привязки TURN недоступен или не прошёл проверку TLS")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", "", nil, errors.New("на сервере к этому конфигу не привязан аккаунт " + strings.ToUpper(b.provider) +
			": выберите его в настройках конфига на экране сервера")
	case http.StatusConflict:
		if b.provider == "max" {
			return "", "", nil, errors.New("MAX отклонил сессию привязки: владелец сервера должен заново привязать аккаунт")
		}
		return "", "", nil, errors.New("сессия серверной привязки недоступна")
	case http.StatusBadGateway:
		if b.provider == "vk" {
			return "", "", nil, vkBindingRefusal(resp.Header.Get("MRTT-VK-Stage"))
		}
		if b.provider == "max" {
			switch resp.Header.Get("MRTT-MAX-Stage") {
			case "socket":
				return "", "", nil, errors.New("MAX: выход с VPS к WebSocket MAX недоступен")
			case "init":
				return "", "", nil, errors.New("MAX: не ответил на инициализацию сессии (INIT)")
			case "login":
				return "", "", nil, errors.New("MAX: не удалось восстановить сессию (LOGIN)")
			case "call-token":
				return "", "", nil, errors.New("MAX: не выдал токен звонка (158)")
			case "calls-login":
				return "", "", nil, errors.New("MAX: токен звонка получен, но вход в Calls не удался")
			case "authorization":
				return "", "", nil, errors.New("MAX: сервер не смог авторизовать сессию звонков")
			case "call":
				return "", "", nil, errors.New("MAX: сервер не смог создать звонок в привязанной группе")
			case "call-missing":
				return "", "", nil, errors.New("MAX: звонок недоступен, сервер не смог восстановить его")
			case "turn":
				return "", "", nil, errors.New("MAX: сервер не получил пригодные параметры TURN")
			}
		}
		return "", "", nil, errors.New("сервер привязки сейчас не выдаёт TURN-доступ (HTTP 502)")
	case http.StatusTooManyRequests:
		return "", "", nil, fmt.Errorf("%w (HTTP 429)", errBindingBusy)
	case http.StatusServiceUnavailable:
		return "", "", nil, fmt.Errorf("%w (HTTP 503)", errBindingBusy)
	default:
		return "", "", nil, fmt.Errorf("сервер привязки не выдал TURN-доступ (HTTP %d)", resp.StatusCode)
	}
	var result struct {
		Username      string   `json:"username"`
		Password      string   `json:"password"`
		URLs          []string `json:"urls"`
		ExpiresAt     int64    `json:"expires_at"`
		FairWorkers   int      `json:"fair_workers"`
		VKCallSlots   int32    `json:"vk_call_slots"`
		MAXLeaseSlots int32    `json:"max_lease_slots"`
		DNSDomain     string   `json:"dns_domain"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10+1))
	if err != nil || len(raw) > 16<<10 || json.Unmarshal(raw, &result) != nil {
		return "", "", nil, errors.New("неверный ответ сервера привязки TURN")
	}
	now := time.Now().Unix()
	urls := normalizeTurnURLs(result.URLs)
	if len(result.Username) == 0 || len(result.Username) > 512 || len(result.Password) == 0 ||
		len(result.Password) > 512 || len(urls) == 0 || len(urls) > 8 ||
		result.ExpiresAt <= now+10 || result.ExpiresAt > now+600 {
		return "", "", nil, errors.New("сервер выдал неполный или просроченный TURN-доступ")
	}
	if b.provider == "vk" {
		b.callSlots.Store(max(1, result.VKCallSlots))
	}
	if b.provider == "max" {
		b.callSlots.Store(max(1, result.MAXLeaseSlots))
		b.workers.apply(result.FairWorkers)
	}
	if b.dns != nil {
		b.dns.follow(result.DNSDomain)
	}
	// Each group reuses its own lease when supported by the server.
	cache.mu.Lock()
	cache.recent = Credentials{User: result.Username, Pass: result.Password, TurnURLs: cloneStringSlice(urls)}
	cacheNow = time.Now()
	expires := time.Unix(result.ExpiresAt, 0).Add(-10 * time.Second)
	cache.reuseUntil = expires
	if fresh {
		cache.refreshUntil = cacheNow.Add(15 * time.Second)
		cache.refreshErr = nil
	}
	if cache.refreshErr == nil && expires.Before(cache.refreshUntil) {
		cache.refreshUntil = expires
	}
	cache.mu.Unlock()
	return result.Username, result.Password, urls, nil
}

func (b *turnBinding) request(ctx context.Context, payload bindingWorkerRequest) (*http.Response, error) {
	endpoint := b.endpoint
	if b.dns != nil && payload.Only {
		// Отчёт о потоках (раз в 5 с, срок 10 с) только пользуется уже
		// поднятым MDTT: подъём занимает до 20 с, и фоновый отчёт обрывал бы
		// его по своему сроку, перезапуская MDTT по кругу. Поднимает туннель
		// запрос кредов.
		viaDNS := b.dns.running()
		if viaDNS == "" {
			return nil, errMDTTNotRunning
		}
		endpoint = viaDNS
	} else if b.dns != nil {
		viaDNS, err := b.dns.start(ctx)
		if err != nil {
			return nil, &mdttStartError{err}
		}
		endpoint = viaDNS
	}
	payload.Provider, payload.Peer = b.provider, b.peer
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.grant)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if b.dns != nil && ctx.Err() == nil {
		if err != nil {
			b.dns.noteResult(endpoint, err) // сетевой отказ: туннель под подозрением
		} else {
			// Заголовки ещё не значат, что туннель жив: тело (lease) могло
			// застрять. Исход учитывается, когда тело дочитано или оборвалось.
			resp.Body = &mdttBody{ReadCloser: resp.Body, note: func(err error) {
				if ctx.Err() == nil {
					b.dns.noteResult(endpoint, err)
				}
			}}
		}
	}
	return resp, err
}

// mdttBody сообщает исход чтения ответа через MDTT один раз: EOF — туннель
// жив, ошибка (таймаут клиента) — нет. Закрытие без чтения тела (ответ с
// кодом отказа) — ответ пришёл, туннель жив.
type mdttBody struct {
	io.ReadCloser
	note func(error)
	done bool
}

func (r *mdttBody) report(err error) {
	if !r.done {
		r.done = true
		r.note(err)
	}
}

func (r *mdttBody) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err == io.EOF {
		r.report(nil)
	} else if err != nil {
		r.report(err)
	}
	return n, err
}

func (r *mdttBody) Close() error {
	r.report(nil)
	return r.ReadCloser.Close()
}

var errMDTTNotRunning = errors.New("MDTT сейчас не поднят")

// mdttStartError — запрос не ушёл: не поднялся сам DNS-туннель.
type mdttStartError struct{ err error }

func (e *mdttStartError) Error() string { return "MDTT: " + e.err.Error() }
func (e *mdttStartError) Unwrap() error { return e.err }

func vkBindingRefusal(stage string) error {
	switch stage {
	case "session":
		return errors.New("VK: VPS не получил токен из сохранённой сессии VK")
	case "token-ip":
		return errors.New("VK: токен привязан к другому IP, требуется заново сохранить сессию VK на сервере")
	case "call-token":
		return errors.New("VK: VPS не получил токен звонка (messages.getCallToken)")
	case "calls-login":
		return errors.New("VK: VPS не смог войти в сервис звонков VK Calls")
	case "start-call":
		return errors.New("VK: VPS не смог создать звонок")
	case "call-missing":
		return errors.New("VK: звонок недоступен, сервер не смог его восстановить")
	case "turn":
		return errors.New("VK: сервер не получил пригодные параметры TURN звонка")
	case "save":
		return errors.New("VK: VPS не смог сохранить новый звонок")
	default:
		return errors.New("VK: серверная выдача TURN завершилась ошибкой (HTTP 502)")
	}
}
