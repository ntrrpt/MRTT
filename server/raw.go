package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ==================== Raw-IP роутер (без WireGuard) ====================
//
// Полностью параллельный WG-пути транспорт: клиент шлёт/получает сырые IP-
// пакеты прямо через RTP-obfs/TURN (см. -listen-raw), без WireGuard-протокола
// и без loopback-UDP-хопа в userspace WG. Аплинк — просто Write в TUN, ядро
// само маршрутизирует/NAT'ит дальше; даунлинк — один общий ридер TUN,
// раздающий пакеты по dst IP в нужную клиентскую сессию.

// downlinkChunkSizeFor — сколько подряд downlink-пакетов такого размера
// уходят через один и тот же воркер/TURN-relay, прежде чем переключиться на
// следующий. Как и в клиентском dispatcher.go (chunkSizeFor): без этого
// пакеты одного TCP-потока летят вперемешку через relay с разным latency →
// reorder на клиенте → cwnd collapse. Размер зависит от размера пакета по
// той же логике, что и на клиенте — крупные пакеты группируем покрупнее,
// мелкие (вероятно ACK встречного аплоада) переключаем/размазываем быстрее.
// Аплинк размазывается по воркерам естественно (каждый воркер пишет в общий
// TUN сам по себе), а вот даунлинк — один читатель (downlinkLoop), поэтому
// распределение по воркерам нужно делать явно.
const downlinkMaxDwellMS = 15

// downlinkChunkSizeFor зеркалит chunkSizeFor из go_client/dispatcher.go —
// это отдельный Go-модуль (собственный go.mod), общий код не переиспользуется,
// но пороги должны совпадать с клиентскими для симметричного поведения.
func downlinkChunkSizeFor(pktSize int) int {
	switch {
	case pktSize > 1100:
		return 64
	case pktSize >= 701:
		return 24
	case pktSize >= 301:
		return 8
	case pktSize >= 101:
		return 3
	default:
		return 1
	}
}

// downlinkWorkerBuf — глубина канала пакетов, ожидающих отправки через один
// relay-воркер. Тот же порядок величины, что клиентский returnChBuf (BDP при
// ~70-80 Мбит/с и RTT 50-60мс), с запасом на то, что здесь общий downlinkLoop
// раздаёт пакеты быстрее, чем один relay успевает их вытолкнуть в сеть.
const downlinkWorkerBuf = 256

// downlinkWorker — per-conn writer: раньше downlinkLoop писал в conn.Write
// синхронно сам, из единственного потока на весь сервер — если один relay
// подтормаживал, вставал весь downlink всех клиентов сразу. Теперь
// downlinkLoop только раскладывает пакеты по каналам (быстро, неблокирующе),
// а фактическую запись в каждый conn делает своя горутина — так запись в N
// relay идёт параллельно, и медленный конкретный relay не блокирует остальные.
type downlinkWorker struct {
	conn     net.Conn
	deviceID string
	sendCh   chan []byte
	done     chan struct{}
	mu       sync.Mutex
	closed   bool
	lastRx   atomic.Int64 // unix ms последнего пакета от клиента (данные или keepalive)
}

// downlinkStaleAfter — сколько поток может молчать, прежде чем downlink
// перестанет на него идти, пока у клиента есть потоки посвежее. Клиент шлёт
// keepalive раз в 5 с (экран выключен — раз в 20 с). Поток, умерший без
// DISCONNECT_RAW (сон телефона, смена сети, пропал relay), раньше получал свою
// долю downlink до idleTimeout (90 с): после пробуждения клиент поднимал
// новые потоки, а половина входящего трафика ещё полторы минуты уходила в
// мёртвые relay.
const downlinkStaleAfter = 30 * time.Second

func (w *downlinkWorker) noteRx(now time.Time) { w.lastRx.Store(now.UnixMilli()) }

func (w *downlinkWorker) stale(nowMS int64) bool {
	return nowMS-w.lastRx.Load() > downlinkStaleAfter.Milliseconds()
}

func newDownlinkWorker(conn net.Conn, deviceID string) *downlinkWorker {
	w := &downlinkWorker{
		conn:     conn,
		deviceID: deviceID,
		sendCh:   make(chan []byte, downlinkWorkerBuf),
		done:     make(chan struct{}),
	}
	w.noteRx(time.Now())
	go w.run()
	return w
}

func (w *downlinkWorker) run() {
	defer close(w.done)
	failed := false
	for pkt := range w.sendCh {
		if !failed {
			err := w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err == nil {
				_, err = w.conn.Write(pkt)
			}
			if err == nil {
				atomic.AddInt64(&totalBytesToClient, int64(len(pkt)))
				addRawDownlinkBytes(w.deviceID, int64(len(pkt)))
			} else {
				failed = true
				_ = w.conn.Close()
			}
		}
		putBuf2048(pkt)
	}
}

// enqueue кладёт пакет в очередь на отправку. Неблокирующе: если воркер
// отстаёт и канал переполнен, пакет дропается — как и раньше при синхронной
// записи, отставший relay не должен задерживать остальных или копить
// неограниченную очередь просроченных данных.
func (w *downlinkWorker) enqueue(pkt []byte) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		select {
		case w.sendCh <- pkt:
			return true
		default:
		}
	}
	putBuf2048(pkt)
	return false
}

func (w *downlinkWorker) stop() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.sendCh)
	}
	w.mu.Unlock()
	_ = w.conn.Close()
	<-w.done
}

type rawClientSessions struct {
	workers      []*downlinkWorker
	rrIndex      int
	rrCount      int
	chunkStartTs int64 // unix millis начала текущего chunk'а — для downlinkMaxDwellMS
}

var allowPrivateRaw bool

var rawRestrictedRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func rawPublicDestination(address netip.Addr) bool {
	if !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, prefix := range rawRestrictedRanges {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

type rawRouter struct {
	file            *os.File
	mu              sync.RWMutex
	sessions        map[string]*rawClientSessions // keyed by assigned raw IP клиента
	uplinkErrLogged uint32                        // чтобы не заспамить лог при устойчивой ошибке записи
	firstUplink     uint32
	firstDownlink   uint32
	noSessionLogged uint32
}

// createRawTUNFile создаёт TUN-интерфейс напрямую через ioctl(TUNSETIFF), в
// обход golang.zx2c4.com/wireguard/tun.CreateTUN. Так надо специально: эта
// библиотека всегда запрашивает IFF_VNET_HDR (для GRO/GSO у настоящего
// WireGuard-устройства), и на современных ядрах он включается — тогда
// Read/Write ожидают virtio_net_hdr перед каждым пакетом. Нам нужны просто
// сырые IP-пакеты без какого-либо заголовка, поэтому TUN создаём сами с
// IFF_TUN|IFF_NO_PI и без IFF_VNET_HDR.
func createBasicTUNFile(name string, nonblock bool) (*os.File, error) {
	nfd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("NewIfreq: %w", err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(nfd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}

	if err := unix.SetNonblock(nfd, nonblock); err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("SetNonblock: %w", err)
	}

	return os.NewFile(uintptr(nfd), "/dev/net/tun"), nil
}

func createRawTUNFile(name string) (*os.File, error) {
	return createBasicTUNFile(name, false)
}

func checkRawSubnet() error {
	out, err := runCmd("ip", "-j", "-4", "route", "show", "table", "main")
	if err != nil {
		return fmt.Errorf("проверка подсети RAW: %w (%s)", err, out)
	}
	var routes []struct {
		Destination string `json:"dst"`
		Interface   string `json:"dev"`
	}
	if err := json.Unmarshal([]byte(out), &routes); err != nil {
		return fmt.Errorf("проверка подсети RAW: %w", err)
	}
	for _, route := range routes {
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			if address, parseErr := netip.ParseAddr(route.Destination); parseErr == nil {
				prefix = netip.PrefixFrom(address, 32)
			}
		}
		if prefix.IsValid() && prefix.Bits() != 0 && rawSubnet.Overlaps(prefix) {
			return fmt.Errorf("подсеть RAW %s пересекается с маршрутом %s (%s)", rawSubnet, route.Destination, route.Interface)
		}
	}
	return nil
}

func newRawRouter() (*rawRouter, error) {
	if err := checkRawSubnet(); err != nil {
		return nil, err
	}
	if _, err := net.InterfaceByName(rawIfaceName); err == nil {
		return nil, fmt.Errorf("интерфейс %s уже существует", rawIfaceName)
	}

	tunFile, err := createRawTUNFile(rawIfaceName)
	if err != nil {
		return nil, fmt.Errorf("raw TUN: %w", err)
	}

	for _, cmd := range [][]string{
		{"ip", "addr", "add", rawServerCIDR, "dev", rawIfaceName},
		{"ip", "link", "set", "mtu", fmt.Sprintf("%d", rawMTU), "dev", rawIfaceName},
		{"ip", "link", "set", rawIfaceName, "up"},
	} {
		out, err := runCmd(cmd[0], cmd[1:]...)
		if err != nil && !strings.Contains(out, "File exists") {
			tunFile.Close()
			return nil, fmt.Errorf("%s: %s", strings.Join(cmd, " "), out)
		}
	}

	if !noNAT {
		// In Docker /proc/sys is read-only: the installer enables forwarding on the host, so write only when it is off.
		if current, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(current)) == "1" {
		} else if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644); err != nil {
			tunFile.Close()
			return nil, fmt.Errorf("IPv4 forwarding: %w", err)
		}
		if err := setupRawNAT(rawIfaceName); err != nil {
			tunFile.Close()
			return nil, err
		}
	}

	r := &rawRouter{file: tunFile, sessions: make(map[string]*rawClientSessions)}
	go r.downlinkLoop()
	log.Printf("[RAW] TUN %s поднят (%s), MTU %d", rawIfaceName, rawServerCIDR, rawMTU)
	return r, nil
}

func (r *rawRouter) downlinkLoop() {
	buf := make([]byte, 2048)
	for {
		n, err := r.file.Read(buf)
		if err != nil {
			log.Printf("[RAW] downlink остановлен: %v", err)
			return
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue // короткий пакет или не IPv4 — raw-режим IPv6 не поддерживает, как и WG-путь
		}
		dst := net.IP(pkt[16:20]).String()
		w := r.pickDownlinkConn(dst, len(pkt))
		if w == nil {
			if atomic.CompareAndSwapUint32(&r.noSessionLogged, 0, 1) {
				log.Printf("[RAW] downlink: нет сессии для %s (пакет от интернета, но клиент не зарегистрирован)", dst)
			}
			continue
		}
		// Ответ DNS для домена из правил, адреса которого не попали в nft
		// (таблица занята дольше срока или nft отказал), не доставляем:
		// иначе первые соединения ушли бы мимо маршрута правила. Резолвер
		// клиента повторит запрос.
		if !nodeRoutes.observeDNS(pkt, true) {
			continue
		}
		if atomic.CompareAndSwapUint32(&r.firstDownlink, 0, 1) {
			log.Printf("[RAW] Первый downlink-пакет доставлен клиенту %s (%d байт)", dst, len(pkt))
		}
		// Копируем в pooled-буфер: pkt живёт в общем buf, который readLoop
		// тут же перезапишет следующим Read — writer-горутина воркера должна
		// получить свою независимую копию, раз запись теперь асинхронная.
		out := getBuf2048()[:len(pkt)]
		copy(out, pkt)
		w.enqueue(out)
	}
}

// pickDownlinkConn выбирает воркера для очередного downlink-пакета клиента
// dst, размазывая нагрузку по всем его зарегистрированным воркерам
// адаптивными чанками (см. downlinkChunkSizeFor) с предохранителем
// downlinkMaxDwellMS на случай, если текущий relay начал тормозить.
func (r *rawRouter) pickDownlinkConn(dst string, pktSize int) *downlinkWorker {
	r.mu.Lock()
	defer r.mu.Unlock()
	cs := r.sessions[dst]
	if cs == nil || len(cs.workers) == 0 {
		return nil
	}
	if cs.rrIndex >= len(cs.workers) {
		cs.rrIndex = 0
	}

	now := time.Now().UnixMilli()
	if cs.chunkStartTs == 0 {
		cs.chunkStartTs = now
	} else if now-cs.chunkStartTs >= downlinkMaxDwellMS {
		cs.rrIndex = (cs.rrIndex + 1) % len(cs.workers)
		cs.rrCount = 0
		cs.chunkStartTs = now
	}

	if cs.workers[cs.rrIndex].stale(now) {
		// Пропускаем молчащий поток, если у клиента есть живой; если молчат
		// все (телефон спит), шлём как раньше — другого пути всё равно нет.
		for step := 1; step < len(cs.workers); step++ {
			next := (cs.rrIndex + step) % len(cs.workers)
			if !cs.workers[next].stale(now) {
				cs.rrIndex, cs.rrCount, cs.chunkStartTs = next, 0, now
				break
			}
		}
	}
	w := cs.workers[cs.rrIndex]
	cs.rrCount++
	if cs.rrCount >= downlinkChunkSizeFor(pktSize) {
		cs.rrIndex = (cs.rrIndex + 1) % len(cs.workers)
		cs.rrCount = 0
		cs.chunkStartTs = now
	}
	return w
}

func (r *rawRouter) register(ip string, conn net.Conn, deviceID string) *downlinkWorker {
	w := newDownlinkWorker(conn, deviceID)
	r.mu.Lock()
	cs := r.sessions[ip]
	if cs == nil {
		cs = &rawClientSessions{}
		r.sessions[ip] = cs
	}
	cs.workers = append(cs.workers, w)
	r.mu.Unlock()
	return w
}

func (r *rawRouter) unregister(ip string, w *downlinkWorker) {
	r.mu.Lock()
	if cs := r.sessions[ip]; cs != nil {
		for i, existing := range cs.workers {
			if existing == w {
				cs.workers = append(cs.workers[:i], cs.workers[i+1:]...)
				break
			}
		}
		if cs.rrIndex >= len(cs.workers) {
			cs.rrIndex = 0
		}
		cs.rrCount = 0
		if len(cs.workers) == 0 {
			delete(r.sessions, ip)
		}
	}
	r.mu.Unlock()
	// stop() вне r.mu — ждёт завершения writer-горутины (после close(sendCh)
	// она дожигает уже поставленные в очередь пакеты), не держим лок роутера
	// на время этого ожидания.
	w.stop()
}

func (r *rawRouter) writeUplink(pkt []byte) error {
	_, err := r.file.Write(pkt)
	return err
}

// rawDeviceKeyLocked keeps existing bindings and scopes new records to their credential.
func rawDeviceKeyLocked(deviceID, password string, isMain bool, entry *PasswordEntry) string {
	mac := hmac.New(sha256.New, []byte(password))
	_, _ = mac.Write([]byte("MRTT-RAW-DEVICE-v1\x00" + deviceID))
	scoped := "raw:" + hex.EncodeToString(mac.Sum(nil))
	if db.Devices[scoped] != nil || passwordEntryHasDevice(entry, scoped) {
		return scoped
	}
	if (db.Devices[deviceID] != nil || passwordEntryHasDevice(entry, deviceID)) &&
		authorizeDeviceOwnerLocked(deviceID, password, isMain, entry) {
		return deviceID
	}
	return scoped
}

// authorizeRawLocked checks the device owner before binding or updating a device.
func authorizeRawLocked(wireDeviceID, password string, getConfig bool) (string, *appRouting, string) {
	var routing *appRouting
	isMain := password != "" && password == db.MainPassword
	entry := db.Passwords[password]
	if !isMain {
		switch {
		case entry == nil:
			return "", routing, "DENIED:wrong_password"
		case accessExpiredLocked(entry):
			return "", routing, "DENIED:expired"
		case accessDisabledLocked(entry):
			return "", routing, "DENIED:deactivated"
		}
	}
	deviceID := rawDeviceKeyLocked(wireDeviceID, password, isMain, entry)
	if !authorizeDeviceOwnerLocked(deviceID, password, isMain, entry) {
		return "", routing, "DENIED:device_mismatch"
	}
	dev := db.Devices[deviceID]
	if !getConfig && dev == nil {
		return "", routing, "NOCONF"
	}
	address := ""
	if dev != nil && isRawClientIP(dev.RawIP) {
		address = dev.RawIP
	} else {
		address = getNextRawIP()
	}
	if address == "" {
		return "", routing, "NOCONF"
	}
	var updatedEntry PasswordEntry
	changedBinding := false
	if !isMain {
		if !accessAllowsDeviceLocked(password, entry, deviceID, wireDeviceID) {
			return "", routing, "DENIED:device_limit"
		}
		if !getConfig && !passwordEntryHasDevice(entry, deviceID) {
			return "", routing, "DENIED:device_mismatch"
		}
		updatedEntry = *entry
		if getConfig && !passwordEntryHasDevice(entry, deviceID) {
			updatedEntry.DeviceIDs = append([]string(nil), entry.DeviceIDs...)
			if entry.SubscriptionID != "" {
				updatedEntry.MaxDevices = -1
			}
			updatedEntry.canConnectAndBind(deviceID)
			changedBinding = true
		}
		routing = effectiveRoutingLocked(entry)
	} else {
		routing = db.OwnerAppRouting
	}
	var updatedDevice ClientDevice
	if dev != nil {
		updatedDevice = *dev
	} else {
		updatedDevice.DeviceID = deviceID
	}
	owner := wrapKeyID(password)
	subscriptionDevice := ""
	if !isMain && entry.SubscriptionID != "" {
		subscriptionDevice = subscriptionDeviceID(entry.SubscriptionID, wireDeviceID)
	}
	if changedBinding || updatedDevice.RawIP != address || updatedDevice.RawOwnerID != owner ||
		updatedDevice.OwnerID != owner || updatedDevice.SubscriptionDeviceID != subscriptionDevice {
		updatedDevice.RawIP, updatedDevice.RawOwnerID, updatedDevice.OwnerID = address, owner, owner
		updatedDevice.SubscriptionDeviceID = subscriptionDevice
		db.Devices[deviceID] = &updatedDevice
		if !isMain {
			db.Passwords[password] = &updatedEntry
		}
		if err := saveDB(); err != nil {
			if dev == nil {
				delete(db.Devices, deviceID)
			} else {
				db.Devices[deviceID] = dev
			}
			if !isMain {
				db.Passwords[password] = entry
			}
			log.Printf("[RAW] Сохранение привязки: %v", err)
			return "", routing, "NOCONF"
		}
	}
	return address, routing, ""
}

// handleConnRaw обслуживает клиента в raw-IP режиме: сначала GETCONF_RAW
// (пароль + deviceID), выдаём IP/DNS/MTU, дальше просто перекачиваем сырые
// IP-пакеты между activeConn и общим TUN-роутером. Никакого WireGuard.
func handleConnRaw(ctx context.Context, clientConn net.Conn, router *rawRouter) {
	atomic.AddInt64(&totalConns, 1)
	atomic.AddInt32(&activeConns, 1)
	defer atomic.AddInt32(&activeConns, -1)

	buf := make([]byte, 1600)
	if err := clientConn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}
	n, err := clientConn.Read(buf)
	if err != nil {
		return
	}
	clientConn.SetReadDeadline(time.Time{})

	first := string(buf[:n])
	if first == "PING" {
		clientConn.Write([]byte("PONG"))
		return
	}
	// Как и в классическом handleConn: только ОДИН воркер в группе шлёт
	// GETCONF_RAW (просит IP/DNS/MTU), остальные шлют просто AUTH — их тоже
	// нужно принимать и регистрировать в роутере, иначе из 9 воркеров группы
	// остаётся рабочим максимум один.
	isGetConf := strings.HasPrefix(first, "GETCONF_RAW:")
	isAuth := strings.HasPrefix(first, "AUTH:")
	if !isGetConf && !isAuth {
		return
	}
	var parts []string
	if isGetConf {
		parts = strings.Split(strings.TrimSpace(strings.TrimPrefix(first, "GETCONF_RAW:")), "|")
	} else {
		parts = strings.Split(strings.TrimSpace(strings.TrimPrefix(first, "AUTH:")), "|")
	}
	deviceID := "unknown"
	password := ""
	if len(parts) > 0 {
		deviceID = parts[0]
	}
	if len(parts) > 1 {
		password = parts[1]
	}
	if !connectionCredentialMatches(clientConn, password) {
		clientConn.Write([]byte("DENIED:wrong_password"))
		return
	}

	if isGetConf {
		if denial := remoteSubscriptionAdmission(ctx, password, deviceID); denial != "" {
			clientConn.Write([]byte(denial))
			return
		}
	}
	dbMutex.Lock()
	wireDeviceID := deviceID
	assignedIP, routing, denial := authorizeRawLocked(wireDeviceID, password, isGetConf)
	if denial != "" {
		dbMutex.Unlock()
		clientConn.Write([]byte(denial))
		return
	}
	ownerPassword := db.MainPassword
	deviceID = rawDeviceKeyLocked(wireDeviceID, password, password == ownerPassword, db.Passwords[password])
	untrackCredential := trackCredentialConnection(password, deviceID, clientConn)
	dbMutex.Unlock()
	defer untrackCredential()

	address, _ := netip.ParseAddr(assignedIP)
	isolate := !allowPrivateRaw && password != ownerPassword
	owner := wrapKeyID(password)
	if exitsFile != "" {
		exitSyncMu.RLock()
		allowed := exitAllowed[address] == owner
		exitSyncMu.RUnlock()
		if !allowed {
			syncExitRules()
		}
	}

	var rawConfig string
	if isGetConf {
		config := fmt.Sprintf("RAWCONF:%s|%s|%d", assignedIP, dns, rawMTU)
		if len(parts) == 3 && parts[2] == "app-routing2" {
			if comment := routing.wireComment(); comment != "" {
				config += "|" + strings.TrimPrefix(comment, "\n# MRTT-APP-ROUTING ")
			}
			if err := writeClientConfig(clientConn, config); err != nil {
				return
			}
		} else if _, err := clientConn.Write([]byte(config)); err != nil {
			return
		}
		rawConfig = config
	}

	dlWorker := router.register(assignedIP, clientConn, deviceID)
	defer router.unregister(assignedIP, dlWorker)
	log.Printf("[RAW] Сессия %s зарегистрирована (ip=%s, getConf=%v)", deviceID, assignedIP, isGetConf)
	defer log.Printf("[RAW] Сессия %s (ip=%s) завершена", deviceID, assignedIP)

	activeDevicesMu.Lock()
	activeDevices[deviceID]++
	activeDevicesMu.Unlock()
	defer func() {
		activeDevicesMu.Lock()
		activeDevices[deviceID]--
		if activeDevices[deviceID] <= 0 {
			delete(activeDevices, deviceID)
		}
		activeDevicesMu.Unlock()
	}()

	b := getBuf()
	defer putBuf(b)
	assignedAddr := net.ParseIP(assignedIP).To4()
	// В отличие от классического WG-пути (30 минут простоя — не страшно, это
	// просто неиспользуемая горутина), мёртвая raw-сессия продолжает висеть в
	// r.sessions[ip].workers и отравляет round-robin в pickDownlinkConn для
	// НОВЫХ переподключений того же устройства. Читаем с коротким таймаутом
	// и реально закрываем сессию, если дольше idleTimeout не было ни данных,
	// ни keepalive (клиент шлёт keepalive каждые 15с — см. keepaliveInterval
	// в session.go), вместо того чтобы просто бесконечно перевзводить дедлайн.
	const idleTimeout = 90 * time.Second
	lastActivity := time.Now()
	configRetries := 2
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
		nn, err := clientConn.Read(*b)
		if err != nil {
			if isNetTimeout(err) {
				if ctx.Err() != nil {
					return
				}
				if time.Since(lastActivity) > idleTimeout {
					return
				}
				continue
			}
			return
		}
		lastActivity = time.Now()
		dlWorker.noteRx(lastActivity)
		// Keepalive: первый байт 0xFF, размер переменный (25-44 байта,
		// имитация OPUS-тишины — см. keepaliveMinSize/MaxSize в go_client/
		// session.go). Раньше был жёстко 1 байт; первый байт настоящего
		// IPv4-пакета всегда 0x45 (версия 4, IHL 5) и никогда не 0xFF, так
		// что разбор по первому байту безопасен для любой длины.
		if nn > 0 && (*b)[0] == 0xFF {
			answerKeepalive(clientConn, nn) // keepalive
			continue
		}
		if rawConfig != "" && configRetries > 0 &&
			(string((*b)[:nn]) == first || len(rawConfig) > 800 && string((*b)[:nn]) == "GETCONF_RAW_RETRY") {
			configRetries--
			_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if err := writeClientConfig(clientConn, rawConfig); err != nil {
				return
			}
			// Срок не снимаем: каждая запись на этом соединении (downlink,
			// ответ keepalive) ставит свой, а снятие отменяло бы срок уже
			// идущей записи потока downlink.
			continue
		}
		if string((*b)[:nn]) == "DISCONNECT_RAW:"+wireDeviceID {
			_ = clientConn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = clientConn.Write([]byte("RAW_DISCONNECTED"))
			return
		}
		if nn < 20 || (*b)[0]>>4 != 4 || assignedAddr == nil || !bytes.Equal((*b)[12:16], assignedAddr) {
			continue
		}
		if isolate && !rawPublicDestination(netip.AddrFrom4([4]byte((*b)[16:20]))) {
			continue
		}
		written, wErr := router.writeRoutedUplink((*b)[:nn], address, owner)
		if !written {
			continue
		}
		atomic.AddInt64(&totalBytesFromClient, int64(nn))
		addRawUplinkBytes(deviceID, int64(nn))
		if wErr != nil {
			if atomic.CompareAndSwapUint32(&router.uplinkErrLogged, 0, 1) {
				log.Printf("[RAW] Ошибка записи в TUN (ip=%s): %v", assignedIP, wErr)
			}
		} else if atomic.CompareAndSwapUint32(&router.firstUplink, 0, 1) {
			log.Printf("[RAW] Первый uplink-пакет от %s записан в TUN (%d байт)", assignedIP, nn)
		}
	}
}

// writeClientConfig sends a long config in chunks; the client protocol keeps
// the historical WGCONF2 chunk marker.
func writeClientConfig(conn net.Conn, config string) error {
	const chunkSize = 800
	if len(config) <= chunkSize {
		_, err := conn.Write([]byte(config))
		return err
	}
	count := (len(config) + chunkSize - 1) / chunkSize
	for index := 0; index < count; index++ {
		start := index * chunkSize
		part := config[start:min(start+chunkSize, len(config))]
		if _, err := fmt.Fprintf(conn, "WGCONF2|%d|%d|%s", index, count, part); err != nil {
			return err
		}
	}
	return nil
}
