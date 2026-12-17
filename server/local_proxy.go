package main

// Локальный SOCKS5 на VPS, как в MRTT 1.0: трафик клиентов из raw-подсети
// перехватывается TPROXY и уходит через SOCKS5 выбранного профиля на 127.0.0.1
// (например, клиент Xray на этом же сервере). Локальные и частные адреса идут как раньше.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
    "os"

	"golang.org/x/sys/unix"
)

const (
	localProxyPort         = 10666
	localProxyMark         = "0x4d52"
	localProxyTable        = "19794"
	localProxyPref         = "10602"
	localProxyProtocol     = "241"
	localProxyChain        = "MRTT_LPROXY"
	localProxyCascadeChain = "MRTT_LPROXY_CASCADE"
	localProxyUDPIdle      = 60 * time.Second
	localProxyTCPMax       = 2048
	localProxyUDPMax       = 2048
	socksTimeout           = 5 * time.Second
)

var localProxyBypass = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}

type localProxy struct {
	mu             sync.Mutex
	profile        *localProxyProfile
	err            string
	started        bool
	tcp            chan struct{}
	flows          map[string]*udpFlow
	active         context.Context
	cancel         context.CancelFunc
	cascadeSources []string
}

var localProxyRuntime = &localProxy{tcp: make(chan struct{}, localProxyTCPMax), flows: map[string]*udpFlow{}}

func (p *localProxy) lastError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *localProxy) current() (*localProxyProfile, context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.profile == nil {
		return nil, nil
	}
	copy := *p.profile
	return &copy, p.active
}

// apply switches the clients' traffic to the profile, or back to the direct exit when it is nil.
func (p *localProxy) apply(profile *localProxyProfile) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if profile == nil {
		p.stopFlowsLocked()
		p.profile, p.err = nil, ""
		if !noNAT {
			removeLocalProxyRules()
		}
		return nil
	}
	if noNAT {
		return errLocalProxyUnsupported
	}

	if _, ok := os.LookupEnv("MRTT_SOCKS5_SKIP_CHECK"); !ok {
		control, err := socksDial(profile)
		if err != nil {
			p.err = fmt.Sprintf("SOCKS5: не удалось подключиться или пройти авторизацию: %v", err)
			return errors.New(p.err)
		}
		relay, err := socksRequest(control, 3, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		control.Close()
		if err != nil {
			p.err = fmt.Sprintf("SOCKS5: UDP ASSOCIATE: %v", err)
			return errors.New(p.err)
		}
		if _, port, err := net.SplitHostPort(relay); err != nil || port == "0" {
			p.err = "SOCKS5: не выдан UDP-порт"
			return errors.New(p.err)
		}
	}

	if !p.started {
		if err := p.listen(); err != nil {
			p.err = err.Error()
			return err
		}
		p.started = true
	}
	if p.profile == nil {
		if err := installLocalProxyRules(p.cascadeSources); err != nil {
			p.err = err.Error()
			removeLocalProxyRules()
			return err
		}
	}
	p.stopFlowsLocked()
	p.active, p.cancel = context.WithCancel(context.Background())
	copy := *profile
	p.profile = &copy
	p.err = ""
	log.Printf("[LPROXY] Трафик клиентов идёт через SOCKS5 127.0.0.1:%d (%s)", profile.Port, profile.Name)
	return nil
}

func (p *localProxy) setCascadeSources(sources []string) error {
	slices.Sort(sources)
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Equal(p.cascadeSources, sources) {
		return nil
	}
	if p.profile != nil {
		if err := writeProxyCascadeSources(sources); err != nil {
			return err
		}
	}
	p.cascadeSources = sources
	return nil
}

func writeProxyCascadeSources(sources []string) error {
	var rules strings.Builder
	fmt.Fprintf(&rules, "*mangle\n-F %s\n", localProxyCascadeChain)
	for _, address := range sources {
		fmt.Fprintf(&rules, "-A %s -s %s/32 -j ACCEPT\n", localProxyCascadeChain, address)
	}
	rules.WriteString("COMMIT\n")
	cmd := exec.Command("iptables-restore", "-w", "--noflush")
	cmd.Stdin = strings.NewReader(rules.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("не удалось обновить исключения каскада SOCKS5: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (p *localProxy) stopFlowsLocked() {
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	clear(p.flows)
}

func transparentControl(recvOrigDst bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) {
			if err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
				return
			}
			if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				return
			}
			if recvOrigDst {
				err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			}
		})
		return err
	}
}

func (p *localProxy) listen() error {
	addr := "0.0.0.0:" + strconv.Itoa(localProxyPort)
	ln, err := (&net.ListenConfig{Control: transparentControl(false)}).Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return fmt.Errorf("локальный прокси: TCP %s: %w", addr, err)
	}
	pc, err := (&net.ListenConfig{Control: transparentControl(true)}).ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		ln.Close()
		return fmt.Errorf("локальный прокси: UDP %s: %w", addr, err)
	}
	go p.serveTCP(ln)
	go p.serveUDP(pc.(*net.UDPConn))
	return nil
}

func runLocalProxyCommand(args ...string) error {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeLocalProxyRules() {
	for i := 0; i < 5; i++ {
		if exec.Command("iptables", "-t", "mangle", "-D", "PREROUTING", "-i", rawIfaceName, "-j", localProxyChain).Run() != nil {
			break
		}
	}
	exec.Command("iptables", "-t", "mangle", "-F", localProxyChain).Run()
	exec.Command("iptables", "-t", "mangle", "-X", localProxyChain).Run()
	exec.Command("iptables", "-t", "mangle", "-F", localProxyCascadeChain).Run()
	exec.Command("iptables", "-t", "mangle", "-X", localProxyCascadeChain).Run()
	mark := localProxyMark + "/" + localProxyMark
	// Remove the table route only if the owned rule was present.
	if exec.Command("ip", "-4", "rule", "del", "pref", localProxyPref,
		"fwmark", mark, "lookup", localProxyTable, "protocol", localProxyProtocol).Run() == nil {
		exec.Command("ip", "-4", "route", "del", "local", "0.0.0.0/0", "dev", "lo",
			"table", localProxyTable, "proto", localProxyProtocol).Run()
	}
}

func installLocalProxyRules(sources []string) error {
	if !commandExists("iptables") {
		return errors.New("локальный прокси: нужен iptables с модулем TPROXY")
	}
	removeLocalProxyRules()
	routes, err := runCmd("ip", "-j", "-4", "route", "show", "table", localProxyTable)
	if err != nil && !strings.Contains(routes, "FIB table does not exist") {
		return fmt.Errorf("проверка таблицы SOCKS5: %w (%s)", err, routes)
	}
	if err == nil && routes != "[]" {
		return fmt.Errorf("таблица маршрутизации SOCKS5 %s занята", localProxyTable)
	}
	legacyRules, err := runCmd("ip", "-N", "-4", "rule", "show", "pref", "9000")
	if err != nil {
		return fmt.Errorf("проверка старых правил SOCKS5: %w", err)
	}
	if strings.Contains(legacyRules, "fwmark "+localProxyMark) {
		return errors.New("обнаружено старое правило SOCKS5 с приоритетом 9000")
	}
	port, mark := strconv.Itoa(localProxyPort), localProxyMark+"/"+localProxyMark
	commands := [][]string{
		{"iptables", "-t", "mangle", "-N", localProxyCascadeChain},
		{"iptables", "-t", "mangle", "-N", localProxyChain},
		{"iptables", "-t", "mangle", "-A", localProxyChain, "-j", localProxyCascadeChain},
		// node_routing (nft, priority -160) already chose a cascade exit or the
		// entry node for this packet: TPROXY here would take it into the local
		// SOCKS5 and drop the client's per-domain route.
		{"iptables", "-t", "mangle", "-A", localProxyChain, "-m", "mark", "!", "--mark", "0x0/0xffff0000", "-j", "RETURN"},
	}
	for _, cidr := range localProxyBypass {
		commands = append(commands, []string{"iptables", "-t", "mangle", "-A", localProxyChain, "-d", cidr, "-j", "RETURN"})
	}
	for _, proto := range []string{"tcp", "udp"} {
		commands = append(commands, []string{"iptables", "-t", "mangle", "-A", localProxyChain, "-p", proto,
			"-j", "TPROXY", "--on-port", port, "--tproxy-mark", mark})
	}
	commands = append(commands,
		[]string{"ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", localProxyTable, "proto", localProxyProtocol},
		[]string{"ip", "-4", "rule", "add", "pref", localProxyPref, "fwmark", mark, "lookup", localProxyTable, "protocol", localProxyProtocol})
	for _, args := range commands {
		if err := runLocalProxyCommand(args...); err != nil {
			exec.Command("ip", "-4", "route", "del", "local", "0.0.0.0/0", "dev", "lo",
				"table", localProxyTable, "proto", localProxyProtocol).Run()
			return fmt.Errorf("локальный прокси: %w", err)
		}
	}
	if err := writeProxyCascadeSources(sources); err != nil {
		return err
	}
	return runLocalProxyCommand("iptables", "-t", "mangle", "-I", "PREROUTING", "-i", rawIfaceName, "-j", localProxyChain)
}

// fromClient: only the clients' raw subnet may use the interceptor (it listens on 0.0.0.0).
func fromClient(addr netip.Addr) bool {
	return rawSubnet.Contains(addr.Unmap())
}

func (p *localProxy) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case p.tcp <- struct{}{}:
			go func() {
				defer func() { <-p.tcp }()
				p.handleTCP(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (p *localProxy) handleTCP(conn net.Conn) {
	defer conn.Close()
	src := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	dst := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	profile, ctx := p.current()
	if profile == nil || !fromClient(src.Addr()) {
		return
	}
	upstream, err := socksDial(profile)
	if err != nil {
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		upstream.Close()
	})
	defer stop()
	if ctx.Err() != nil {
		return
	}
	if _, err := socksRequest(upstream, 1, dst); err != nil {
		return
	}
	upstream.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	pipe := func(to, from net.Conn) {
		io.Copy(to, from)
		if tc, ok := to.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(upstream, conn)
	go pipe(conn, upstream)
	<-done
	<-done
}

type udpFlow struct {
	in chan []byte
}

func (p *localProxy) serveUDP(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	oob := make([]byte, 128)
	for {
		n, oobn, _, src, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		dst, ok := originalDestination(oob[:oobn])
		if !ok || !fromClient(src.Addr()) {
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		key := src.String() + ">" + dst.String()
		packet := append([]byte(nil), buf[:n]...)
		p.mu.Lock()
		flow := p.flows[key]
		if flow == nil && p.profile != nil && len(p.flows) < localProxyUDPMax {
			flow = &udpFlow{in: make(chan []byte, 64)}
			p.flows[key] = flow
			go p.runUDPFlow(p.active, key, flow, *p.profile, src, dst)
		}
		p.mu.Unlock()
		if flow != nil {
			select {
			case flow.in <- packet:
			default:
			}
		}
	}
}

func originalDestination(oob []byte) (netip.AddrPort, bool) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, m := range messages {
		if m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR && len(m.Data) >= 8 {
			addr := netip.AddrFrom4([4]byte(m.Data[4:8]))
			return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(m.Data[2:4])), true
		}
	}
	return netip.AddrPort{}, false
}

// runUDPFlow opens a SOCKS5 UDP ASSOCIATE for one client→destination pair and answers the client
// from the destination's address (a transparent socket bound to it and connected to the client).
func (p *localProxy) runUDPFlow(ctx context.Context, key string, flow *udpFlow, profile localProxyProfile, src, dst netip.AddrPort) {
	defer func() {
		p.mu.Lock()
		if p.flows[key] == flow {
			delete(p.flows, key)
		}
		p.mu.Unlock()
	}()
	control, err := socksDial(&profile)
	if err != nil {
		return
	}
	defer control.Close()
	stopControl := context.AfterFunc(ctx, func() { control.Close() })
	defer stopControl()
	if ctx.Err() != nil {
		return
	}
	relay, err := socksRequest(control, 3, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if err != nil {
		return
	}
	control.SetDeadline(time.Time{})
	host, port, err := net.SplitHostPort(relay)
	if err != nil || port == "0" {
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsUnspecified() {
		host, _, err = net.SplitHostPort(control.RemoteAddr().String())
		if err != nil {
			return
		}
	}
	upstream, err := (&net.Dialer{Timeout: socksTimeout}).DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		return
	}
	defer upstream.Close()
	reply, err := (&net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(dst), Control: transparentControl(false)}).
		Dial("udp4", src.String())
	if err != nil {
		return
	}
	defer reply.Close()
	header := make([]byte, 10)
	header[3] = 1
	copy(header[4:8], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(header[8:10], dst.Port())
	send := func(payload []byte) { upstream.Write(append(append([]byte(nil), header...), payload...)) }
	alive := make(chan struct{}, 1)
	touch := func() {
		select {
		case alive <- struct{}{}:
		default:
		}
	}
	relayDone := make(chan struct{}, 2)
	go func() { // packets of the client that the kernel hands straight to the connected socket
		buf := make([]byte, 65535)
		for {
			n, err := reply.Read(buf)
			if err != nil {
				return
			}
			touch()
			send(buf[:n])
		}
	}()
	go func() { // answers from the proxy back to the client
		defer func() { relayDone <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			if payload, ok := socksUDPPayload(buf[:n]); ok {
				touch()
				reply.Write(payload)
			}
		}
	}()
	go func() { // the proxy closing the control connection ends the association
		io.Copy(io.Discard, control)
		relayDone <- struct{}{}
	}()
	idle := time.NewTimer(localProxyUDPIdle)
	defer idle.Stop()
	for {
		select {
		case packet := <-flow.in:
			send(packet)
			touch()
		case <-alive:
			idle.Reset(localProxyUDPIdle)
		case <-idle.C:
			return
		case <-ctx.Done():
			return
		case <-relayDone:
			return
		}
	}
}

func socksUDPPayload(packet []byte) ([]byte, bool) {
	if len(packet) < 4 || packet[2] != 0 {
		return nil, false
	}
	switch packet[3] {
	case 1:
		if len(packet) >= 10 {
			return packet[10:], true
		}
	case 4:
		if len(packet) >= 22 {
			return packet[22:], true
		}
	case 3:
		if len(packet) >= 5 && len(packet) >= 7+int(packet[4]) {
			return packet[7+int(packet[4]):], true
		}
	}
	return nil, false
}

// socksDial connects to the profile's SOCKS5 and authenticates.
func socksDial(profile *localProxyProfile) (net.Conn, error) {
	host, ok := os.LookupEnv("MRTT_SOCKS5_HOST")
	if !ok {
		host = "localhost"
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(profile.Port)), socksTimeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(socksTimeout))
	greeting := []byte{5, 1, 0}
	if profile.Username != "" {
		greeting = []byte{5, 1, 2}
	}
	reply := make([]byte, 2)
	if _, err = conn.Write(greeting); err == nil {
		_, err = io.ReadFull(conn, reply)
	}
	if err == nil && (reply[0] != 5 || reply[1] != greeting[2]) {
		err = errors.New("SOCKS5: метод входа не принят")
	}
	if err == nil && profile.Username != "" {
		auth := append([]byte{1, byte(len(profile.Username))}, profile.Username...)
		auth = append(append(auth, byte(len(profile.Password))), profile.Password...)
		if _, err = conn.Write(auth); err == nil {
			_, err = io.ReadFull(conn, reply)
		}
		if err == nil && reply[1] != 0 {
			err = errors.New("SOCKS5: неверный логин или пароль")
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// socksRequest sends CONNECT (1) or UDP ASSOCIATE (3) and returns the bound address.
func socksRequest(conn net.Conn, command byte, target netip.AddrPort) (string, error) {
	request := []byte{5, command, 0, 1, 0, 0, 0, 0, 0, 0}
	copy(request[4:8], target.Addr().Unmap().AsSlice())
	binary.BigEndian.PutUint16(request[8:], target.Port())
	head := make([]byte, 4)
	if _, err := conn.Write(request); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 5 || head[1] != 0 {
		return "", fmt.Errorf("SOCKS5: отказ %d", head[1])
	}
	var size int
	switch head[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return "", err
		}
		size = int(length[0])
	default:
		return "", errors.New("SOCKS5: неизвестный тип адреса")
	}
	rest := make([]byte, size+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(rest[size:])
	if head[3] == 3 {
		if size == 0 {
			return "", errors.New("SOCKS5: пустой адрес UDP-реле")
		}
		return net.JoinHostPort(string(rest[:size]), strconv.Itoa(int(port))), nil
	}
	addr, ok := netip.AddrFromSlice(rest[:size])
	if !ok {
		return "", errors.New("SOCKS5: некорректный адрес UDP-реле")
	}
	return netip.AddrPortFrom(addr.Unmap(), port).String(), nil
}
