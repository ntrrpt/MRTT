//go:build linux && !android

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var cascadeIdentifier = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

type cascadeSocket struct{ *net.UDPConn }

func (s cascadeSocket) WriteTo(p []byte, _ net.Addr) (int, error) { return s.Write(p) }

func runCascade(ctx context.Context, iface, hook, endpoint, deviceID, passwordFile, obfsMode string) error {
	if len(iface) > 15 || !cascadeIdentifier.MatchString(iface) ||
		deviceID == "unknown" || len(deviceID) > 128 || !cascadeIdentifier.MatchString(deviceID) ||
		hook == "" || passwordFile == "" {
		return errors.New("cascade requires -cascade-tun, -cascade-hook, -device-id and -cascade-password-file")
	}
	secret, err := os.ReadFile(passwordFile)
	if err != nil {
		return err
	}
	password := strings.TrimSpace(string(secret))
	if password == "" || len(password) > 256 || strings.ContainsAny(password, "|\r\n") {
		return errors.New("invalid cascade password")
	}
	// cascade-deploy.sh accepts [IPv6]:port too; the exit listens on both stacks.
	peer, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil || peer.IP == nil || peer.Port == 0 {
		return errors.New("cascade requires an exit address and UDP port")
	}
	key, err := deriveWrapKey(password)
	if err != nil {
		return err
	}
	cfg, err := NewObfsConfig(normalizeObfsMode(obfsMode))
	if err != nil {
		return err
	}
	state, err := NewObfsState()
	if err != nil {
		return err
	}
	socket, err := net.DialUDP("udp", nil, peer)
	if err != nil {
		return err
	}
	defer socket.Close()
	// Stop interrupts a blocked write as well as a read; DISCONNECT_RAW below
	// sets its own write deadline afterwards.
	stop := context.AfterFunc(ctx, func() {
		socket.SetReadDeadline(time.Now())
		socket.SetWriteDeadline(time.Now())
	})
	defer stop()
	conn := &obfsDirectConn{relay: cascadeSocket{socket}, peer: peer, wrapKey: key, cfg: cfg, writeState: state}
	if err := conn.handshakeFreshWrap(ctx); err != nil {
		return fmt.Errorf("cascade WRAP: %w", err)
	}
	address, _, mtu, err := RequestRawConfig(conn, deviceID, password)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || mtu < 576 || mtu > 1500 {
		return errors.New("invalid raw-IP exit configuration")
	}
	// The exit matches the full DISCONNECT_RAW:<device> message; a bare prefix
	// was ignored and the old session stayed until the idle timeout.
	defer func() {
		// Twice: a single lost datagram left the exit sharing downlink with a
		// dead session until it went stale.
		for range 2 {
			socket.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			conn.Write([]byte("DISCONNECT_RAW:" + deviceID))
		}
	}()

	tun, err := openCascadeTUN(iface)
	if err != nil {
		return err
	}
	defer tun.Close()
	// The exit's address stays off the interface: it comes from the same pool as
	// this server's own clients, and a local copy would swallow their replies.
	// The hook SNATs outgoing traffic to it instead.
	if output, err := exec.CommandContext(ctx, "ip", "link", "set", "dev", iface, "mtu", fmt.Sprint(mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("cascade TUN: %w: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, hook, iface, ip.String()).CombinedOutput(); err != nil {
		return fmt.Errorf("cascade routing hook: %w: %s", err, output)
	}
	fmt.Println("MRTT_CASCADE_READY")

	fail := make(chan error, 2)
	// A small queue absorbs bursts while conn.Write is busy; with one slot the
	// TUN reader stalled on every send.
	outgoing := make(chan []byte, 64)
	done := make(chan struct{})
	defer close(done)
	go func() {
		buf := make([]byte, readBufSize)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				fail <- err
				return
			}
			select {
			case outgoing <- append([]byte(nil), buf[:n]...):
			case <-done:
				return
			}
		}
	}()
	go func() {
		// Room above the MTU: a larger datagram must not fail the whole session.
		buf := make([]byte, readBufSize)
		for {
			conn.SetReadDeadline(time.Now().Add(4 * keepaliveInterval))
			n, err := conn.Read(buf)
			if err == nil && n >= 20 && buf[0]>>4 == 4 {
				_, err = tun.Write(buf[:n])
			}
			if err != nil {
				fail <- err
				return
			}
		}
	}()
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()
	keepalive := make([]byte, keepaliveMinSize)
	keepalive[0] = 0xff
	for {
		var packet []byte
		select {
		case <-ctx.Done():
			return nil
		case err := <-fail:
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("cascade session: %w", err)
		case <-ticker.C:
			packet = keepalive
		case packet = <-outgoing:
		}
		// A write that cannot leave in a keepalive interval means a dead path:
		// fail the session instead of stalling keepalives and the TUN reader.
		socket.SetWriteDeadline(time.Now().Add(keepaliveInterval))
		if _, err := conn.Write(packet); err != nil {
			return err
		}
	}
}

func openCascadeTUN(iface string) (*os.File, error) {
	request, err := unix.NewIfreq(iface)
	if err != nil {
		return nil, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Linux registers the driver's poll wait queue only once the TUN is attached.
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}
