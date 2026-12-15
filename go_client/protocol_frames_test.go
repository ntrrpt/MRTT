package main

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestIsTunnelDataFrame(t *testing.T) {
	ipv4 := make([]byte, 40)
	ipv4[0], ipv4[3] = 0x45, 40
	cases := map[string]bool{
		string(ipv4):                        true,
		"\xff\x00\x00":                      true,
		"NOCONF":                            false,
		"DENIED:wrong_password":             false,
		"RAWCONF:10.77.0.2|1.1.1.1|1300":    false,
		"WGCONF2|0|2|RAWCONF:10.77.0.2|1.1": false,
	}
	for frame, want := range cases {
		if got := isTunnelDataFrame([]byte(frame)); got != want {
			t.Fatalf("isTunnelDataFrame(%q) = %v, want %v", frame[:min(len(frame), 12)], got, want)
		}
	}
}

// Повторная выдача большого конфига: между фрагментами приходят downlink-
// пакеты, а фрагментов больше, чем раньше разрешал лимит чтений.
func TestReadClientConfigSkipsDataAndSurvivesRetries(t *testing.T) {
	config := "RAWCONF:10.77.0.2|1.1.1.1|1300|" + strings.Repeat("x", 40*800-40)
	const chunk = 800
	count := (len(config) + chunk - 1) / chunk
	frames := func() []string {
		var out []string
		for i := 0; i < count; i++ {
			part := config[i*chunk : min((i+1)*chunk, len(config))]
			out = append(out, fmt.Sprintf("WGCONF2|%d|%d|%s", i, count, part))
		}
		return out
	}
	ipv4 := make([]byte, 60)
	ipv4[0], ipv4[3] = 0x45, 60

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	retries := make(chan struct{}, 4)
	go func() {
		all := frames()
		// Первая отправка без последнего фрагмента.
		for _, f := range all[:count-1] {
			server.Write([]byte(f))
		}
		// Первый повтор снова теряет последний фрагмент, второй доходит:
		// 39 + 39 + 40 фрагментов — больше прежнего лимита в 82 чтения.
		for r := range 2 {
			<-retries
			for i, f := range all {
				if r == 0 && i == count-1 {
					continue
				}
				server.Write(ipv4)
				server.Write([]byte(f))
			}
		}
	}()
	buf := make([]byte, 4096)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	left := 2
	got, err := readClientConfig(client, buf, string(buf[:n]), func() error {
		if left == 0 {
			return fmt.Errorf("no retries left")
		}
		left--
		retries <- struct{}{}
		return client.SetReadDeadline(time.Now().Add(2 * time.Second))
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != config {
		t.Fatalf("config mismatch: %d vs %d bytes", len(got), len(config))
	}
}
