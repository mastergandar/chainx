package xray

import (
	"net"
	"testing"
	"time"

	"chainx/internal/model"
)

func TestProbeExit_UDPQUIC(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			_, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// Mock QUIC Version Negotiation reply
			reply := []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
			_, _ = pc.WriteTo(reply, addr)
		}
	}()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	hy2Exit := model.ExitNode{
		ID:       "hy2-test",
		Protocol: "hy2",
		Address:  "127.0.0.1",
		Port:     port,
	}
	if ms := ProbeExit(hy2Exit, 500*time.Millisecond); ms < 1 {
		t.Errorf("hy2 ProbeExit = %d, want >= 1", ms)
	}

	h3Exit := model.ExitNode{
		ID:       "h3-test",
		Protocol: "vless",
		Address:  "127.0.0.1",
		Port:     port,
		Params:   map[string]string{"network": "xhttp", "alpn": "h3"},
	}
	if ms := ProbeExit(h3Exit, 500*time.Millisecond); ms < 1 {
		t.Errorf("xhttp-h3 ProbeExit = %d, want >= 1", ms)
	}
}

func TestProbeExit_TCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	grpcExit := model.ExitNode{
		ID:       "grpc-test",
		Protocol: "vless",
		Address:  "127.0.0.1",
		Port:     port,
		Params:   map[string]string{"network": "grpc"},
	}
	if ms := ProbeExit(grpcExit, 500*time.Millisecond); ms < 1 {
		t.Errorf("grpc ProbeExit = %d, want >= 1", ms)
	}
}

func TestParsePingMs(t *testing.T) {
	sample := "PING 13.143.128.207 (13.143.128.207): 56 data bytes\n64 bytes from 13.143.128.207: icmp_seq=1 ttl=54 time=42.7 ms\n"
	if got := parsePingMs(sample); got != 43 {
		t.Errorf("parsePingMs = %d, want 43", got)
	}
	if got := parsePingMs("100% packet loss"); got != -1 {
		t.Errorf("parsePingMs on loss = %d, want -1", got)
	}
}
