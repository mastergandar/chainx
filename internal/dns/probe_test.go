package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"chainx/internal/model"
)

func buildMockAResponse(query []byte, ip [4]byte) []byte {
	resp := make([]byte, 0, len(query)+16)
	resp = append(resp, query...)
	// Set QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	// ANCOUNT=1
	binary.BigEndian.PutUint16(resp[6:8], 1)
	// Answer: pointer to offset 12 (0xC00C), type A, class IN, TTL 60, rdlen 4, IP
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04)
	resp = append(resp, ip[0], ip[1], ip[2], ip[3])
	return resp
}

func TestDetectProtocol(t *testing.T) {
	cases := []struct {
		raw  string
		exp  string
		want string
	}{
		{"https://1.1.1.1/dns-query", "", "doh"},
		{"tls://dns.quad9.net:853", "", "dot"},
		{"quic://dns.adguard-dns.com:853", "", "doq"},
		{"tcp://8.8.8.8", "", "tcp"},
		{"1.1.1.1:53", "", "udp"},
		{"9.9.9.9", "dot", "dot"},
	}
	for _, tc := range cases {
		p, _, err := DetectProtocol(tc.raw, tc.exp)
		if err != nil {
			t.Fatalf("DetectProtocol(%q) error: %v", tc.raw, err)
		}
		if p != tc.want {
			t.Errorf("DetectProtocol(%q) = %q, want %q", tc.raw, p, tc.want)
		}
	}
}

func TestWireEncodeDecodeAndBogon(t *testing.T) {
	q, txID, err := buildDNSQuery("example.com")
	if err != nil {
		t.Fatalf("buildDNSQuery: %v", err)
	}
	resp := buildMockAResponse(q, [4]byte{93, 184, 216, 34})
	ips, err := parseDNSResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseDNSResponse: %v", err)
	}
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("got ips=%v, want [93.184.216.34]", ips)
	}
	if isBogonIP("93.184.216.34") {
		t.Error("93.184.216.34 should not be bogon")
	}
	for _, bogon := range []string{"0.0.0.0", "127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.5"} {
		if !isBogonIP(bogon) {
			t.Errorf("%s should be detected as bogon/poisoned", bogon)
		}
	}
}

func TestProbeUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buildMockAResponse(buf[:n], [4]byte{93, 184, 216, 34}), addr)
	}()

	srv := model.DNSServer{ID: "t-udp", Name: "Mock UDP", Protocol: "udp", Address: pc.LocalAddr().String()}
	res := Probe(context.Background(), srv, "example.com")
	if !res.OK || len(res.Answers) != 1 || res.Answers[0] != "93.184.216.34" {
		t.Fatalf("unexpected UDP probe result: %+v", res)
	}
	if res.Poisoned {
		t.Error("expected Poisoned=false")
	}
}

func TestProbeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		q := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, q); err != nil {
			return
		}
		resp := buildMockAResponse(q, [4]byte{93, 184, 216, 34})
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
		copy(frame[2:], resp)
		_, _ = conn.Write(frame)
	}()

	srv := model.DNSServer{ID: "t-tcp", Name: "Mock TCP", Protocol: "tcp", Address: "tcp://" + ln.Addr().String()}
	res := Probe(context.Background(), srv, "example.com")
	if !res.OK || len(res.Answers) != 1 || res.Answers[0] != "93.184.216.34" {
		t.Fatalf("unexpected TCP probe result: %+v", res)
	}
}

func TestProbeDoHMock(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildMockAResponse(q, [4]byte{93, 184, 216, 34}))
	}))
	defer ts.Close()

	q, txID, err := buildDNSQuery("example.com")
	if err != nil {
		t.Fatalf("buildDNSQuery: %v", err)
	}
	pkt, tlsInfo, err := probeDoH(context.Background(), ts.URL+"/dns-query", q, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("probeDoH: %v", err)
	}
	if tlsInfo == "" {
		t.Error("expected non-empty tlsInfo")
	}
	ips, err := parseDNSResponse(pkt, txID)
	if err != nil || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("unexpected DoH response: ips=%v err=%v", ips, err)
	}
}
