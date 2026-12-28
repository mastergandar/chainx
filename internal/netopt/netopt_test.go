package netopt

import (
	"net"
	"testing"

	"chainx/internal/model"
)

func TestBenchmarkExits_LocalTCP(t *testing.T) {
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
	exits := []model.ExitNode{
		{ID: "direct", Name: "Direct", Protocol: "direct", Address: "127.0.0.1"},
		{ID: "tcp-ok", Name: "TCP-OK", Protocol: "vless", Address: "127.0.0.1", Port: port},
	}
	res := BenchmarkExits(exits, 4)
	if len(res) != 2 {
		t.Fatalf("len(res) = %d, want 2", len(res))
	}
	if res[0].Verdict != "excellent" || res[0].AvgMs != 1 {
		t.Errorf("unexpected direct bench: %+v", res[0])
	}
	if res[1].LossPct != 0 || res[1].Verdict != "excellent" || res[1].AvgMs < 1 {
		t.Errorf("unexpected local tcp bench: %+v", res[1])
	}
}
