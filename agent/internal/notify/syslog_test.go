package notify

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/decision"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/logger"
)

func TestFormatAndParse(t *testing.T) {
	r := logger.Record{Time: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), Type: "detection", Severity: decision.Critical, Path: "/data/m.gguf", Hash: "ab"}
	msg, err := FormatSyslog("agent", 7, r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(msg, "<130>1 2026-12-09T10:00:00Z agent fimagent 7 detection - {") {
		t.Fatalf("unexpected header: %s", msg)
	}
	js, ok := ParseSyslog(msg)
	if !ok || !strings.Contains(js, `"path":"/data/m.gguf"`) {
		t.Fatalf("parse: %v %s", ok, js)
	}
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestForwardToCollector(t *testing.T) {
	addr := freePort(t)
	out := filepath.Join(t.TempDir(), "remote.jsonl")
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- Collect(addr, out, stop) }()
	time.Sleep(100 * time.Millisecond)

	for _, network := range []string{"tcp", "udp"} {
		s, err := NewSyslog(network+"://"+addr, decision.Medium)
		if err != nil {
			t.Fatal(err)
		}
		s.Notify(logger.Record{Type: "detection", Severity: decision.High, Path: "/data/" + network})
		s.Notify(logger.Record{Type: "heartbeat", Severity: decision.Info}) // below the minimum
		s.Close(3 * time.Second)
		if sent, failed, _ := s.Stats(); sent != 1 || failed != 0 {
			t.Fatalf("%s: sent %d failed %d", network, sent, failed)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	var b []byte
	for time.Now().Before(deadline) {
		b, _ = os.ReadFile(out)
		if strings.Count(string(b), "\n") >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(stop)
	<-done
	if !strings.Contains(string(b), `"/data/tcp"`) || !strings.Contains(string(b), `"/data/udp"`) {
		t.Fatalf("collector stored: %q", b)
	}
	if strings.Contains(string(b), "heartbeat") {
		t.Fatalf("record below the minimum was forwarded: %q", b)
	}
}

func TestUnreachableReceiverDoesNotBlock(t *testing.T) {
	s, err := NewSyslog("tcp://"+freePort(t), decision.Info)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 5000; i++ {
		s.Notify(logger.Record{Type: "event"})
	}
	if time.Since(start) > time.Second {
		t.Fatal("Notify blocked")
	}
	s.Close(time.Second)
	if sent, _, _ := s.Stats(); sent != 0 {
		t.Fatalf("sent %d records to a closed port", sent)
	}
	if _, err := NewSyslog("http://x", decision.Info); err == nil {
		t.Fatal("expected an error for an unsupported scheme")
	}
}
