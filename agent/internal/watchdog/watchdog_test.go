package watchdog

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/decision"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/logger"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/state"
)

func TestWatchdogDetectsSilenceAndRecovery(t *testing.T) {
	dir := t.TempDir()
	st := state.Dir(filepath.Join(dir, "agent-state"))
	log, _ := logger.New(filepath.Join(dir, "watchdog.jsonl"), nil)
	w := New(st, time.Minute, log)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	if s, _, _ := w.Check(t0); s != Unknown {
		t.Fatalf("no heartbeat file: %v", s)
	}
	st.SetHeartbeat(t0)
	if s, _, _ := w.Check(t0.Add(30 * time.Second)); s != Alive {
		t.Fatalf("fresh heartbeat: %v", s)
	}
	// One missed heartbeat is tolerated, two are not (SR-05).
	if s, _, _ := w.Check(t0.Add(119 * time.Second)); s != Alive {
		t.Fatalf("one missed heartbeat: %v", s)
	}
	s, age, _ := w.Check(t0.Add(121 * time.Second))
	if s != Silent || age != 121*time.Second {
		t.Fatalf("two missed heartbeats: %v %v", s, age)
	}
	w.Check(t0.Add(150 * time.Second)) // still silent: no second record
	st.SetHeartbeat(t0.Add(200 * time.Second))
	if s, _, _ := w.Check(t0.Add(201 * time.Second)); s != Alive {
		t.Fatalf("restored: %v", s)
	}

	var events []string
	var sevs []decision.Severity
	logger.ReadAll(log.Path(), func(r logger.Record) error {
		events = append(events, r.Event)
		sevs = append(sevs, r.Severity)
		return nil
	})
	want := []string{"heartbeat_unknown", "watchdog_start", "heartbeat_missed", "heartbeat_restored"}
	if len(events) != len(want) {
		t.Fatalf("events %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events %v, want %v", events, want)
		}
	}
	if sevs[2] != decision.Critical {
		t.Errorf("heartbeat_missed severity %s", sevs[2])
	}
	if _, err := logger.Verify(log.Path()); err != nil {
		t.Errorf("watchdog log chain: %v", err)
	}
}
