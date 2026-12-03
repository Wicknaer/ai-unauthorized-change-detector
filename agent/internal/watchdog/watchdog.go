// Package watchdog is the external heartbeat check (SR-05). It runs outside the agent, in its
// own container with read-only access to the agent's state, and raises a CRITICAL record when
// the agent stops writing heartbeats, for example because an attacker stopped it (T-10).
package watchdog

import (
	"context"
	"fmt"
	"time"

	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/decision"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/logger"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/state"
)

// Status of the agent as seen by the watchdog.
type Status int

const (
	Unknown Status = iota // no heartbeat file yet
	Alive
	Silent // two or more heartbeats missed

	notChecked Status = -1
)

func (s Status) String() string {
	return [...]string{"unknown", "alive", "silent"}[s]
}

// Watchdog compares the agent's last heartbeat with the expected interval.
type Watchdog struct {
	st       state.Dir
	interval time.Duration // the agent's heartbeat interval
	log      *logger.Logger
	status   Status
	since    time.Time // when the current status started
}

func New(st state.Dir, heartbeatInterval time.Duration, log *logger.Logger) *Watchdog {
	// No status yet, so the first check always writes a record.
	return &Watchdog{st: st, interval: heartbeatInterval, log: log, status: notChecked}
}

// Limit is how old the last heartbeat may be: SR-05 alerts after two missed heartbeats.
func (w *Watchdog) Limit() time.Duration { return 2 * w.interval }

// Check reads the heartbeat once and logs a record when the status changes. It returns the
// current status and the age of the last heartbeat.
func (w *Watchdog) Check(now time.Time) (Status, time.Duration, error) {
	hb, err := w.st.LastHeartbeat()
	if err != nil {
		return w.status, 0, err
	}
	next, age := Alive, time.Duration(0)
	if hb.Time.IsZero() {
		next = Unknown
	} else {
		age = now.Sub(hb.Time)
		if age > w.Limit() {
			next = Silent
		}
	}
	if next == w.status {
		return next, age, nil
	}
	prev, prevSince := w.status, w.since
	w.status, w.since = next, now
	rec := logger.Record{Time: now.UTC(), Type: logger.TypeIntegrity, Fields: map[string]any{
		"last_heartbeat": hb.Time, "agent_pid": hb.PID, "age_s": int(age.Seconds()), "limit_s": int(w.Limit().Seconds()),
	}}
	switch {
	case next == Silent:
		rec.Severity, rec.Event = decision.Critical, "heartbeat_missed"
		rec.Message = fmt.Sprintf("no heartbeat from the agent for %s (limit %s): the agent is stopped or blocked",
			age.Round(time.Second), w.Limit())
	case next == Alive && prev == Silent:
		rec.Event = "heartbeat_restored"
		rec.Message = fmt.Sprintf("agent heartbeats resumed after %s of silence", now.Sub(prevSince).Round(time.Second))
	case next == Alive:
		rec.Event = "watchdog_start"
		rec.Message = "agent heartbeat is current"
	default:
		rec.Severity, rec.Event = decision.Medium, "heartbeat_unknown"
		rec.Message = "no heartbeat file yet; has the agent ever started?"
	}
	return next, age, w.log.Write(rec)
}

// Run checks every `every` until ctx is cancelled.
func (w *Watchdog) Run(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, _, err := w.Check(time.Now()); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
