package limits

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coipond/coi/internal/logger"
)

// scriptedIdle answers IdleFor from a list (the last answer repeats).
type scriptedIdle struct {
	answers  []idleAnswer
	calls    int
	notified []string
	onCall   func()
}

type idleAnswer struct {
	idle time.Duration
	err  error
}

func (s *scriptedIdle) IdleFor(context.Context) (time.Duration, error) {
	a := s.answers[min(s.calls, len(s.answers)-1)]
	s.calls++
	if s.onCall != nil {
		s.onCall()
	}
	return a.idle, a.err
}

func (s *scriptedIdle) Notify(_ context.Context, msg string) { s.notified = append(s.notified, msg) }

// idleMonitor is a monitor on a fake clock: after advances it at once and
// records each wait.
func idleMonitor(ctx context.Context, wait, maxWait time.Duration, w IdleWatcher) (*TimeoutMonitor, *[]time.Duration, func() time.Duration) {
	tm := NewTimeoutMonitor(ctx, "c", time.Hour, true, true, "", logger.NewDiscard())
	tm.SetIdleWait(wait, maxWait, w)
	start := time.Unix(1_000_000, 0)
	now := start
	var waits []time.Duration
	tm.now = func() time.Time { return now }
	tm.after = func(d time.Duration) <-chan time.Time {
		waits = append(waits, d)
		now = now.Add(d)
		ch := make(chan time.Time, 1)
		ch <- now
		return ch
	}
	return tm, &waits, func() time.Duration { return now.Sub(start) }
}

func TestWaitForIdle_Off(t *testing.T) {
	w := &scriptedIdle{answers: []idleAnswer{{idle: 0}}}
	tm, _, _ := idleMonitor(context.Background(), 0, time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	if w.calls != 0 || len(w.notified) != 0 {
		t.Errorf("idle wait off must not touch the session: calls=%d notified=%v", w.calls, w.notified)
	}
}

func TestWaitForIdle_AlreadyIdle(t *testing.T) {
	w := &scriptedIdle{answers: []idleAnswer{{idle: 45 * time.Second}}}
	tm, waits, elapsed := idleMonitor(context.Background(), 30*time.Second, 15*time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	if w.calls != 1 || len(*waits) != 0 || elapsed() != 0 {
		t.Errorf("an idle session stops at once: calls=%d waits=%v elapsed=%s", w.calls, *waits, elapsed())
	}
	if len(w.notified) != 1 {
		t.Errorf("the attached user should be told once, got %v", w.notified)
	}
}

func TestWaitForIdle_WaitsUntilIdle(t *testing.T) {
	// Typed 10 s ago, then 0 s ago (typed again), then quiet.
	w := &scriptedIdle{answers: []idleAnswer{{idle: 10 * time.Second}, {idle: 0}, {idle: 30 * time.Second}}}
	tm, waits, _ := idleMonitor(context.Background(), 30*time.Second, 15*time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	want := []time.Duration{20 * time.Second, 30 * time.Second}
	if len(*waits) != len(want) || (*waits)[0] != want[0] || (*waits)[1] != want[1] {
		t.Errorf("waits = %v, want %v (only as long as the session cannot be idle sooner)", *waits, want)
	}
}

func TestWaitForIdle_CeilingStopsBusySession(t *testing.T) {
	w := &scriptedIdle{answers: []idleAnswer{{idle: 0}}}
	tm, _, elapsed := idleMonitor(context.Background(), 30*time.Second, 2*time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	if elapsed() != 2*time.Minute {
		t.Errorf("a busy session must stop at the ceiling, stopped after %s", elapsed())
	}
}

func TestWaitForIdle_ErrorsRetryUntilCeiling(t *testing.T) {
	w := &scriptedIdle{answers: []idleAnswer{{err: errors.New("incus down")}}}
	tm, waits, elapsed := idleMonitor(context.Background(), 30*time.Second, time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	if elapsed() != time.Minute {
		t.Errorf("a failing watcher must hold the stop until the ceiling, stopped after %s", elapsed())
	}
	if (*waits)[0] != idleRetryInterval {
		t.Errorf("first retry after %s, want %s", (*waits)[0], idleRetryInterval)
	}
}

func TestWaitForIdle_ErrorThenIdle(t *testing.T) {
	w := &scriptedIdle{answers: []idleAnswer{{err: errors.New("transient")}, {idle: time.Hour}}}
	tm, _, elapsed := idleMonitor(context.Background(), 30*time.Second, 15*time.Minute, w)
	if !tm.waitForIdle() {
		t.Fatal("waitForIdle = false, want true")
	}
	if elapsed() != idleRetryInterval {
		t.Errorf("stopped after %s, want one retry (%s)", elapsed(), idleRetryInterval)
	}
}

func TestWaitForIdle_CancelledMonitorDoesNotStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &scriptedIdle{answers: []idleAnswer{{idle: 0}}}
	w.onCall = cancel
	tm, _, _ := idleMonitor(ctx, 30*time.Second, 15*time.Minute, w)
	if tm.waitForIdle() {
		t.Error("waitForIdle = true after the monitor was stopped, want false")
	}
}
