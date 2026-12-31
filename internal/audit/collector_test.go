package audit

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// The --follow stream stops on Ctrl+C or SIGTERM also while it prints: a
// write blocked by a paused reader ends with nil once ctx is done,
// instead of waiting for the reader forever.
func TestCollector_StopsOnCancelWithPausedReader(t *testing.T) {
	in := `{"type":"exec","pid":1,"args":"` + strings.Repeat("x", 128*1024) + `"}` + "\n"
	stopWithPausedReader(t, func(ctx context.Context, out io.Writer) error {
		c := &Collector{SessionID: "c1", Container: "c1", Out: out}
		return c.Run(ctx, strings.NewReader(in))
	})
}

// A stop during the stream must not emit any further record: the emit
// closure checks ctx before every write, so the abandoned loop stops
// where the command stopped.
func TestCollector_NoRecordsAfterCancel(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		sb.WriteString(`{"type":"exec","pid":1}` + "\n")
	}
	var mu sync.Mutex
	var writes int
	var stoppedAt time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		writes++
		first := writes == 1
		mu.Unlock()
		if first {
			cancel()
			stoppedAt = time.Now()
		}
		return len(p), nil
	})
	c := &Collector{SessionID: "c1", Container: "c1", Out: w}
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, strings.NewReader(sb.String())) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Collector.Run after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Collector.Run did not return after the context was cancelled")
	}
	// The loop stopped on its own, so the command returns at once; it must
	// not sit out the full write grace when nothing is in flight.
	if d := time.Since(stoppedAt); d > 400*time.Millisecond {
		t.Errorf("the command took %v to return after the loop stopped, want well under the %v write grace", d, writeGrace)
	}
	// The abandoned loop could emit the rest of the input within
	// microseconds: give it a generous window to prove it emits none.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := writes
		mu.Unlock()
		if n > 1 {
			t.Fatalf("%d records emitted after the stop, want only the one in flight", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
