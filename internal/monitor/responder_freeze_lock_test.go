package monitor

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

// A container that is frozen only for a moment holds the freeze lock: the
// responder must wait for it, not take the container for already paused.
func TestResponder_PauseWaitsForTheFreezeLock(t *testing.T) {
	for _, tt := range []struct {
		name  string
		level ThreatLevel
	}{{"high", ThreatLevelHigh}, {"critical on a persistent container", ThreatLevelCritical}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakePauseIncus(t, `*"--columns=ns,user.coi.persistent"*) echo "c1,Running,true" ;;`)
			release := container.LockFreeze(t.Context(), "c1")
			done := make(chan error, 1)
			go func() {
				done <- NewResponder("c1", true, true, nil, nil).Handle(t.Context(), ThreatEvent{Level: tt.level, Title: "x"})
			}()
			select {
			case err := <-done:
				t.Fatalf("Handle returned %v while the lock was held", err)
			case <-time.After(100 * time.Millisecond):
			}
			if b, _ := os.ReadFile(logPath); len(b) != 0 {
				t.Errorf("calls while the lock was held: %s", b)
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "pause c1") {
				t.Errorf("not paused after the lock was released:\n%s", b)
			}
		})
	}
}

// Incus refuses the delete while a device update runs, so the kill waits for
// the end of a change that holds the freeze lock.
func TestResponder_KillWaitsForTheFreezeLock(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakePauseIncus(t)
	release := container.LockFreeze(t.Context(), "c1")
	done := make(chan error, 1)
	go func() { done <- NewResponder("c1", true, true, nil, nil).stopAndDelete(t.Context(), false) }()
	select {
	case err := <-done: // the lookup of the address before it takes up to 3 s
		t.Fatalf("deleted (%v) while the lock was held", err)
	case <-time.After(4 * time.Second):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "delete --force c1") {
		t.Errorf("not deleted after the lock was released:\n%s", b)
	}
}
