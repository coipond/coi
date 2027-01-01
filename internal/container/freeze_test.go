package container

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/flock"
)

func TestFreeze(t *testing.T) {
	tests := []struct {
		name, body  string
		wantAlready bool
		wantErr     string
	}{
		{name: "running", body: "exit 0"},
		{name: "already frozen", body: `echo "Error: The container is already frozen" >&2; exit 1`, wantAlready: true},
		{name: "refused", body: `echo "Error: The instance isn't running" >&2; exit 1`, wantErr: "exit status 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, tt.body)
			already, err := Freeze(t.Context(), "c1")
			if already != tt.wantAlready || (err == nil) != (tt.wantErr == "") {
				t.Errorf("Freeze() = %v, %v, want %v and error %q", already, err, tt.wantAlready, tt.wantErr)
			}
			if b, _ := os.ReadFile(log); !strings.HasSuffix(string(b), "pause c1\n") {
				t.Errorf("calls = %q, want one pause", b)
			}
		})
	}
}

// Unfreeze uses the state API: `incus start` would start a stopped container.
func TestUnfreeze(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := Unfreeze("c1"); err != nil {
		t.Fatal(err)
	}
	want := `query -X PUT --wait --data {"action":"unfreeze"} /1.0/instances/c1/state?project=` + IncusProject + "\n"
	if b, _ := os.ReadFile(log); string(b) != want {
		t.Errorf("calls = %q, want %q", b, want)
	}

	fakeIncusScript(t, `echo "Error: The container isn't running" >&2; exit 1`)
	if err := Unfreeze("c1"); err == nil {
		t.Error("Unfreeze() = nil on a stopped container")
	}
}

func TestLockFreeze(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prev := freezeLockWait
	t.Cleanup(func() { freezeLockWait = prev })
	freezeLockWait = 10 * time.Second
	path := filepath.Join(os.Getenv("HOME"), ".coi", "run", "c1.freeze.lock")

	release := LockFreeze(t.Context(), "c1")
	if _, err := flock.TryLock(path); err == nil {
		t.Fatal("the lock is free while it is held")
	}
	LockFreeze(t.Context(), "c2")() // another container's lock is free

	got := make(chan func(), 1)
	go func() { got <- LockFreeze(t.Context(), "c1") }()
	select {
	case <-got:
		t.Fatal("a second holder got the lock")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	release = <-got
	defer release()

	// A lock that cannot be taken at all does not make the caller wait.
	if err := os.Mkdir(filepath.Join(filepath.Dir(path), "c3.freeze.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	LockFreeze(t.Context(), "c3")()
	if d := time.Since(start); d > freezeLockWait/2 {
		t.Errorf("waited %s for a lock that cannot be opened", d)
	}

	// A lock held for longer than the wait does not stop the caller.
	freezeLockWait = 20 * time.Millisecond
	LockFreeze(t.Context(), "c1")()
}

// While the lock's holder keeps the container frozen, everyone else waits.
func TestLockFreeze_WaitsWhileTheContainerIsFrozen(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prev := freezeLockWait
	t.Cleanup(func() { freezeLockWait = prev })
	freezeLockWait = 20 * time.Millisecond
	fakeIncusScript(t, `case "$*" in *list*) echo "c1,FROZEN" ;; esac`)

	release := LockFreeze(t.Context(), "c1")
	got := make(chan func(), 1)
	go func() { got <- LockFreeze(t.Context(), "c1") }()
	select {
	case <-got:
		t.Fatal("went on although the holder keeps the container frozen")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	(<-got)()

	release = LockFreeze(t.Context(), "c1")
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	LockFreeze(ctx, "c1")() // must return at the end of ctx
}

// Every stop waits until a change that froze the container is over.
func TestStops_WaitForTheFreezeLock(t *testing.T) {
	for name, stop := range map[string]func() error{
		"graceful":       func() error { return NewManager("c1").Stop(false) },
		"forced":         func() error { return NewManager("c1").Stop(true) },
		"delete":         func() error { return NewManager("c1").Delete(true) },
		"restart":        func() error { return RestartContainer("c1") },
		"quiet graceful": func() error { _, err := StopContainerQuiet(t.Context(), "c1", false); return err },
		"quiet forced":   func() error { _, err := StopContainerQuiet(t.Context(), "c1", true); return err },
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := filepath.Join(t.TempDir(), "calls")
			fakeIncusScript(t, `echo "$*" >> `+logPath)
			release := LockFreeze(t.Context(), "c1")
			done := make(chan error, 1)
			go func() { done <- stop() }()
			time.Sleep(100 * time.Millisecond)
			if b, _ := os.ReadFile(logPath); len(b) != 0 {
				t.Errorf("calls while the lock was held: %s", b)
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "c1") {
				t.Errorf("calls = %q, want the stop", b)
			}
		})
	}
}

func TestLockFreezeForStop(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prevLock, prevStop := freezeLockWait, stopLockWait
	t.Cleanup(func() { freezeLockWait, stopLockWait = prevLock, prevStop })
	fakeIncusScript(t, `case "$*" in *list*) echo "c1,FROZEN" ;; esac`)
	path := filepath.Join(os.Getenv("HOME"), ".coi", "run", "c1.freeze.lock")

	LockFreezeForStop(t.Context(), "c1", true)()
	if _, err := os.Stat(path); err == nil {
		t.Error("a forced stop made a lock file for a container that never had one")
	}
	release := LockFreezeForStop(t.Context(), "c1", false)
	defer release()
	if _, err := flock.TryLock(path); err == nil {
		t.Error("a graceful stop does not hold the lock")
	}
	freezeLockWait, stopLockWait = 10*time.Millisecond, 50*time.Millisecond
	LockFreezeForStop(context.Background(), "c1", true)() // must not wait forever
}

// statusFile puts an incus on PATH that lists c1 with the status in the
// returned file, and with config as its config.
func statusFile(t *testing.T, status, config string) (path, log string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(path, []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	log = fakeIncusScript(t, `case "$*" in
  *" list "*) echo "c1,$(cat `+path+`)" ;;
  *"config show "*) printf '`+config+`' ;;
esac`)
	return path, log
}

// A container that is frozen only while someone holds the lock is running.
func TestSettledStatus(t *testing.T) {
	prevLock, prevStop := freezeLockWait, stopLockWait
	t.Cleanup(func() { freezeLockWait, stopLockWait = prevLock, prevStop })

	t.Run("momentary freeze", func(t *testing.T) {
		for name, running := range map[string]func() (bool, error){
			"ContainerRunning": func() (bool, error) { return ContainerRunning("c1") },
			"ListRunningContainerNames": func() (bool, error) {
				names, err := ListRunningContainerNames("")
				return len(names) == 1, err
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				path, _ := statusFile(t, "FROZEN", "")
				release := LockFreeze(t.Context(), "c1")
				go func() {
					time.Sleep(100 * time.Millisecond)
					_ = os.WriteFile(path, []byte("RUNNING"), 0o600)
					release()
				}()
				if got, err := running(); err != nil || !got {
					t.Errorf("running = %v, %v", got, err)
				}
				held, err := flock.TryLock(filepath.Join(os.Getenv("HOME"), ".coi", "run", "c1.freeze.lock"))
				if err != nil {
					t.Fatalf("the lock is still held: %v", err)
				}
				_ = held.Close()
			})
		}
	})
	t.Run("frozen for good", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		_, log := statusFile(t, "FROZEN", "")
		if status, listed, err := SettledStatus("c1"); err != nil || !listed || status != "FROZEN" {
			t.Errorf("status = %q, %v, %v", status, listed, err)
		}
		if b, _ := os.ReadFile(log); strings.Count(string(b), " list ") != 1 {
			t.Errorf("want one read for a container whose lock nobody took:\n%s", b)
		}
		LockFreeze(t.Context(), "c1")()
		if status, listed, err := SettledStatus("c1"); err != nil || !listed || status != "FROZEN" {
			t.Errorf("status = %q, %v, %v with a free lock", status, listed, err)
		}
	})
	t.Run("held too long", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		statusFile(t, "FROZEN", "")
		defer LockFreeze(t.Context(), "c1")()
		freezeLockWait, stopLockWait = 10*time.Millisecond, 50*time.Millisecond
		if running, err := ContainerRunning("c1"); err == nil {
			t.Errorf("running = %v without an error", running)
		}
	})
}

// A graceful stop would resume a frozen container with a replaced file
// readable, so one with secret masks is stopped by force.
func TestGracefulStop_ForcesAFrozenContainerWithMasks(t *testing.T) {
	const masked = `devices:\n  mask-1:\n    type: disk\n`
	for name, tt := range map[string]struct {
		status, config string
		force          bool
	}{
		"frozen, masks":    {"FROZEN", masked, true},
		"frozen, no masks": {"FROZEN", `devices: {}\n`, false},
		"running, masks":   {"RUNNING", masked, false},
	} {
		for how, stop := range map[string]func() error{
			"Stop":               func() error { return NewManager("c1").Stop(false) },
			"StopContainerQuiet": func() error { _, err := StopContainerQuiet(t.Context(), "c1", false); return err },
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				invalidateConfigCache()
				_, log := statusFile(t, tt.status, tt.config)
				if err := stop(); err != nil {
					t.Fatal(err)
				}
				b, _ := os.ReadFile(log)
				if !strings.Contains(string(b), "stop c1") || strings.Contains(string(b), "stop c1 --force") != tt.force {
					t.Errorf("want force = %v; calls:\n%s", tt.force, b)
				}
			})
		}
	}
}

// Frozen containers in a listing cost one more Incus call together, not one
// each, and the ones whose lock nobody ever took cost none.
func TestSettleStatuses_OneCallForAll(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	log := fakeIncusScript(t, `printf 'a,FROZEN\nb,RUNNING\nd,RUNNING\n'`)
	listed := []ContainerStatus{{Name: "d", Status: "FROZEN"}, {Name: "b", Status: "FROZEN"}, {Name: "gone", Status: "FROZEN"}, {Name: "a", Status: "FROZEN"}, {Name: "e", Status: "STOPPED"}}
	settle := func(wantCalls int, want ...string) {
		t.Helper()
		before, _ := os.ReadFile(log)
		got, err := SettleStatuses(listed)
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range got {
			if c.Name != listed[i].Name || c.Status != want[i] {
				t.Errorf("%d = %+v, want %s %q", i, c, listed[i].Name, want[i])
			}
		}
		after, _ := os.ReadFile(log)
		if n := strings.Count(string(after[len(before):]), "\n"); n != wantCalls {
			t.Errorf("%d Incus calls, want %d:\n%s", n, wantCalls, after)
		}
	}
	settle(0, "FROZEN", "FROZEN", "FROZEN", "FROZEN", "STOPPED")
	for _, name := range []string{"a", "b", "gone"} { // not d
		LockFreeze(t.Context(), name)()
	}
	settle(1, "FROZEN", "RUNNING", "", "FROZEN", "STOPPED")
	for _, name := range []string{"a", "b", "gone"} {
		held, err := flock.TryLock(filepath.Join(os.Getenv("HOME"), ".coi", "run", name+".freeze.lock"))
		if err != nil {
			t.Fatalf("the lock of %s is still held: %v", name, err)
		}
		_ = held.Close()
	}
}

// coi container stop reads the whole instance for its IP, so the check for
// secret masks needs no Incus call of its own.
func TestContainerFullJSON_FillsTheConfigCache(t *testing.T) {
	for name, tt := range map[string]struct {
		json      string
		wantCalls int
	}{
		"complete":   {`{"config":{"k":"v"},"devices":{"mask-1":{"type":"disk"}}}`, 1},
		"no devices": {`{"config":{"k":"v"}}`, 2},
	} {
		t.Run(name, func(t *testing.T) {
			invalidateConfigCache()
			t.Cleanup(invalidateConfigCache)
			log := fakeIncusScript(t, `case "$*" in
  *query*) echo '`+tt.json+`' ;;
  *"config show"*) printf 'devices:\n  mask-1:\n    type: disk\n' ;;
esac`)
			if _, err := ContainerFullJSON("c1"); err != nil {
				t.Fatal(err)
			}
			if !HasSecretMasks("c1") {
				t.Error("the mask was not found")
			}
			if b, _ := os.ReadFile(log); strings.Count(string(b), "\n") != tt.wantCalls {
				t.Errorf("want %d calls:\n%s", tt.wantCalls, b)
			}
		})
	}
}

// An answer that a config change overtook is not kept.
func TestCacheContainerJSON_DropsAStaleAnswer(t *testing.T) {
	gen := configCacheGeneration()
	invalidateConfigCache()
	t.Cleanup(invalidateConfigCache)
	cacheContainerJSON("c1", `{"devices":{}}`, gen)
	configCacheMu.Lock()
	defer configCacheMu.Unlock()
	if len(configCache) != 0 {
		t.Errorf("cache = %v, want it empty", configCache)
	}
}

// The locks are taken in the order of the names, whatever the order of the
// listing: two callers would otherwise wait for each other.
func TestSettleStatuses_LocksInNameOrder(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusScript(t, `printf 'a,RUNNING\nb,RUNNING\n'`)
	LockFreeze(t.Context(), "b")() // leaves the lock file
	releaseA := LockFreeze(t.Context(), "a")
	done := make(chan error, 1)
	go func() {
		_, err := SettleStatuses([]ContainerStatus{{Name: "b", Status: "FROZEN"}, {Name: "a", Status: "FROZEN"}})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond) // it now waits for a
	path, err := freezeLockPath("b")
	if err != nil {
		t.Fatal(err)
	}
	if f, err := flock.TryLock(path); err != nil {
		t.Errorf("the lock of b is taken before the lock of a: %v", err)
	} else {
		_ = f.Close()
	}
	releaseA()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
