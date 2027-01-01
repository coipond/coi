package session

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"golang.org/x/sys/unix"
)

// watchFixture is a workspace whose masked paths a watcher covers, with a
// fake incus that keeps the container's frozen state in a file.
type watchFixture struct {
	t        *testing.T
	name     string
	ws       string
	dir      string // of the fake incus: frozen, status, patch-fails, on-patch
	logPath  string
	since    time.Time
	err      error // of the last failure
	rehidden chan []string
	failed   chan bool
	forced   chan bool
	warned   chan string
}

// newWatchFixture creates files (a trailing "/" makes a directory) and a
// container with a mask on each.
func newWatchFixture(t *testing.T, name string, files ...string) *watchFixture {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	yaml := "config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: " + ws + "\n    type: disk\n"
	for _, f := range files {
		p := filepath.Join(ws, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte("first"), 0o600); err != nil {
			t.Fatal(err)
		}
		f = strings.TrimSuffix(f, "/")
		yaml += "  " + maskDeviceName(f) + ":\n    path: /workspace/" + f + "\n    source: /masks/x\n    readonly: \"true\"\n    shift: \"true\"\n    type: disk\n"
	}
	logPath := fakeLimitsIncusCases(t, name, yaml, "", `  *" pause `+name+`"*|"pause `+name+`") [ -f $d/pause-fails ] && { echo "Error: refused" >&2; exit 1; }
    [ -f $d/frozen ] && { echo "Error: The container is already frozen" >&2; exit 1; }; touch $d/frozen ;;
  *"stop `+name+` --force"*) [ -f $d/stop-fails ] && { echo "Error: refused" >&2; exit 1; }; rm -f $d/frozen $d/stopping; echo Stopped > $d/status ;;
  *'"action":"unfreeze"'*) [ -f $d/frozen ] && [ ! -f $d/stopping ] || { echo "Error: The container is already running" >&2; exit 1; }; rm $d/frozen ;;
  *"-X PATCH"*) [ -f $d/on-patch ] && sh $d/on-patch; [ -f $d/patch-fails ] && { echo "Error: no space" >&2; exit 1; } ;;
  *"--columns=ns"*) s=Running; [ -f $d/frozen ] && s=Frozen; [ -f $d/stopping ] && s=Running; [ -f $d/status ] && s=$(cat $d/status); [ -f $d/status-once ] && s=$(cat $d/status-once) && rm $d/status-once; echo "`+name+`,$s" ;;
`)
	prevWait := secretMaskRetryWait
	secretMaskRetryWait = time.Millisecond
	t.Cleanup(func() { secretMaskRetryWait = prevWait })
	since := time.Now()
	time.Sleep(20 * time.Millisecond) // the kernel's file clock is coarse
	return &watchFixture{
		t: t, name: name, ws: ws, dir: filepath.Dir(logPath), logPath: logPath,
		since: since, rehidden: make(chan []string, 20), failed: make(chan bool, 20), forced: make(chan bool, 20),
		warned: make(chan string, 20),
	}
}

// usePoll makes the watcher check only by polling, every interval.
func usePoll(t *testing.T, interval time.Duration) {
	t.Helper()
	prevWatch, prevPoll := newDirWatch, secretWatchPoll
	newDirWatch = func() (*dirWatch, error) { return nil, errors.New("no inotify") }
	secretWatchPoll = interval
	t.Cleanup(func() { newDirWatch, secretWatchPoll = prevWatch, prevPoll })
}

// watcher returns a watcher on the fixture's channels.
func (f *watchFixture) watcher() *SecretMaskWatcher {
	return &SecretMaskWatcher{
		ContainerName: f.name, Since: f.since,
		OnRehidden:   func(paths []string) { f.rehidden <- paths },
		OnFailed:     func(err error, frozen bool) { f.err = err; f.failed <- frozen },
		OnStopForced: func() { f.forced <- true },
		Warn:         func(m string) { f.warned <- m },
	}
}

// loaded returns a watcher whose masks cover the files as they are now, for
// calling check directly.
func (f *watchFixture) loaded() *SecretMaskWatcher {
	f.t.Helper()
	w := f.watcher()
	var err error
	if w.masks, err = loadSecretMasks(f.name); err != nil {
		f.t.Fatal(err)
	}
	w.masks.coverUnchangedSince(f.since)
	return w
}

// replace renames a new file onto path in the workspace.
func (f *watchFixture) replace(path string) {
	f.t.Helper()
	tmp := filepath.Join(f.t.TempDir(), "new")
	if err := os.WriteFile(tmp, []byte("second"), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(f.ws, path)); err != nil {
		f.t.Fatal(err)
	}
}

// touch creates a control file of the fake incus.
func (f *watchFixture) touch(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// frozen reports the fake container's state.
func (f *watchFixture) frozen() bool {
	_, err := os.Stat(filepath.Join(f.dir, "frozen"))
	return err == nil
}

// calls returns the logged incus calls, one per line.
func (f *watchFixture) calls() string {
	f.t.Helper()
	b, err := os.ReadFile(f.logPath)
	if err != nil {
		f.t.Fatalf("incus never ran: %v", err)
	}
	return string(b)
}

// changes returns the calls that freeze, change a device or unfreeze, as
// "pause", "remove", "patch" and "unfreeze".
func (f *watchFixture) changes() []string {
	f.t.Helper()
	var out []string
	for _, c := range strings.Split(f.calls(), "\n") {
		for _, k := range [][2]string{{"pause " + f.name, "pause"}, {"device remove", "remove"}, {"-X PATCH", "patch"}, {`"unfreeze"`, "unfreeze"}} {
			if strings.Contains(c, k[0]) {
				out = append(out, k[1])
			}
		}
	}
	return out
}

// wantChanges compares changes with a space-separated list.
func (f *watchFixture) wantChanges(want string) {
	f.t.Helper()
	if got := strings.Join(f.changes(), " "); got != want {
		f.t.Errorf("incus changes = %q, want %q", got, want)
	}
}

// receive returns the next value of ch, or fails after a deadline.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("no %s", what)
		panic("unreachable")
	}
}

// start runs a watcher and waits until it reads the masks. The returned stop
// also runs at the end of the test.
func (f *watchFixture) start() (stop func()) {
	f.t.Helper()
	stop = f.watcher().Start(f.t.Context())
	f.t.Cleanup(stop)
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(f.logPath)
		if strings.Contains(string(b), "config show") {
			return stop
		}
		if time.Now().After(deadline) {
			f.t.Fatal("the watcher did not read the devices")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSecretMaskWatcher_MasksAReplacedFileWhileFrozen(t *testing.T) {
	secretWatchPollPrev := secretWatchPoll
	secretWatchPoll = time.Hour // only the file event can wake it
	t.Cleanup(func() { secretWatchPoll = secretWatchPollPrev })
	f := newWatchFixture(t, "watch-rename", "conf/.env")
	f.start()

	f.replace("conf/.env")
	if got := receive(t, f.rehidden, "report"); len(got) != 1 || got[0] != "conf/.env" {
		t.Errorf("reported %q, want conf/.env", got)
	}
	f.wantChanges("pause patch unfreeze")
	calls := f.calls()
	for _, want := range []string{
		`"` + maskDeviceName("conf/.env") + `":{`, `"path":"/workspace/conf/.env"`, `"readonly":"true"`, `"shift":"true"`, `/masks/empty-file"`,
		`"config":{"` + container.SecretsRehiddenAtConfigKey + `":"`,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %s in the incus calls:\n%s", want, calls)
		}
	}
	audit, _ := filepath.Glob(filepath.Join(os.Getenv("HOME"), ".coi", "audit", "watch-rename.*.jsonl"))
	if len(audit) != 1 {
		t.Fatalf("audit logs = %q, want one", audit)
	}
	if b, _ := os.ReadFile(audit[0]); !strings.Contains(string(b), `"point":"secret_mask","resource":"conf/.env"`) || !strings.Contains(string(b), `"action":"applied"`) {
		t.Errorf("audit record = %s", b)
	}
}

func TestSecretMaskWatcher_PollsWithoutFileEvents(t *testing.T) {
	usePoll(t, 5*time.Millisecond)
	f := newWatchFixture(t, "watch-poll", ".env")
	f.start()
	f.replace(".env")
	receive(t, f.rehidden, "report")
}

// A file replaced between the container start and the watch is masked at
// once; one that was not replaced is left alone.
func TestSecretMaskWatcher_ChecksChangesBeforeItStarted(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		f := newWatchFixture(t, "watch-early-file", ".env", "other.pem")
		f.since = time.Now()
		time.Sleep(20 * time.Millisecond) // the kernel's coarse file clock
		f.replace(".env")
		f.start()
		if got := receive(t, f.rehidden, "report"); len(got) != 1 || got[0] != ".env" {
			t.Errorf("reported %q, want only .env", got)
		}
	})
	t.Run("parent directory", func(t *testing.T) {
		f := newWatchFixture(t, "watch-early-dir", "conf/.env", "new/.env")
		f.since = time.Now()
		time.Sleep(20 * time.Millisecond) // the kernel's coarse file clock
		if err := os.Rename(filepath.Join(f.ws, "conf"), filepath.Join(f.ws, "old")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(f.ws, "new"), filepath.Join(f.ws, "conf")); err != nil {
			t.Fatal(err)
		}
		f.loaded().check(t.Context())
		f.wantChanges("pause patch unfreeze")
		// The renamed directory is older than the start, so nothing tells it
		// from one that got a new entry.
		if got := receive(t, f.warned, "log line"); !strings.HasSuffix(got, ": conf/.env") {
			t.Errorf("log line = %q, want conf/.env", got)
		}
	})
	t.Run("unchanged", func(t *testing.T) {
		f := newWatchFixture(t, "watch-early-none", "conf/.env")
		f.loaded().check(t.Context())
		f.wantChanges("")
	})
}

func TestSecretMaskWatcher_InPlaceWriteKeepsTheMask(t *testing.T) {
	f := newWatchFixture(t, "watch-inplace", ".env")
	w := f.loaded()
	if err := os.WriteFile(filepath.Join(f.ws, ".env"), []byte("longer content"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.check(t.Context())
	f.wantChanges("")
}

// A deleted file has nothing to hide, and masking the path would make Incus
// create the file on the host. A new file there is masked.
func TestSecretMaskWatcher_DeletedThenCreated(t *testing.T) {
	f := newWatchFixture(t, "watch-recreate", ".env")
	w := f.loaded()
	if err := os.Remove(filepath.Join(f.ws, ".env")); err != nil {
		t.Fatal(err)
	}
	w.check(t.Context())
	f.wantChanges("")
	f.replace(".env")
	w.check(t.Context())
	f.wantChanges("pause patch unfreeze")
}

func TestSecretMaskWatcher_SeveralFilesInOneFreeze(t *testing.T) {
	f := newWatchFixture(t, "watch-several", ".env", "a.pem", "b.pem")
	w := f.loaded()
	f.replace(".env")
	f.replace("b.pem")
	w.check(t.Context())
	f.wantChanges("pause patch unfreeze")
	if got := strings.Join(receive(t, f.rehidden, "report"), " "); got != ".env b.pem" {
		t.Errorf("reported %q, want .env b.pem", got)
	}
}

// Whoever froze the container also resumes it.
func TestSecretMaskWatcher_KeepsAForeignFreeze(t *testing.T) {
	f := newWatchFixture(t, "watch-foreign", ".env")
	w := f.loaded()
	f.touch("frozen", "")
	f.replace(".env")
	w.check(t.Context())
	f.wantChanges("pause patch")
	receive(t, f.rehidden, "report")
	if !f.frozen() {
		t.Error("the watcher resumed a container it did not freeze")
	}
}

func TestSecretMaskWatcher_ReplacedAgainDuringTheChange(t *testing.T) {
	t.Run("once", func(t *testing.T) {
		f := newWatchFixture(t, "watch-again", ".env")
		w := f.loaded()
		f.replace(".env")
		f.touch("on-patch", "[ -f $d/again ] || { touch $d/again; echo third > $d/n; mv $d/n "+f.ws+"/.env; }")
		t.Setenv("d", f.dir)
		w.check(t.Context())
		f.wantChanges("pause patch patch unfreeze")
	})
	t.Run("without end", func(t *testing.T) {
		f := newWatchFixture(t, "watch-endless", ".env")
		w := f.loaded()
		f.replace(".env")
		f.touch("on-patch", "echo next > $d/n; mv $d/n "+f.ws+"/.env")
		t.Setenv("d", f.dir)
		w.check(t.Context())
		if !receive(t, f.failed, "failure") || !f.frozen() {
			t.Error("the container is not left frozen")
		}
		f.wantChanges("pause" + strings.Repeat(" patch", secretMaskAttempts))
	})
}

// A mask that cannot be set again leaves the container frozen, reported once,
// until someone resumes it.
func TestSecretMaskWatcher_FailureLeavesTheContainerFrozen(t *testing.T) {
	f := newWatchFixture(t, "watch-fail", ".env")
	w := f.loaded()
	f.touch("patch-fails", "")
	f.replace(".env")
	w.check(t.Context())
	if !receive(t, f.failed, "failure") || !f.frozen() {
		t.Error("the container is not left frozen")
	}
	calls := f.calls()
	if strings.Contains(calls, `"unfreeze"`) || !strings.Contains(calls, container.StateReasonConfigKey+"=secret_paths ") {
		t.Errorf("want no unfreeze and the secret_paths reason:\n%s", calls)
	}

	before := len(f.changes())
	w.check(t.Context())
	if got := f.changes()[before:]; len(got) != 0 || len(f.failed) != 0 {
		t.Errorf("a frozen container got %q and %d reports, want nothing", got, len(f.failed))
	}

	for _, name := range []string{"frozen", "patch-fails"} {
		if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	w.check(t.Context())
	receive(t, f.rehidden, "report after the container was resumed")
}

func TestSecretMaskWatcher_FreezeFails(t *testing.T) {
	t.Run("the mask is still set", func(t *testing.T) {
		f := newWatchFixture(t, "watch-nofreeze", ".env")
		w := f.loaded()
		f.touch("pause-fails", "")
		f.replace(".env")
		w.check(t.Context())
		f.wantChanges("pause patch")
		receive(t, f.rehidden, "report")
	})
	t.Run("nor can the mask be set", func(t *testing.T) {
		f := newWatchFixture(t, "watch-nofreeze-fail", ".env")
		w := f.loaded()
		f.touch("pause-fails", "")
		f.touch("patch-fails", "")
		f.replace(".env")
		w.check(t.Context())
		if receive(t, f.failed, "failure") {
			t.Error("reported as frozen")
		}
	})
	t.Run("only the second freeze works", func(t *testing.T) {
		f := newWatchFixture(t, "watch-freeze-late", ".env")
		w := f.loaded()
		f.touch("pause-fails", "")
		f.touch("patch-fails", "")
		f.touch("on-patch", "rm -f $d/pause-fails")
		t.Setenv("d", f.dir)
		f.replace(".env")
		w.check(t.Context())
		if !receive(t, f.failed, "failure") || !f.frozen() {
			t.Error("the container is not left frozen")
		}
	})
}

// The time of the change goes into the update of the mask, only when the host
// replaced a file for sure. The watch makes no other config change, which
// would hold up the next replacement.
func TestSecretMaskWatcher_RecordsInTheMaskUpdate(t *testing.T) {
	recorded := func(f *watchFixture) (out []bool) {
		f.t.Helper()
		if strings.Contains(f.calls(), "config set ") {
			f.t.Errorf("a config change of its own:\n%s", f.calls())
		}
		for _, c := range strings.Split(f.calls(), "\n") {
			if strings.Contains(c, "-X PATCH") {
				_, rest, ok := strings.Cut(c, `"`+container.SecretsRehiddenAtConfigKey+`":"`)
				at, _, _ := strings.Cut(rest, `"`)
				if _, err := time.Parse(time.RFC3339, at); ok && err != nil {
					f.t.Errorf("recorded time: %v", err)
				}
				out = append(out, ok)
			}
		}
		return out
	}
	t.Run("second replacement while the first is reported", func(t *testing.T) {
		f := newWatchFixture(t, "watch-record", ".env")
		w := f.loaded()
		reporting, goOn := make(chan bool), make(chan bool)
		w.OnRehidden = func([]string) { reporting <- true; <-goOn }
		defer w.reports.Wait()
		defer close(goOn)
		for range 2 {
			f.replace(".env")
			w.check(t.Context())
			receive(t, reporting, "report")
		}
		if got := recorded(f); !slices.Equal(got, []bool{true, true}) {
			t.Errorf("recorded = %v, want both", got)
		}
	})
	t.Run("one of two files may not be replaced", func(t *testing.T) {
		f := newWatchFixture(t, "watch-record-mixed", "a/.env", "b/.env")
		w := f.loaded()
		w.masks.covered = map[string]maskedFile{}
		w.masks.unsure = map[string]bool{"a/.env": true}
		w.check(t.Context())
		if got := receive(t, f.rehidden, "report"); !slices.Equal(got, []string{"b/.env"}) {
			t.Errorf("reported %q, want only b/.env", got)
		}
		if got := recorded(f); !slices.Equal(got, []bool{true}) {
			t.Errorf("recorded = %v, want one update that records it", got)
		}
	})
	t.Run("coi unfreeze", func(t *testing.T) {
		f := newWatchFixture(t, "watch-record-unfreeze", ".env")
		if err := RehideSecrets(f.name); err != nil {
			t.Fatal(err)
		}
		if got := recorded(f); !slices.Equal(got, []bool{false}) {
			t.Errorf("recorded = %v, want one update that records nothing", got)
		}
	})
}

// Someone who holds the freeze lock is changing the frozen state: the watcher
// waits for them.
func TestSecretMaskWatcher_WaitsForTheFreezeLock(t *testing.T) {
	f := newWatchFixture(t, "watch-lock", ".env")
	w := f.loaded()
	f.replace(".env")
	release := container.LockFreeze(t.Context(), f.name)
	done := make(chan struct{})
	go func() { defer close(done); w.check(t.Context()) }()
	select {
	case <-done:
		t.Error("the check did not wait for the lock")
	case <-time.After(100 * time.Millisecond):
	}
	f.wantChanges("")
	release()
	<-done
	f.wantChanges("pause patch unfreeze")
}

// A container that stopped meanwhile exposes nothing: no report, no resume.
func TestSecretMaskWatcher_ContainerStopped(t *testing.T) {
	for _, control := range []string{"pause-fails", "patch-fails"} {
		t.Run(control, func(t *testing.T) {
			f := newWatchFixture(t, "watch-stopped-"+control, ".env")
			w := f.loaded()
			f.touch(control, "")
			f.touch("status", "Stopped")
			f.replace(".env")
			w.check(t.Context())
			w.reports.Wait()
			if len(f.failed)+len(f.rehidden) != 0 {
				t.Error("a stopped container was reported")
			}
			if strings.Contains(strings.Join(f.changes(), " "), "unfreeze") {
				t.Error("a stopped container was resumed")
			}
		})
	}
}

// Resuming fails when the container was stopped or resumed by someone else
// after the change: nothing is wrong then.
func TestSecretMaskWatcher_ResumedMeanwhile(t *testing.T) {
	f := newWatchFixture(t, "watch-resumed", ".env")
	w := f.loaded()
	f.replace(".env")
	f.touch("on-patch", "rm -f $d/frozen")
	t.Setenv("d", f.dir)
	w.check(t.Context())
	receive(t, f.rehidden, "report")
	if len(f.failed)+len(f.forced) != 0 || f.frozen() {
		t.Errorf("%d failures, %d forced stops, frozen = %v", len(f.failed), len(f.forced), f.frozen())
	}
}

// Ending the watch during a change does not leave the container frozen.
func TestSecretMaskWatcher_StopFinishesTheChange(t *testing.T) {
	f := newWatchFixture(t, "watch-stop", ".env")
	w := f.loaded()
	f.replace(".env")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.check(ctx)
	f.wantChanges("pause patch unfreeze")
}

// The report of the last change is not lost when the watcher stops.
func TestSecretMaskWatcher_StopWaitsForTheReport(t *testing.T) {
	f := newWatchFixture(t, "watch-stop-report", ".env")
	w := f.watcher()
	reporting, reported := make(chan bool, 1), false
	w.OnRehidden = func([]string) {
		reporting <- true
		time.Sleep(100 * time.Millisecond)
		reported = true
	}
	f.replace(".env")
	stop := w.Start(t.Context())
	receive(t, reporting, "report")
	stop()
	if !reported {
		t.Error("stop returned before the report was done")
	}
}

func TestSecretMaskWatcher_FileTypeChanges(t *testing.T) {
	t.Run("symlink to another file", func(t *testing.T) {
		f := newWatchFixture(t, "watch-symlink", ".env")
		w := f.loaded()
		f.replace(".env.prod")
		if err := os.Remove(filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(".env.prod", filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		w.check(t.Context())
		if calls := f.calls(); !strings.Contains(calls, `"path":"/workspace/.env.prod"`) {
			t.Errorf("the target is not masked:\n%s", calls)
		}
		before := len(f.changes())
		f.replace(".env.prod")
		w.check(t.Context())
		if got := strings.Join(f.changes()[before:], " "); got != "pause patch unfreeze" {
			t.Errorf("replacing the target made %q", got)
		}
	})
	t.Run("symlink out of the workspace", func(t *testing.T) {
		f := newWatchFixture(t, "watch-outside", ".env")
		w := f.loaded()
		if err := os.Remove(filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(f.dir, filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		w.check(t.Context())
		f.wantChanges("")
	})
	t.Run("file to directory", func(t *testing.T) {
		f := newWatchFixture(t, "watch-todir", ".env")
		w := f.loaded()
		if err := os.Remove(filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(f.ws, ".env"), 0o755); err != nil {
			t.Fatal(err)
		}
		w.check(t.Context())
		if calls := f.calls(); !strings.Contains(calls, `/masks/empty-dir"`) {
			t.Errorf("a directory is not masked by the empty directory:\n%s", calls)
		}
	})
	t.Run("file below a masked directory", func(t *testing.T) {
		f := newWatchFixture(t, "watch-below", "secrets/", ".env")
		w := f.loaded()
		f.replace("secrets/env")
		if err := os.Remove(filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("secrets/env", filepath.Join(f.ws, ".env")); err != nil {
			t.Fatal(err)
		}
		w.check(t.Context())
		if calls := f.calls(); strings.Contains(calls, "secrets/env") {
			t.Errorf("a path inside the empty directory was mounted:\n%s", calls)
		}
	})
}

// A second watcher of the container waits until the first one ends.
func TestSecretMaskWatcher_OnePerContainer(t *testing.T) {
	usePoll(t, 5*time.Millisecond)
	f := newWatchFixture(t, "watch-two", ".env")
	stopFirst := f.start()
	f.start()
	f.replace(".env")
	receive(t, f.rehidden, "report")
	stopFirst()
	f.replace(".env")
	receive(t, f.rehidden, "report of the second watcher")
	if n := strings.Count(strings.Join(f.changes(), " "), "pause"); n != 2 {
		t.Errorf("%d freezes for 2 replacements", n)
	}
	for len(f.warned) > 0 {
		if m := <-f.warned; strings.Contains(m, "without its lock") {
			t.Errorf("the second watcher did not wait: %s", m)
		}
	}
}

// Incus mounts a device again only when its config changed, also when another
// process (coi unfreeze) set the mask in between.
func TestSecretMaskWatcher_EveryMaskChangesTheDevice(t *testing.T) {
	f := newWatchFixture(t, "watch-source", ".env")
	f.touch("on-patch", `src=$(grep -- "-X PATCH" $d/calls | tail -1 | sed 's/.*"source":"\([^"]*\)".*/\1/')
sed -i "s|source: .*/masks/.*|source: $src|" $d/config.yaml
`)
	t.Setenv("d", f.dir)
	w := f.loaded()
	last := "/masks/x"
	for i := range 4 {
		if i == 2 {
			if err := RehideSecrets(f.name); err != nil {
				t.Fatal(err)
			}
		} else {
			f.replace(".env")
			w.check(t.Context())
			receive(t, f.rehidden, "report")
		}
		calls := f.calls()
		_, source, _ := strings.Cut(calls[strings.LastIndex(calls, "-X PATCH"):], `"source":"`)
		source, _, _ = strings.Cut(source, `"`)
		if source == last || filepath.Base(source) != "empty-file" {
			t.Errorf("change %d: source %q after %q, want another spelling of the empty file", i, source, last)
		}
		last = source
	}
}

func TestRehideSecrets(t *testing.T) {
	f := newWatchFixture(t, "rehide", ".env")
	if err := RehideSecrets(f.name); err != nil {
		t.Fatal(err)
	}
	f.wantChanges("patch")

	f = newWatchFixture(t, "rehide-fail", ".env")
	f.touch("patch-fails", "")
	if err := RehideSecrets(f.name); err == nil || !strings.Contains(err.Error(), "no space") {
		t.Errorf("RehideSecrets = %v, want the incus error", err)
	}
}

func TestHasSecretMasks(t *testing.T) {
	newWatchFixture(t, "has-masks", ".env")
	if !container.HasSecretMasks("has-masks") {
		t.Error("HasSecretMasks = false with a mask device")
	}
	newWatchFixture(t, "has-none")
	if container.HasSecretMasks("has-none") {
		t.Error("HasSecretMasks = true without a mask device")
	}
	fakeLimitsIncusCases(t, "unreadable", "", "", "  *\"config show \"*) exit 1 ;;\n")
	if !container.HasSecretMasks("unreadable") {
		t.Error("HasSecretMasks = false for unreadable devices")
	}
}

// Both start paths of coi shell record when the masks were set, before the
// container starts: a file replaced after that is masked again.
func TestSecurityAppliedAt_IsBeforeTheStart(t *testing.T) {
	for name, start := range map[string]func(context.Context, *SetupResult, *SetupOptions, string) error{
		"applied-fresh": func(ctx context.Context, r *SetupResult, o *SetupOptions, c string) error {
			return createAndStartContainer(ctx, r, o, "img", c)
		},
		"applied-reuse": restartStoppedContainer,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws := t.TempDir()
			started := filepath.Join(t.TempDir(), "started")
			fakeLimitsIncusCases(t, name, "config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n", "",
				`  *"start `+name+`"*) sleep 0.05; touch `+started+` ;;
`)
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			opts := &SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			before := time.Now()
			ctx, cancel := context.WithCancel(t.Context())
			go func() { // what follows the start does not matter here
				defer cancel()
				for ctx.Err() == nil {
					if _, err := os.Stat(started); err == nil {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
			err := start(ctx, result, opts, name)
			cancel()
			st, statErr := os.Stat(started)
			if statErr != nil {
				t.Fatalf("not started: %v (start error: %v)", statErr, err)
			}
			if at := result.SecurityAppliedAt; at.Before(before) || !at.Before(st.ModTime()) {
				t.Errorf("SecurityAppliedAt = %v, want between %v and the start at %v", at, before, st.ModTime())
			}
		})
	}
}

// Files that no masked path goes through change all the time in a workspace:
// they must not start a check of every mask.
func TestDirWatch_ReportsOnlyNamesOnTheWayToAMask(t *testing.T) {
	f := newWatchFixture(t, "watch-names", ".env", "conf/db/pass")
	w := f.loaded()
	d, err := startDirWatch()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.add(w.masks)
	receive(t, d.events(), "event for the new names")
	quiet := func(what string) {
		t.Helper()
		select {
		case <-d.events():
			t.Errorf("an event for %s", what)
		case <-time.After(100 * time.Millisecond):
		}
	}
	d.add(w.masks)
	quiet("names it knew")
	for _, p := range []string{"journal", "conf/journal", "conf/db/journal"} {
		f.replace(p)
		if err := os.Remove(filepath.Join(f.ws, p)); err != nil {
			t.Fatal(err)
		}
	}
	quiet("other files")

	for _, p := range []string{".env", "conf/db/pass"} {
		f.replace(p)
		receive(t, d.events(), "event for "+p)
	}
	if err := os.Rename(filepath.Join(f.ws, "conf"), filepath.Join(f.ws, "old")); err != nil {
		t.Fatal(err)
	}
	receive(t, d.events(), "event for a directory above a mask")

	// .env now resolves to .env.prod, whose name was dropped before.
	f.replace(".env.prod")
	w.masks.covered[".env"] = maskedFile{secretMask: secretMask{relPath: ".env.prod"}}
	d.add(w.masks)
	receive(t, d.events(), "event for a new name")
	f.replace(".env.prod")
	receive(t, d.events(), "event for the new name's file")
}

func TestDirWatch_Record(t *testing.T) {
	event := func(wd int32, mask uint32, name string, pad int) []byte {
		b := make([]byte, unix.SizeofInotifyEvent, 64)
		binary.NativeEndian.PutUint32(b, uint32(wd))
		binary.NativeEndian.PutUint32(b[4:], mask)
		binary.NativeEndian.PutUint32(b[unix.SizeofInotifyEvent-4:], uint32(len(name)+pad))
		return append(append(b, name...), make([]byte, pad)...)
	}
	for _, tt := range []struct {
		name    string
		buf     []byte
		want    bool
		touched string
		lost    bool
	}{
		{"masked name", event(2, unix.IN_CREATE, ".env", 12), true, "conf/.env", false},
		{"other name", event(2, unix.IN_CREATE, "journal", 9), false, "", false},
		{"longer name", event(2, unix.IN_CREATE, ".env.swp", 8), false, "", false},
		{"masked name in another directory", event(1, unix.IN_CREATE, ".env", 12), false, "", false},
		{"unknown watch", event(7, unix.IN_CREATE, ".env", 12), false, "", false},
		{"masked name after another", append(event(2, unix.IN_CREATE, "journal", 9), event(2, unix.IN_CREATE, ".env", 12)...), true, "conf/.env", false},
		{"ended watch", event(2, unix.IN_IGNORED, "", 0), true, "", false},
		{"lost events", event(-1, unix.IN_Q_OVERFLOW, "", 0), true, "", true},
		{"cut off", event(2, unix.IN_CREATE, ".env.swp", 8)[:20], true, "conf/.env", false},
		{"nothing", nil, false, "", false},
	} {
		d := &dirWatch{
			dirs:  map[int32][]string{1: {"."}, 2: {"conf"}},
			onWay: map[string]bool{"conf": true, "conf/.env": true}, touched: map[string]bool{},
		}
		got := d.record(tt.buf)
		touched := ""
		for p := range d.touched {
			touched += p
		}
		if got != tt.want || touched != tt.touched || d.lost != tt.lost {
			t.Errorf("%s: record = %v, touched %q, lost %v; want %v, %q, %v", tt.name, got, touched, d.lost, tt.want, tt.touched, tt.lost)
		}
	}
}

// A path that was deleted and linked back is the same file, but its mask is
// gone.
func TestSecretMaskWatcher_SameInodeAgain(t *testing.T) {
	for _, tt := range []struct{ name, masked, moved string }{
		{"file", ".env", ".env"},
		{"directory above", "conf/db/.env", "conf"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newWatchFixture(t, "watch-relink", tt.masked, "other.pem")
			usePoll(t, 10*time.Millisecond) // for the interval only
			newDirWatch = startDirWatch
			f.start()
			time.Sleep(100 * time.Millisecond) // the first check is over
			f.wantChanges("")
			keep := filepath.Join(f.ws, "keep")
			if tt.masked == tt.moved {
				if err := os.Link(filepath.Join(f.ws, tt.masked), keep); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(f.ws, tt.masked)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Rename(filepath.Join(f.ws, tt.moved), keep); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(keep, filepath.Join(f.ws, tt.moved)); err != nil {
				t.Fatal(err)
			}
			if got := receive(t, f.rehidden, "report"); len(got) != 1 || got[0] != tt.masked {
				t.Errorf("reported %q, want %s", got, tt.masked)
			}
		})
	}
}

// A mask is on the file that a symlink names, so a new symlink to the same
// file changes nothing.
func TestSecretMaskWatcher_SameSymlinkAgain(t *testing.T) {
	f := newWatchFixture(t, "watch-symlink-again", "real.env")
	link := filepath.Join(f.ws, ".env")
	if err := os.Symlink("real.env", link); err != nil {
		t.Fatal(err)
	}
	w := f.loaded()
	w.masks.paths = []string{".env"}
	w.masks.covered = map[string]maskedFile{}
	w.masks.coverUnchangedSince(time.Now())
	d, err := startDirWatch()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	w.masks.dirs = d
	d.add(w.masks)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.env", link); err != nil {
		t.Fatal(err)
	}
	w.check(t.Context())
	f.wantChanges("")
}

// Lost events can hide such a change of any file: every mask is set again,
// but no replacement is reported.
func TestSecretMaskWatcher_LostEvents(t *testing.T) {
	f := newWatchFixture(t, "watch-lost", ".env", "other.pem")
	w := f.loaded()
	d, err := startDirWatch()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	w.masks.dirs = d
	d.lost = true
	w.check(t.Context())
	f.wantChanges("pause patch unfreeze")
	if m := receive(t, f.warned, "log line"); !strings.HasSuffix(m, ": .env, other.pem") {
		t.Errorf("log line = %q", m)
	}
	w.check(t.Context())
	f.wantChanges("pause patch unfreeze")
	f.replace(".env")
	w.check(t.Context())
	receive(t, f.rehidden, "report of a real replacement")
}

// What else sets a change time between the start and the first check: the
// masks are set again, but nothing says that the host replaced a file.
func TestSecretMaskWatcher_UnsureChangesAreNotReported(t *testing.T) {
	write := func(path string) func(*testing.T, *watchFixture) {
		return func(t *testing.T, f *watchFixture) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(f.ws, path), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tt := range []struct {
		name   string
		change func(*testing.T, *watchFixture)
	}{
		{"new file next to it", write("conf/new")},
		{"write into the file", write("conf/.env")},
		{"unknown start", func(_ *testing.T, f *watchFixture) { f.since = time.Time{} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newWatchFixture(t, "watch-unsure", "conf/.env")
			f.since = time.Now()
			time.Sleep(20 * time.Millisecond) // the kernel's coarse file clock
			tt.change(t, f)
			w := f.loaded()
			w.check(t.Context())
			w.reports.Wait()
			f.wantChanges("pause patch unfreeze")
			if len(f.rehidden) != 0 || strings.Contains(f.calls(), "secrets_rehidden") {
				t.Error("reported as replaced")
			}
			receive(t, f.warned, "log line")
			f.replace("conf/.env")
			w.check(t.Context())
			receive(t, f.rehidden, "report of a real replacement")
		})
	}
	t.Run("linked again before the first check", func(t *testing.T) {
		f := newWatchFixture(t, "watch-unsure-event", ".env")
		write(".env")(t, f)
		w := f.loaded()
		d, err := startDirWatch()
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		w.masks.dirs = d
		d.add(w.masks)
		for _, mv := range [][2]string{{".env", "keep"}, {"keep", ".env"}} {
			if err := os.Rename(filepath.Join(f.ws, mv[0]), filepath.Join(f.ws, mv[1])); err != nil {
				t.Fatal(err)
			}
		}
		w.check(t.Context())
		receive(t, f.rehidden, "report")
	})
	t.Run("replaced again during the change", func(t *testing.T) {
		f := newWatchFixture(t, "watch-unsure-then", ".env")
		f.since = time.Time{}
		f.touch("new", "x")
		f.touch("on-patch", "[ -f $d/new ] && mv $d/new "+f.ws+"/.env")
		t.Setenv("d", f.dir)
		f.loaded().check(t.Context())
		receive(t, f.rehidden, "report")
	})
}

// Incus never resumes a container that got a stop while it was frozen.
func TestSecretMaskWatcher_StopDuringTheChange(t *testing.T) {
	for _, tt := range []struct {
		name, onPatch string
		controls      []string
	}{
		{"mask set", "touch $d/stopping", nil},
		{"mask refused", "touch $d/stopping", []string{"patch-fails"}},
		{"user froze it", "touch $d/stopping", []string{"patch-fails", "frozen"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newWatchFixture(t, "watch-stopping", ".env")
			w := f.loaded()
			f.touch("on-patch", tt.onPatch)
			t.Setenv("d", f.dir)
			for _, c := range tt.controls {
				f.touch(c, "")
			}
			f.replace(".env")
			w.check(t.Context())
			receive(t, f.forced, "report of the forced stop")
			if f.frozen() || len(f.failed) != 0 {
				t.Errorf("frozen = %v, %d failures", f.frozen(), len(f.failed))
			}
		})
	}
	t.Run("only frozen by someone else", func(t *testing.T) {
		f := newWatchFixture(t, "watch-frozen-between", ".env")
		f.touch("frozen", "")
		f.touch("status-once", "Running")
		if f.watcher().stopPending(t.Context()) {
			t.Error("a frozen container without a stop would be stopped")
		}
	})
	t.Run("force fails", func(t *testing.T) {
		f := newWatchFixture(t, "watch-stopping-fails", ".env")
		w := f.loaded()
		f.touch("on-patch", "touch $d/stopping")
		f.touch("stop-fails", "")
		t.Setenv("d", f.dir)
		f.replace(".env")
		w.check(t.Context())
		if receive(t, f.failed, "failure"); !errors.Is(f.err, ErrStopPending) {
			t.Errorf("err = %v, want ErrStopPending", f.err)
		}
	})
}

// Another process can have set the mask since this one read the devices.
func TestSecretMaskWatcher_ReadsTheDevicesAtTheChange(t *testing.T) {
	f := newWatchFixture(t, "watch-reread", ".env")
	w := f.loaded()
	source, _, err := ensureMaskSources()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(f.dir, "config.yaml")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.touch("config.yaml", strings.Replace(string(b), "/masks/x", source, 1))
	f.replace(".env")
	w.check(t.Context())
	if calls := f.calls(); !strings.Contains(calls, "-X PATCH") || strings.Contains(calls, `"source":"`+source+`"`) {
		t.Errorf("the update keeps the source, so Incus would mount nothing:\n%s", calls)
	}
}
