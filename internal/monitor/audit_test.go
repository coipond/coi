package monitor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// auditTestNow is the clock the prune tests measure ages against.
var auditTestNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// auditRecord builds a JSONL record line with the given timestamp.
func auditRecord(ts string, title string) string {
	data, _ := json.Marshal(map[string]string{"timestamp": ts, "title": title})
	return string(data) + "\n"
}

// Pruning removes only entries dated before the retention; undateable lines
// are kept and the file keeps the audit writer's mode.
func TestPruneAuditFile(t *testing.T) {
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-24 * time.Hour).Format(time.RFC3339)
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	content := auditRecord(old, "old") +
		auditRecord(fresh, "fresh") +
		`{"title":"no-timestamp"}` + "\n" +
		`{"timestamp":"not-a-time","title":"bad-timestamp"}` + "\n" +
		"not json at all"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Errorf("removed %d, want 1", removed)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Contains(got, "old") {
		t.Errorf("the old entry survived pruning:\n%s", got)
	}
	for _, want := range []string{"fresh", "no-timestamp", "bad-timestamp", "not json at all"} {
		if !strings.Contains(got, want) {
			t.Errorf("pruning dropped %q:\n%s", want, got)
		}
	}
	// The file keeps the 0644 mode the audit writer uses.
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("mode after prune: %v, want 0644", info.Mode().Perm())
	}
}

// With nothing older than the retention the file is not rewritten at all.
func TestPruneAuditFile_NothingOldLeavesFileUntouched(t *testing.T) {
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	content := auditRecord(fresh, "fresh")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)

	removed, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 0 {
		t.Errorf("removed %d, want 0", removed)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) {
		t.Error("a file with nothing to prune was rewritten")
	}
}

// A dry run counts the aged entries without touching the file.
func TestPruneAuditFile_DryRunCountsWithoutRewriting(t *testing.T) {
	old := auditTestNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	content := auditRecord(old, "old")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, true)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Errorf("removed %d, want 1", removed)
	}
	data, _ := os.ReadFile(path)
	if string(data) != content {
		t.Errorf("dry run rewrote the file:\n%s", data)
	}
}

// A log that does not exist yet is a no-op, not an error.
func TestPruneAuditFile_MissingFileIsNoop(t *testing.T) {
	removed, err := PruneAuditFile(filepath.Join(t.TempDir(), "gone.jsonl"), 24*time.Hour, auditTestNow, false)
	if err != nil || removed != 0 {
		t.Errorf("got (%d, %v), want (0, nil)", removed, err)
	}
}

// Entries are appended in time order and the scan stops at the first entry
// inside the retention: an old entry out of that order, after a fresh one,
// is kept.
func TestPruneAuditFile_OldEntryAfterFreshKept(t *testing.T) {
	old := auditTestNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	content := auditRecord(fresh, "fresh") + auditRecord(old, "out-of-order")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 0 {
		t.Errorf("removed %d, want 0", removed)
	}
	data, _ := os.ReadFile(path)
	if string(data) != content {
		t.Errorf("file changed:\n%s", data)
	}
}

// A prune holds the audit mutex only for the entries appended while its tail
// was copied, the rename and the reopen: the scan and the tail copy run
// outside it, so a poll-loop write - and the auto-kill that logs its threat
// through the same mutex - is never queued behind the whole prune. The test
// measures how long the mutex stays held during a prune of a large log as a
// fraction of the prune itself, which is machine-speed independent: a plain
// write's fsync would otherwise dominate any absolute bound.
func TestAuditLogPruneDoesNotBlockWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	pad := strings.Repeat("x", 900)
	const aged, kept = 150000, 150000 // ~150 MB pruned head + ~150 MB kept tail
	for i := 0; i < aged; i++ {
		fmt.Fprintf(w, "{\"timestamp\":\"%s\",\"title\":\"a%d\",\"pad\":\"%s\"}\n", old, i, pad)
	}
	for i := 0; i < kept; i++ {
		fmt.Fprintf(w, "{\"timestamp\":\"%s\",\"title\":\"k%d\",\"pad\":\"%s\"}\n", fresh, i, pad)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	pruneStart := time.Now()
	pruned := make(chan int, 1)
	go func() {
		n, err := a.Prune(30*24*time.Hour, auditTestNow)
		if err != nil {
			t.Error(err)
		}
		pruned <- n
	}()
	time.Sleep(2 * time.Millisecond) // let the prune reach its scan
	var maxHold time.Duration
	for i := 0; i < 5; i++ {
		start := time.Now()
		a.mu.Lock()
		if held := time.Since(start); held > maxHold {
			maxHold = held
		}
		a.mu.Unlock()
		if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: auditTestNow, ContainerName: "c1"}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if n := <-pruned; n != aged {
		t.Errorf("pruned %d entries, want %d", n, aged)
	}
	pruneDur := time.Since(pruneStart)
	if maxHold > pruneDur/3 {
		t.Errorf("the audit mutex was held %v out of the %v prune; the scan and the tail copy must run outside it", maxHold, pruneDur)
	}
	// The snapshots written during the prune survived the rewrite.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(string(data), "\n"), kept+5; got != want {
		t.Errorf("the file holds %d entries after the prune, want %d", got, want)
	}
}

// Threat and policy records carry the timestamp after the 36-byte uuid id;
// the prefix window must still date them.
func TestPruneAuditFile_ThreatShapeTimestamp(t *testing.T) {
	old := auditTestNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	content := `{"id":"11111111-2222-3333-4444-555555555555","timestamp":"` + old +
		`","level":"critical","category":"network","title":"reverse shell"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		data, _ := os.ReadFile(path)
		t.Errorf("removed %d, want 1:\n%s", removed, data)
	}
}

// After a prune the AuditLog writes to the renamed file, not the replaced
// inode: it reopens its handle.
func TestAuditLogPruneReopensTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	old := auditTestNow.Add(-40 * 24 * time.Hour)
	fresh := auditTestNow.Add(-time.Hour)
	for _, ts := range []time.Time{old, fresh} {
		if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: ts, ContainerName: "c1"}); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := a.Prune(30*24*time.Hour, auditTestNow)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed %d, want 1", removed)
	}
	// A write after the prune must land in the pruned file, not the replaced
	// inode: without the reopen this snapshot is lost.
	if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: auditTestNow, ContainerName: "c1"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("file holds %d entries, want 2 (fresh + post-prune):\n%s", len(lines), data)
	}
	if strings.Contains(string(data), old.Format(time.RFC3339)) {
		t.Errorf("the old entry survived pruning:\n%s", data)
	}
}

// StartPruning prunes once at start and again on every tick, and never after
// its context is cancelled.
func TestAuditLogStartPruning(t *testing.T) {
	orig := auditPruneInterval
	auditPruneInterval = 20 * time.Millisecond
	t.Cleanup(func() { auditPruneInterval = orig })

	writeAged := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "c1.jsonl")
		old := time.Now().Add(-40 * 24 * time.Hour).Format(time.RFC3339)
		if err := os.WriteFile(path, []byte(auditRecord(old, "old")), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("prunes aged entries at start", func(t *testing.T) {
		path := writeAged(t)
		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		a.StartPruning(t.Context(), 30, nil)

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			data, _ := os.ReadFile(path)
			if len(data) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the aged entry was not pruned")
	})

	t.Run("retention 0 keeps everything", func(t *testing.T) {
		path := writeAged(t)
		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		a.StartPruning(t.Context(), 0, nil)

		time.Sleep(100 * time.Millisecond)
		data, _ := os.ReadFile(path)
		if len(data) == 0 {
			t.Fatal("retention 0 pruned the log")
		}
	})

	// The daily pass is what bounds a long-running container's log: entries
	// that age past the retention while the daemon runs must go even though
	// the start prune found nothing to do.
	t.Run("re-prunes entries aged after the start pass", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "c1.jsonl")
		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		a.StartPruning(t.Context(), 30, nil)
		time.Sleep(100 * time.Millisecond) // let the start pass run (nothing aged)

		aged := time.Now().Add(-31 * 24 * time.Hour)
		if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: aged, ContainerName: "c1"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			data, _ := os.ReadFile(path)
			if len(data) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the periodic pass did not prune the entry that aged after the start pass")
	})
	t.Run("no prune after the context is cancelled", func(t *testing.T) {
		path := writeAged(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		a.StartPruning(ctx, 30, nil)

		time.Sleep(150 * time.Millisecond) // several auditPruneInterval ticks
		data, _ := os.ReadFile(path)
		if len(data) == 0 {
			t.Fatal("StartPruning pruned although the context was already cancelled")
		}
		if temps, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.prune-*")); len(temps) != 0 {
			t.Errorf("the cancelled StartPruning left prune temps: %v", temps)
		}
	})
}

// An open AuditLog holds the sidecar lock: TryLockAuditLog reports it busy,
// and it is free again after Close.
func TestAuditLogLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLockAuditLog(path); !errors.Is(err, ErrAuditLogBusy) {
		t.Errorf("TryLockAuditLog on a held log: got %v, want ErrAuditLogBusy", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	lock, err := TryLockAuditLog(path)
	if err != nil {
		t.Errorf("TryLockAuditLog after Close: %v", err)
	} else {
		lock.Close()
	}
}

func TestAuditLogLockWaitsForRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	held, err := TryLockAuditLog(path) // stands in for a prune mid-rewrite
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		held.Close()
	}()
	start := time.Now()
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}
	defer a.Close()
	if waited := time.Since(start); waited < 200*time.Millisecond {
		t.Errorf("NewAuditLog returned after %v, before the holder released the lock", waited)
	}
	if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: auditTestNow, ContainerName: "c1"}); err != nil {
		t.Errorf("write after the wait: %v", err)
	}
}

// A starting session's policyaudit.Write appends to the log without taking
// the lock; a record that lands while coi clean copies the tail must survive
// the prune's rename, not be cut off by the size read before the copy.
func TestPruneAuditFile_CopiesEntriesAppendedDuringPrune(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := auditTestNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	var b strings.Builder
	for i := 0; i < 500; i++ {
		b.WriteString(auditRecord(old, fmt.Sprintf("aged%d", i)))
	}
	for i := 0; i < 500; i++ {
		b.WriteString(auditRecord(fresh, fmt.Sprintf("keep%d", i)))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	auditPruneHook = func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Error(err)
			return
		}
		defer f.Close()
		if _, err := f.WriteString(auditRecord(fresh, "during")); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { auditPruneHook = nil })

	n, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 500 {
		t.Errorf("pruned %d entries, want 500", n)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 501 {
		t.Errorf("the file holds %d entries after the prune, want 501 (500 kept + 1 appended mid-prune)", len(lines))
	}
	if !strings.Contains(string(data), `"during"`) {
		t.Errorf("the record appended during the prune was dropped:\n%s", lastLines(data))
	}
	if strings.Contains(string(data), "aged0") {
		t.Errorf("aged entries survived the prune")
	}
}

// lastLines keeps a test failure readable for a large file.
func lastLines(data []byte) string {
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.Join(lines, "\n")
}

func TestPruneAuditFile_DoesNotSweepTemps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(path, []byte(auditRecord(old, "old")), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, ".c2.jsonl.prune-9")
	when := time.Now().Add(-2 * time.Hour)
	if err := os.WriteFile(stale, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(stale, when, when); err != nil {
		t.Fatal(err)
	}

	if n, err := PruneAuditFile(path, 30*24*time.Hour, auditTestNow, false); err != nil || n != 1 {
		t.Fatalf("PruneAuditFile = (%d, %v), want (1, nil)", n, err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Errorf("PruneAuditFile swept another log's temp; sweeping is the caller's job, once per directory: %v", err)
	}
}

// A process killed mid-prune leaves its temp file; the next prune sweeps the
// stale ones and leaves a live prune's young temp alone.
func TestPruneRemovesStalePruneTemps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(path, []byte(auditRecord(old, "old")), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, ".c1.jsonl.prune-9")
	young := filepath.Join(dir, ".c2.jsonl.prune-8")
	for _, p := range []string{stale, young} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	when := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, when, when); err != nil {
		t.Fatal(err)
	}

	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Prune(30*24*time.Hour, auditTestNow); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale prune temp survived: %v", err)
	}
	if _, err := os.Stat(young); err != nil {
		t.Errorf("a young prune temp was removed: %v", err)
	}
}

// A daemon prunes its audit log when it starts, so a persistent container's
// log stays bounded across sessions without waiting for the daily pass.
func TestStartDaemonPrunesAuditLogAtStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	old := time.Now().Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(path, []byte(auditRecord(old, "old")), 0o644); err != nil {
		t.Fatal(err)
	}

	d, err := StartDaemon(t.Context(), DaemonConfig{
		ContainerName:         "c1",
		PollInterval:          50 * time.Millisecond,
		AuditLogPath:          path,
		AuditLogRetentionDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path)
		if !strings.Contains(string(data), old) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the daemon did not prune the aged audit entry at start")
}

// A prune still copying when its daemon stops must not replace the file
// afterwards: Close released the lock, so the next session's monitor may
// already own the path and be appending to it.
func TestAuditLogPruneAfterCloseLeavesFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	content := `{"timestamp":"` + old + `","title":"old"}` + "\n" +
		`{"timestamp":"` + fresh + `","title":"fresh"}` + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	var next *AuditLog
	auditLogPruneHook = func() {
		// The daemon stops mid-copy and the next session takes the log.
		if err := a.Close(); err != nil {
			t.Error(err)
		}
		var err error
		if next, err = NewAuditLog(path); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { auditLogPruneHook = nil })

	if _, err := a.Prune(30*24*time.Hour, auditTestNow); !errors.Is(err, errAuditLogClosed) {
		t.Errorf("Prune on a log closed mid-copy: got %v, want errAuditLogClosed", err)
	}
	auditLogPruneHook = nil
	if next == nil {
		t.Fatal("the next session's NewAuditLog failed")
	}
	defer next.Close()
	if err := next.WriteThreat(ThreatEvent{Timestamp: auditTestNow, Title: "after"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), content) || !strings.Contains(string(data), `"after"`) {
		t.Errorf("the next session's log was replaced under it:\n%s", data)
	}
	if temps, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.prune-*")); len(temps) != 0 {
		t.Errorf("the abandoned prune left temp files: %v", temps)
	}
	// Closing again is a no-op, not a double close.
	if err := a.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := a.Prune(30*24*time.Hour, auditTestNow); !errors.Is(err, errAuditLogClosed) {
		t.Errorf("Prune after Close: got %v, want errAuditLogClosed", err)
	}
}

// A lock that is never released must not hang a session start silently:
// lockAuditLog says it is waiting, then gives up.
func TestAuditLogLockWaitIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	held, err := TryLockAuditLog(path) // another live monitor for the container
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	var notice bytes.Buffer
	savedNotice, savedTimeout, savedOut := auditLockNotice, auditLockTimeout, auditLockNoticeOut
	auditLockNotice, auditLockTimeout, auditLockNoticeOut = 50*time.Millisecond, 400*time.Millisecond, &notice
	t.Cleanup(func() { auditLockNotice, auditLockTimeout, auditLockNoticeOut = savedNotice, savedTimeout, savedOut })

	start := time.Now()
	a, err := NewAuditLog(path)
	if err == nil {
		a.Close()
		t.Fatal("NewAuditLog took a lock another process holds")
	}
	if !errors.Is(err, ErrAuditLogBusy) {
		t.Errorf("got %v, want ErrAuditLogBusy", err)
	}
	if waited := time.Since(start); waited < 400*time.Millisecond || waited > 5*time.Second {
		t.Errorf("gave up after %v, want about the 400ms timeout", waited)
	}
	if !strings.Contains(notice.String(), "Waiting for audit log "+path) {
		t.Errorf("no waiting notice; got %q", notice.String())
	}
}

// The daemon's context bounds the wait too: a session torn down while its
// monitor waits for the lock stops waiting.
func TestAuditLogLockWaitEndsWithContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	held, err := TryLockAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	a, err := NewAuditLogContext(ctx, path)
	if err == nil {
		a.Close()
		t.Fatal("NewAuditLogContext took a lock another process holds")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want context.DeadlineExceeded", err)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Errorf("kept waiting %v after the context ended", waited)
	}
}
