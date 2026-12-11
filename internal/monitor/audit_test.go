package monitor

import (
	"bufio"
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
}

func TestAuditLogLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c1.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLockAuditLog(path); !errors.Is(err, ErrAuditLogBusy) {
		t.Errorf("TryLockAuditLog on a held log: got %v, want ErrAuditLogBusy", err)
	}
	// A second daemon must not open the log either: it would write to a file
	// whose first owner is still appending.
	origWait := auditLockWait
	auditLockWait = 50 * time.Millisecond
	t.Cleanup(func() { auditLockWait = origWait })
	if _, err := NewAuditLog(path); !errors.Is(err, ErrAuditLogBusy) {
		t.Errorf("NewAuditLog on a held log: got %v, want ErrAuditLogBusy", err)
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

// PruneAuditFile must not sweep the directory itself: coi clean calls it per
// log, and a per-file sweep makes a clean pass quadratic in the number of
// logs (measured 13 s for 3000 logs). The sweep belongs to the caller, once
// per directory.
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
