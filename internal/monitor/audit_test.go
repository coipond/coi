package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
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

// A legacy prune holds the audit mutex only to read the closed flag and the
// open day: the scan and the copy of the kept tail run outside it, so a
// poll-loop write - and the auto-kill that logs its threat through the same
// mutex - is never queued behind the whole rewrite. The test measures how
// long the mutex stays held during a prune of a large legacy log as a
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

	// Park the prune inside its rewrite so the writes below are certain to
	// race it, not trail it.
	entered, release := make(chan struct{}), make(chan struct{})
	auditPruneHook = func() { close(entered); <-release }
	t.Cleanup(func() { auditPruneHook = nil })

	pruneStart := time.Now()
	pruned := make(chan error, 1)
	go func() { pruned <- a.Prune(30*24*time.Hour, auditTestNow) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the prune never reached its rewrite")
	}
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
	}
	close(release)
	if err := <-pruned; err != nil {
		t.Fatal(err)
	}
	pruneDur := time.Since(pruneStart)
	if maxHold > pruneDur/3 {
		t.Errorf("the audit mutex was held %v out of the %v prune; the scan and the tail copy must run outside it", maxHold, pruneDur)
	}
	// The legacy rewrite dropped the aged head and kept the fresh tail...
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(string(data), "\n"), kept; got != want {
		t.Errorf("the legacy log holds %d entries after the prune, want %d", got, want)
	}
	// ...and the snapshots written during the prune went to the day file.
	dayFile := auditfile.DayPath(path, auditNow())
	data, err = os.ReadFile(dayFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(string(data), "\n"), 5; got != want {
		t.Errorf("the day file holds %d entries, want %d", got, want)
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

// The audit log writes into the file of the current UTC day and, when the
// day turns, opens the new day's file and closes the old one: a write after
// midnight lands in the new file, not the one the log opened with.
func TestAuditLogRotatesAtDayChange(t *testing.T) {
	orig := auditNow
	t.Cleanup(func() { auditNow = orig })
	day1 := time.Date(2026, 12, 10, 23, 59, 59, 0, time.UTC)
	auditNow = func() time.Time { return day1 }

	path := filepath.Join(t.TempDir(), "c1.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: day1, ContainerName: "c1"}); err != nil {
		t.Fatal(err)
	}
	oldFile := a.file

	auditNow = func() time.Time { return day1.Add(2 * time.Second) } // 00:00:01 UTC
	if err := a.WriteThreat(ThreatEvent{Timestamp: auditNow(), Title: "after midnight"}); err != nil {
		t.Fatal(err)
	}

	d1, d2 := auditfile.DayPath(path, day1), auditfile.DayPath(path, day1.Add(2*time.Second))
	if d1 == path || d2 == path {
		t.Fatalf("records went to the legacy path: %s, %s", d1, d2)
	}
	for _, want := range []struct {
		file  string
		title string
	}{
		{d1, "c1"},
		{d2, "after midnight"},
	} {
		data, err := os.ReadFile(want.file)
		if err != nil {
			t.Fatalf("%s: %v", want.file, err)
		}
		if n := strings.Count(string(data), "\n"); n != 1 {
			t.Errorf("%s holds %d records, want 1:\n%s", want.file, n, data)
		}
	}
	// The old day's fd is closed: the log holds only the new day's file.
	if _, err := oldFile.Stat(); err == nil {
		t.Error("the previous day file was left open")
	}
}

// When the new day's file cannot be opened, the record still goes to the
// still-open old file (evidence is never dropped) and the open error is
// reported; the next write tries the new day again.
func TestAuditLogRotationOpenFailureKeepsOldFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: a read-only directory does not stop the open")
	}
	orig := auditNow
	t.Cleanup(func() { auditNow = orig })
	day1 := time.Date(2026, 12, 10, 23, 59, 59, 0, time.UTC)
	auditNow = func() time.Time { return day1 }

	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: day1, ContainerName: "c1"}); err != nil {
		t.Fatal(err)
	}

	auditNow = func() time.Time { return day1.Add(2 * time.Second) }
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	err = a.WriteSnapshot(MonitorSnapshot{Timestamp: auditNow(), ContainerName: "c1"})
	if err == nil {
		os.Chmod(dir, 0o755)
		t.Fatal("the write through a read-only directory reported no error")
	}
	data, err := os.ReadFile(auditfile.DayPath(path, day1))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != 2 {
		t.Errorf("the record lost its way instead of staying in the old day file: %d records", n)
	}
	// The next write retries the new day and lands there once it can.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteSnapshot(MonitorSnapshot{Timestamp: auditNow(), ContainerName: "c1"}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(auditfile.DayPath(path, auditNow()))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != 1 {
		t.Errorf("the retry did not open the new day file: %d records", n)
	}
}

// Prune deletes the day files whose whole day has aged past the retention -
// the boundary day exactly at the cutoff goes, the day ending after it stays
// - and never the file the log holds open, even when that day has aged. The
// legacy single-file log is still rewritten by the prune.
func TestAuditLogPruneDeletesAgedDayFiles(t *testing.T) {
	orig := auditNow
	t.Cleanup(func() { auditNow = orig })
	auditNow = func() time.Time { return auditTestNow }

	dir := t.TempDir()
	base := filepath.Join(dir, "c1.jsonl")
	now := auditTestNow                                            // 2026-12-10 12:00 UTC; retention 30d -> cutoff 2026-11-10 12:00
	aged := []string{"c1.2026-11-01.jsonl", "c1.2026-11-09.jsonl"} // 11-09 ends 11-10 00:00: aged
	kept := []string{"c1.2026-11-10.jsonl", "c1.2026-12-09.jsonl"} // end after the cutoff
	for _, n := range append(aged, kept...) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(auditRecord("x", "x")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	legacy := auditTestNow.Add(-40 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(base, []byte(auditRecord(legacy, "old")+auditRecord(fresh, "fresh")), 0o644); err != nil {
		t.Fatal(err)
	}

	a, err := NewAuditLog(base) // opens c1.2026-12-10.jsonl
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Prune(30*24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	for _, n := range aged {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("aged day file %s survived the prune", n)
		}
	}
	for _, n := range kept {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("day file %s was deleted: %v", n, err)
		}
	}
	if _, err := os.Stat(auditfile.DayPath(base, now)); err != nil {
		t.Errorf("the open day file was deleted: %v", err)
	}
	data, _ := os.ReadFile(base)
	if strings.Contains(string(data), "old") || !strings.Contains(string(data), "fresh") {
		t.Errorf("the legacy log was not pruned right:\n%s", data)
	}

	// The open file is never deleted, even when its own day has aged: a
	// daemon suspended across the retention keeps writing to it.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	auditNow = func() time.Time { return now.Add(-35 * 24 * time.Hour) }
	b, err := NewAuditLog(base) // opens the aged c1.2026-11-05.jsonl
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	auditNow = func() time.Time { return now }
	if err := b.Prune(24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(auditfile.DayPath(base, now.Add(-35*24*time.Hour))); err != nil {
		t.Errorf("the open day file was deleted although this log holds it: %v", err)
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

	// The daily pass is what bounds a long-running container's log: a day
	// that ages past the retention while the daemon runs must go even
	// though the start pass found nothing to do.
	t.Run("re-prunes a day aged after the start pass", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "c1.jsonl")
		a, err := NewAuditLog(path)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		a.StartPruning(t.Context(), 30, nil)
		time.Sleep(100 * time.Millisecond) // let the start pass run (nothing aged)

		aged := time.Now().Add(-31 * 24 * time.Hour)
		dayFile := auditfile.DayPath(path, aged)
		if err := os.WriteFile(dayFile, []byte(auditRecord(aged.Format(time.RFC3339), "aged")), 0o644); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(dayFile); os.IsNotExist(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the periodic pass did not delete the day file that aged after the start pass")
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
	if err := a.Prune(30*24*time.Hour, auditTestNow); err != nil {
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

// Close during a running legacy prune is bounded and safe: it tells the
// rewrite to abandon, and waits for it to stop - never for the rename, which
// must not land after Close released the lock. A parked prune holds Close
// (the rename could still race the lock release); once it resumes it
// abandons, and the abandoned rewrite leaves the log whole. A Prune after
// Close reports the closed log and touches nothing.
func TestAuditLogCloseAbandonsRunningPrune(t *testing.T) {
	orig := auditNow
	t.Cleanup(func() { auditNow = orig })
	auditNow = func() time.Time { return auditTestNow }

	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	content := auditRecord(old, "old") + auditRecord(fresh, "fresh")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	auditPruneHook = func() { close(entered); <-release }
	t.Cleanup(func() { auditPruneHook = nil })
	pruned := make(chan error, 1)
	go func() { pruned <- a.Prune(30*24*time.Hour, auditTestNow) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the prune never reached its rewrite")
	}
	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	select {
	case <-closed:
		t.Fatal("Close returned while the prune was parked mid-rewrite: its rename could still land after the lock release")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close outlasted the resumed prune: the abandon does not stop the rewrite")
	}
	if err := <-pruned; err != nil {
		t.Errorf("Prune: %v", err)
	}
	// The abandoned rewrite left the log whole: nothing was renamed, every
	// line is still there.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "old") || !strings.Contains(string(data), "fresh") {
		t.Errorf("the abandoned prune did not leave the log whole:\n%s", data)
	}
	if err := a.Prune(30*24*time.Hour, auditTestNow); !errors.Is(err, errAuditLogClosed) {
		t.Errorf("Prune after Close: got %v, want errAuditLogClosed", err)
	}
	data2, _ := os.ReadFile(path)
	if string(data2) != string(data) {
		t.Errorf("the Prune after Close touched the files:\n%s", data2)
	}
	// Closing again is a no-op, not a double close.
	if err := a.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

// The bound is real on a large log: Close during the tail copy returns long
// before the rewrite could finish, and the log stays whole - without the
// abandon, Close returns only after the rename and the aged entry is gone.
func TestAuditLogCloseDuringLargePruneKeepsLogWhole(t *testing.T) {
	orig := auditNow
	t.Cleanup(func() { auditNow = orig })
	auditNow = func() time.Time { return auditTestNow }

	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	fresh := auditTestNow.Add(-time.Hour).Format(time.RFC3339)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	fmt.Fprint(w, auditRecord(old, "old"))
	pad := strings.Repeat("x", 200)
	for i := 0; i < 300_000; i++ { // ~70 MB kept tail
		fmt.Fprintf(w, `{"timestamp":"%s","title":"k%d","pad":"%s"}`+"\n", fresh, i, pad)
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

	pruned := make(chan error, 1)
	go func() { pruned <- a.Prune(30*24*time.Hour, auditTestNow) }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		temps, _ := filepath.Glob(filepath.Join(dir, ".c1.jsonl.prune-*"))
		if len(temps) > 0 {
			break // the rewrite is copying the kept tail
		}
		if time.Now().After(deadline) {
			t.Fatal("the prune never started its rewrite")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close took %v during the rewrite, want it bounded well under the rewrite's own time", d)
	}
	if err := <-pruned; err != nil {
		t.Errorf("Prune: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "old") {
		t.Error("the prune renamed over the log despite Close: the aged entry is gone")
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, ".c1.jsonl.prune-*")); len(temps) > 0 {
		t.Errorf("the abandoned prune left its temp file: %v", temps)
	}
}

// A stop that is already closed ends the tail copy before it copies: Close
// must not wait for a multi-gigabyte copy to finish, so the copy checks
// stop between chunks, not only after the whole tail.
func TestNewAuditPruneTempAbandonsStoppedCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c1.jsonl")
	data := strings.Repeat("y", 8*1024*1024) // well past one 64 KB chunk
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	stop := make(chan struct{})
	close(stop)
	tmp, err := newAuditPruneTemp(src, path, 0, int64(len(data)), stop)
	if !errors.Is(err, errAuditPruneAborted) {
		t.Errorf("tail copy of a stopped prune: got (%v, %v), want errAuditPruneAborted", tmp, err)
	}
	if tmp != nil {
		tmp.Close()
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, ".c1.jsonl.prune-*")); len(temps) > 0 {
		t.Errorf("the abandoned copy left its temp file: %v", temps)
	}
}

// A fully aged multi-gigabyte log costs the scan a full read, so a stop
// that is already closed must end it, not let it run to the last line.
func TestScanAuditPruneAbandonsStoppedScan(t *testing.T) {
	old := auditTestNow.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString(auditRecord(old, "x"))
	}
	stop := make(chan struct{})
	close(stop)
	_, _, err := scanAuditPrune(strings.NewReader(b.String()), auditTestNow.Add(-30*24*time.Hour), stop)
	if !errors.Is(err, errAuditPruneAborted) {
		t.Errorf("scan of a stopped prune: got %v, want errAuditPruneAborted", err)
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
	savedNotice, savedTimeout := auditLockNotice, auditLockTimeout
	auditLockNotice, auditLockTimeout = 50*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { auditLockNotice, auditLockTimeout = savedNotice, savedTimeout })

	var waits []string
	start := time.Now()
	a, err := NewAuditLogContext(context.Background(), path, func(p string) { waits = append(waits, p) })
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
	if len(waits) != 1 || waits[0] != path {
		t.Errorf("onWait calls: got %q, want exactly one for %s", waits, path)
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
	a, err := NewAuditLogContext(ctx, path, nil)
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
