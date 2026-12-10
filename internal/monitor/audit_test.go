package monitor

import (
	"encoding/json"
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
