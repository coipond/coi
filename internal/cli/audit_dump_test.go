package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// coi audit <container> prints the container's whole host-side log: the
// legacy single file first, then the day files oldest first.
func TestRunAuditDump_ReadsLegacyAndDays(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	audit := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"c1.jsonl":                `{"id":"legacy"}` + "\n",
		"c1.2026-12-10.jsonl":     `{"id":"d2"}` + "\n",
		"c1.2026-12-09.jsonl":     `{"id":"d1"}` + "\n",
		"c1-nft.2026-12-09.jsonl": `{"id":"nft"}` + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(audit, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := captureOutput(t, &os.Stdout, func() {
		if err := runAuditDump(context.Background(), "c1"); err != nil {
			t.Error(err)
		}
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{`{"id":"legacy"}`, `{"id":"d1"}`, `{"id":"d2"}`}
	if len(lines) != len(want) {
		t.Fatalf("dumped %d records, want %d:\n%s", len(lines), len(want), out)
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("record %d = %s, want %s", i, lines[i], w)
		}
	}
}

// A container that has only an nft log has no security audit log: coi audit
// reports it as before.
func TestRunAuditDump_OnlyNftFilesIsNoLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	audit := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "c2-nft.2026-12-09.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runAuditDump(context.Background(), "c2")
	if err == nil || !strings.Contains(err.Error(), "no audit log found for container c2") {
		t.Errorf("runAuditDump = %v, want the no-audit-log error", err)
	}
}

// Ctrl+C or SIGTERM must end `coi audit <container>` also while it prints:
// a write blocked by a paused reader ends with nil once the signal ctx is
// done, instead of waiting for the reader forever.
func TestRunAuditDump_StopsOnCancelWithPausedReader(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	auditDir := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	record := `{"id":"big","pad":"` + strings.Repeat("x", 128*1024) + `"}`
	if err := os.WriteFile(filepath.Join(auditDir, "c1.jsonl"), []byte(record+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// stdout is a pipe nobody reads: the dump blocks once it fills it.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = pw
	defer func() {
		os.Stdout = old
		pw.Close() // unblocks the abandoned write
		pr.Close()
	}()

	capacity, err := unix.FcntlInt(pr.Fd(), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runAuditDump(ctx, "c1") }()

	// Wait until the pipe is full: the dump is blocked in the write.
	// TIOCINQ is FIONREAD: the bytes waiting unread in the pipe.
	deadline := time.Now().Add(5 * time.Second)
	for {
		pending, err := unix.IoctlGetInt(int(pr.Fd()), unix.TIOCINQ)
		if err != nil {
			t.Fatal(err)
		}
		if pending >= capacity {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the dump never filled the stdout pipe")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runAuditDump after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runAuditDump stayed blocked on the paused stdout after cancel")
	}
}
