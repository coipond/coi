package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
)

// pollerLines runs a poller over dir's log (base <dir>/c.jsonl) with a
// 24-hour window and collects every line it hands to the callback.
func pollerLines(t *testing.T, dir string) (*HostAuditPoller, *[]string) {
	t.Helper()
	var lines []string
	p := NewHostAuditPoller(context.Background(), filepath.Join(dir, "c.jsonl"), 24*time.Hour, func(l []byte) {
		lines = append(lines, string(l))
	})
	t.Cleanup(p.Close)
	return p, &lines
}

// A missing log is not an error and yields no lines; lines written after the
// first poll arrive on the next one, a partial line only once completed, and
// a second poll adds nothing new.
func TestHostAuditPollerReadsNewLinesIncrementally(t *testing.T) {
	dir := t.TempDir()
	p, lines := pollerLines(t, dir)

	if err := p.Poll(); err != nil {
		t.Fatalf("poll of a missing log: %v", err)
	}
	if len(*lines) != 0 {
		t.Fatalf("missing log yielded %v", *lines)
	}

	base := filepath.Join(dir, "c.jsonl")
	if err := os.WriteFile(base, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "a,b" {
		t.Fatalf("after first write: %q, want a,b", got)
	}

	f, err := os.OpenFile(base, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("partial"); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "a,b" {
		t.Fatalf("partial line was emitted: %q", got)
	}

	if _, err := f.WriteString("done\nnew\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "a,b,partialdone,new" {
		t.Fatalf("lines = %q, want a,b,partialdone,new", got)
	}
}

// A day file that appears between polls is opened and read; one older than
// the window is never opened, and one deleted between polls is dropped
// without an error.
func TestHostAuditPollerDayFiles(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	p, lines := pollerLines(t, dir)

	day := auditfile.DayPath(base, time.Now())
	if err := os.WriteFile(day, []byte("d1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	// A new UTC day during a watch: the next poll lists the files again
	// and opens the new one.
	tomorrow := auditfile.DayPath(base, time.Now().AddDate(0, 0, 1))
	if err := os.WriteFile(tomorrow, []byte("d2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "d1,d2" {
		t.Fatalf("lines = %q, want d1,d2", got)
	}

	if err := os.Remove(tomorrow); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatalf("poll after a delete: %v", err)
	}
	if got := strings.Join(*lines, ","); got != "d1,d2" {
		t.Fatalf("lines = %q after the delete, want d1,d2", got)
	}

	// A file that appears again at a dropped path is read from its start:
	// the poller must not sit on the gone file's handle.
	if err := os.WriteFile(tomorrow, []byte("d3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "d1,d2,d3" {
		t.Fatalf("lines = %q after the recreate, want d1,d2,d3", got)
	}
}

// A file nobody wrote within the window holds no record newer than the
// window, so the poller never opens it.
func TestHostAuditPollerSkipsFilesOlderThanWindow(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	if err := os.WriteFile(base, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(base, old, old); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir)
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if len(*lines) != 0 {
		t.Errorf("a file older than the window was read: %v", *lines)
	}
}

// A legacy prune replaces the log with a rename. The poller must resume
// after the last line it read: nothing twice, nothing lost.
func TestHostAuditPollerResumesAfterPrune(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	p, lines := pollerLines(t, dir)

	if err := os.WriteFile(base, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	// The prune's rewrite: the same content plus what was appended during
	// the copy, renamed into place.
	tmp := base + ".prune"
	if err := os.WriteFile(tmp, []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, base); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "a,b,c" {
		t.Fatalf("lines = %q, want a,b,c (no duplicates after the prune)", got)
	}
}

// A file that cannot be read is reported while the other files of the log
// are still read. A directory named like a day file stands in for an
// unreadable file: opening it succeeds and reading it fails (chmod would
// not: the tests may run as root).
func TestHostAuditPollerUnreadableFileStillJoinsOthers(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	bad := auditfile.DayPath(base, time.Now().AddDate(0, 0, -1))
	if err := os.Mkdir(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, []byte("good\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir)
	err := p.Poll()
	if err == nil {
		t.Fatal("poll of an unreadable file returned no error")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %v does not name %s", err, bad)
	}
	if got := strings.Join(*lines, ","); got != "good" {
		t.Errorf("lines = %q, want the good file read anyway", got)
	}
}
