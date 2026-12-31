package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/monitor"
)

// pollerLines runs a poller over dir's log (base <dir>/c.jsonl) with a
// 24-hour window and the given line prefix, and collects every line it
// hands to the callback.
func pollerLines(t *testing.T, dir, prefix string) (*HostAuditPoller, *[]string) {
	t.Helper()
	var lines []string
	p := NewHostAuditPoller(context.Background(), filepath.Join(dir, "c.jsonl"), 24*time.Hour, prefix, func(l []byte) {
		lines = append(lines, string(l))
	})
	t.Cleanup(p.Close)
	return p, &lines
}

// A missing log is not an error and yields no lines; lines written after the
// first poll arrive on the next one, a partial line only once completed, and
// a second poll adds nothing new. Lines without the prefix are skipped.
func TestHostAuditPollerReadsNewLinesIncrementally(t *testing.T) {
	dir := t.TempDir()
	p, lines := pollerLines(t, dir, "x")

	if err := p.Poll(); err != nil {
		t.Fatalf("poll of a missing log: %v", err)
	}
	if len(*lines) != 0 {
		t.Fatalf("missing log yielded %v", *lines)
	}

	base := filepath.Join(dir, "c.jsonl")
	if err := os.WriteFile(base, []byte("x:a\nskip\nx:b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:a,x:b" {
		t.Fatalf("after first write: %q, want x:a,x:b", got)
	}

	f, err := os.OpenFile(base, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("x:partial"); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:a,x:b" {
		t.Fatalf("partial line was emitted: %q", got)
	}

	if _, err := f.WriteString("done\nx:new\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:a,x:b,x:partialdone,x:new" {
		t.Fatalf("lines = %q, want x:a,x:b,x:partialdone,x:new", got)
	}
}

// A day file that appears between polls is opened and read; one older than
// the window is never opened, and one deleted between polls is dropped
// without an error.
func TestHostAuditPollerDayFiles(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	p, lines := pollerLines(t, dir, "x")

	day := auditfile.DayPath(base, time.Now())
	if err := os.WriteFile(day, []byte("x:d1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	// A new UTC day during a watch: the next poll lists the files again
	// and opens the new one.
	tomorrow := auditfile.DayPath(base, time.Now().AddDate(0, 0, 1))
	if err := os.WriteFile(tomorrow, []byte("x:d2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:d1,x:d2" {
		t.Fatalf("lines = %q, want x:d1,x:d2", got)
	}

	if err := os.Remove(tomorrow); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatalf("poll after a delete: %v", err)
	}
	if got := strings.Join(*lines, ","); got != "x:d1,x:d2" {
		t.Fatalf("lines = %q after the delete, want x:d1,x:d2", got)
	}

	// A file that appears again at a dropped path is read from its start:
	// the poller must not sit on the gone file's handle.
	if err := os.WriteFile(tomorrow, []byte("x:d3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:d1,x:d2,x:d3" {
		t.Fatalf("lines = %q after the recreate, want x:d1,x:d2,x:d3", got)
	}
}

// The same threat in two day files (a repeat across UTC midnight) shows its
// newest record: the poller scans files in the order Files lists them, not
// in map order, so the newest file's record is the one added last.
func TestHostAuditPollerScansFilesInOrder(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	now := time.Now()
	line := func(action string, ts time.Time) string {
		ev := monitor.ThreatEvent{
			ID: "id-" + action, Timestamp: ts, Level: monitor.ThreatLevelHigh,
			Category: "credential_access", Title: "Sensitive file read", Action: action,
			Evidence: monitor.Evidence{SensitiveFile: &monitor.SensitiveFileThreat{Path: "etc/shadow", Access: "read"}},
		}
		data, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return string(data) + "\n"
	}
	yesterday := auditfile.DayPath(base, now.AddDate(0, 0, -1))
	if err := os.WriteFile(yesterday, []byte(line("alerted", now.Add(-20*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	today := auditfile.DayPath(base, now)
	if err := os.WriteFile(today, []byte(line("paused", now.Add(-time.Minute))), 0o644); err != nil {
		t.Fatal(err)
	}

	// Map order is random per poll: repeat enough that a wrong order
	// cannot hide.
	for i := 0; i < 50; i++ {
		h := monitor.NewThreatHistory()
		p := NewHostAuditPoller(context.Background(), base, 24*time.Hour, monitor.ThreatRecordPrefix, h.AddRecord)
		err := p.Poll()
		p.Close()
		if err != nil {
			t.Fatal(err)
		}
		got := h.Recent(time.Now())
		if len(got) != 1 || got[0].Action != "paused" {
			t.Fatalf("poll %d: history = %+v, want the newest record (paused)", i, got)
		}
	}
}

// A file nobody wrote within the window holds no record newer than the
// window, so the poller never opens it.
func TestHostAuditPollerSkipsFilesOlderThanWindow(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	if err := os.WriteFile(base, []byte("x:old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(base, old, old); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir, "x")
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if len(*lines) != 0 {
		t.Errorf("a file older than the window was read: %v", *lines)
	}
}

// The window is per record, not per file: a file whose head is older than
// the window is opened at the cutoff, and records before it are not emitted
// even when the file's mtime is fresh. A legacy prune's rewrite is exactly
// that case: it renames an aged file into place with a fresh mtime.
func TestHostAuditPollerStartsAtTheWindow(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	now := time.Now()
	aged := now.Add(-10 * 24 * time.Hour)
	var sb strings.Builder
	// ~300 KB of aged threat lines, then one from now: the file is far
	// larger than a probe block, so the binary search does the seeking.
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&sb, `{"id":"a%d","timestamp":"%s"}`+"\n",
			i, aged.Add(time.Duration(i)*time.Second).Format(time.RFC3339))
	}
	fresh := fmt.Sprintf(`{"id":"new","timestamp":"%s"}`+"\n", now.Format(time.RFC3339))
	sb.WriteString(fresh)
	if err := os.WriteFile(base, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir, `{"id":"`)
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != strings.TrimSpace(fresh) {
		t.Fatalf("lines = %q, want only the record within the window", got)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if len(*lines) != 1 {
		t.Fatalf("the second poll re-emitted: %v", *lines)
	}
}

// A line longer than the scan buffer is never a threat record: it is
// consumed whole without a prefix verdict and the scan continues with the
// next line.
func TestHostAuditPollerSkipsOverlongLine(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	long := "x" + strings.Repeat("p", 300<<10)
	if err := os.WriteFile(base, []byte(long+"\nx:after\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir, "x")
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:after" {
		t.Fatalf("lines = %q, want only x:after", got)
	}
}

// The cutoff search must not skip in-window records: with an aged head and
// a threat record on every line of the window, the poller emits the whole
// window. The head is sized so the cutoff falls inside the first threat
// line: a search that starts at the found block, instead of one block
// earlier, loses that line.
func TestHostAuditPollerSearchKeepsEveryWindowRecord(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	now := time.Now()
	agedTS := now.Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	freshTS := now.Add(-time.Minute).UTC().Format(time.RFC3339)
	var sb strings.Builder
	for i := 0; i < 2047; i++ { // 2047 x 64 B: the head ends 32 B short of block 2
		fmt.Fprintf(&sb, `{"timestamp":"%s","x":"%020d"}`+"\n", agedTS, i)
	}
	const nThreats = 4000
	for i := 0; i < nThreats; i++ { // 65 B each: block 2 lands inside the first
		fmt.Fprintf(&sb, `{"id":"t%04d","x":"%08d","timestamp":"%s"}`+"\n", i, i, freshTS)
	}
	if err := os.WriteFile(base, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir, `{"id":"`)
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if len(*lines) != nThreats {
		t.Fatalf("emitted %d lines, want all %d window records", len(*lines), nThreats)
	}
	if !strings.HasPrefix((*lines)[0], `{"id":"t0000"`) || !strings.HasPrefix((*lines)[nThreats-1], `{"id":"t3999"`) {
		t.Errorf("first = %q, last = %q, want t0000 through t3999", (*lines)[0], (*lines)[nThreats-1])
	}
}

// A legacy prune replaces the log with a rename. The poller must resume
// after the last record it emitted: nothing twice, nothing lost.
func TestHostAuditPollerResumesAfterPrune(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	p, lines := pollerLines(t, dir, "x")

	if err := os.WriteFile(base, []byte("x:a\nx:b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	// The prune's rewrite: the same content plus what was appended during
	// the copy, renamed into place.
	tmp := base + ".prune"
	if err := os.WriteFile(tmp, []byte("x:a\nx:b\nx:c\n"), 0o644); err != nil {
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
	if got := strings.Join(*lines, ","); got != "x:a,x:b,x:c" {
		t.Fatalf("lines = %q, want x:a,x:b,x:c (no duplicates after the prune)", got)
	}
}

// When the rewrite drops the resume line itself (the poller lagged and the
// prune aged the last record out), the reader stops dropping at the end of
// the file: what is appended from then on is emitted.
func TestHostAuditPollerResumeLineGoneForGood(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	p, lines := pollerLines(t, dir, "x")

	if err := os.WriteFile(base, []byte("x:a\nx:b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	tmp := base + ".prune"
	if err := os.WriteFile(tmp, []byte("x:gone\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, base); err != nil {
		t.Fatal(err)
	}
	// One poll reopens, the next runs the resume scan: x:gone is dropped
	// (it precedes the lost resume line) and the scan ends at EOF.
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(base, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("x:new\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*lines, ","); got != "x:a,x:b,x:new" {
		t.Fatalf("lines = %q, want x:a,x:b,x:new", got)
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
	if err := os.WriteFile(base, []byte("x:good\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p, lines := pollerLines(t, dir, "x")
	err := p.Poll()
	if err == nil {
		t.Fatal("poll of an unreadable file returned no error")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %v does not name %s", err, bad)
	}
	if got := strings.Join(*lines, ","); got != "x:good" {
		t.Errorf("lines = %q, want the good file read anyway", got)
	}
}
