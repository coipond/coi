package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/monitor"
)

// `coi audit` (dump mode) reads the log the monitor writes: the legacy file
// and the day files, oldest first. Its threat events and snapshots carry no
// `type` field, which ParseLine rejects: the dump prints them whole rather
// than dropping them silently.
func TestHostAuditTail_MonitorRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	log, err := monitor.NewAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	threat := monitor.ThreatEvent{
		ID:        "threat-1",
		Timestamp: time.Now(),
		Level:     monitor.ThreatLevelCritical,
		Category:  "network",
		Title:     "Metadata endpoint access",
		Action:    "killed",
	}
	if err := log.WriteThreat(threat); err != nil {
		t.Fatal(err)
	}
	if err := log.WriteSnapshot(monitor.MonitorSnapshot{Timestamp: time.Now(), ContainerName: "coi-test"}); err != nil {
		t.Fatal(err)
	}
	log.Close()

	paths, err := auditfile.Files(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := HostAuditDump(paths, "coi-test", "coi-test", &out); err != nil {
		t.Fatalf("HostAuditDump: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 records (threat + snapshot), got %d:\n%s", len(lines), out.String())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, lines[0])
	}
	if got["id"] != "threat-1" || got["level"] != "critical" || got["action"] != "killed" {
		t.Errorf("threat event not passed through intact: %s", lines[0])
	}
}

// A recording made with `coi audit --follow` (agent schema) is still decoded
// and stamped; non-JSON noise is kept as an agent.stderr audit event.
func TestHostAuditTail_AgentEventsAndNoise(t *testing.T) {
	in := strings.NewReader(`{"ts":"2026-01-01T00:00:00Z","type":"exec","pid":7,"comm":"sh"}` + "\n" +
		"bash: some stderr noise\n" +
		`{"ts":"2026-01-01T00:00:01Z","type":"audit","msg":"m","raw":"type=EXECVE"}` + "\n")
	var out bytes.Buffer
	if err := copyHostAuditLines(in, "s1", "c1", &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 events, got %d:\n%s", len(lines), out.String())
	}
	for _, ln := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.SessionID != "s1" || ev.Container != "c1" {
			t.Errorf("agent event not stamped: %s", ln)
		}
	}
	var noise Event
	if err := json.Unmarshal([]byte(lines[1]), &noise); err != nil {
		t.Fatal(err)
	}
	if noise.Type != TypeAudit || noise.Msg != "agent.stderr" || noise.Raw != "bash: some stderr noise" {
		t.Errorf("non-JSON line not kept as agent.stderr: %s", lines[1])
	}
}

// A monitor snapshot lists every process's command line, so a single record
// can exceed bufio.Scanner's token cap; it must still be printed rather than
// aborting the whole dump with "token too long".
func TestCopyHostAuditLines_OversizedRecord(t *testing.T) {
	big := `{"container":"c","pad":"` + strings.Repeat("x", 2*1024*1024) + `"}`
	in := strings.NewReader(big + "\n" + `{"id":"after"}` + "\n")
	var out bytes.Buffer
	if err := copyHostAuditLines(in, "", "", &out); err != nil {
		t.Fatalf("oversized record aborted the dump: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || lines[0] != big || lines[1] != `{"id":"after"}` {
		t.Errorf("want the oversized record and the next one, got %d lines", len(lines))
	}
}

// In --follow mode a record the monitor is mid-way through writing at EOF must
// be held until its newline arrives, not split into two halves and dropped.
func TestHostAuditCopier_PartialLineAcrossPolls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	w, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	var out bytes.Buffer
	c := newHostAuditCopier(r, "", "", &out)
	if _, err := w.WriteString(`{"id":"t-1","le`); err != nil {
		t.Fatal(err)
	}
	if err := c.drain(); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("partial line emitted early: %q", out.String())
	}
	if _, err := w.WriteString(`vel":"high"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := c.drain(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != `{"id":"t-1","level":"high"}` {
		t.Errorf("record split across polls was not reassembled: %q", got)
	}
}

// A dump (no --follow) still prints a final record with no trailing newline.
func TestCopyHostAuditLines_FinalLineWithoutNewline(t *testing.T) {
	var out bytes.Buffer
	if err := copyHostAuditLines(strings.NewReader(`{"id":"last"}`), "", "", &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != `{"id":"last"}` {
		t.Errorf("final unterminated record dropped: %q", got)
	}
}

// A prune replaces the log with a rename; a `coi audit --follow` still
// running must notice and follow the new file, not sit on the replaced inode
// and go silent.
func TestHostAuditTail_FollowReopensAfterPrune(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coi-test.jsonl")
	if err := os.WriteFile(path, []byte(`{"timestamp":"before","title":"BEFORE"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var out bytes.Buffer
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return out.Write(p)
	})
	has := func(s string) bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(out.String(), s)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- HostAuditTail(ctx, path, true, "", "", w) }()

	deadline := time.Now().Add(5 * time.Second)
	for !has("BEFORE") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !has("BEFORE") {
		t.Fatal("the follower never printed the pre-prune record")
	}

	// The prune's rename: a rewritten file (aged head dropped) moved over the
	// path, then the daemon appends to it again.
	tmp := filepath.Join(dir, "pruned.jsonl")
	if err := os.WriteFile(tmp, []byte(`{"timestamp":"before","title":"BEFORE"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(`{"timestamp":"after","title":"AFTER"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	f.Close()

	deadline = time.Now().Add(5 * time.Second)
	for !has("AFTER") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !has("AFTER") {
		t.Fatalf("the follower stayed on the replaced inode and missed the post-prune record: %q", out.String())
	}
	if strings.Count(out.String(), "BEFORE") != 1 {
		t.Errorf("the pre-prune record was re-emitted after the reopen: %q", out.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("HostAuditTail after cancel: %v", err)
	}
}

// writerFunc adapts a function to io.Writer.
type writerFunc func(p []byte) (int, error)

// Write calls the adapted function.
func (fn writerFunc) Write(p []byte) (int, error) { return fn(p) }

// HostAuditDump prints every file in the order given: the legacy file
// before the day files, each file whole before the next. A file that
// vanished between listing and open is skipped, and a final record without
// a trailing newline is flushed per file, not swallowed by the next file's
// first line.
func TestHostAuditDump(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "c.jsonl")
	day1 := filepath.Join(dir, "c.2026-12-09.jsonl")
	day2 := filepath.Join(dir, "c.2026-12-10.jsonl")
	for _, f := range []struct{ path, content string }{
		{legacy, `{"id":"legacy-1"}` + "\n"},
		{day1, `{"id":"d1-1"}` + "\n" + `{"id":"d1-2"}`}, // no trailing newline
		{day2, `{"id":"d2-1"}` + "\n"},
	} {
		if err := os.WriteFile(f.path, []byte(f.content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := HostAuditDump([]string{legacy, day1, filepath.Join(dir, "gone.jsonl"), day2}, "s", "c", &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{`{"id":"legacy-1"}`, `{"id":"d1-1"}`, `{"id":"d1-2"}`, `{"id":"d2-1"}`}
	if len(lines) != len(want) {
		t.Fatalf("dumped %d records, want %d:\n%s", len(lines), len(want), out.String())
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("record %d = %s, want %s", i, lines[i], w)
		}
	}

	// The dump equals the concatenation of the per-file HostAuditTail dumps.
	var each bytes.Buffer
	for _, p := range []string{legacy, day1, day2} {
		if err := HostAuditTail(context.Background(), p, false, "s", "c", &each); err != nil {
			t.Fatal(err)
		}
	}
	if each.String() != out.String() {
		t.Errorf("the dump differs from the per-file dumps:\n%s\nvs\n%s", out.String(), each.String())
	}
}

// `coi audit --file <path> --follow` stops on Ctrl+C or SIGTERM: the follow
// loop returns nil once ctx is done, also while it waits for new data.
func TestHostAuditTail_FollowStopsOnCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	if err := os.WriteFile(path, []byte(`{"id":"threat-1"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- HostAuditTail(ctx, path, true, "coi-test", "coi-test", &out) }()

	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HostAuditTail after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HostAuditTail --follow did not return after the context was cancelled")
	}
	if !strings.Contains(out.String(), `"threat-1"`) {
		t.Errorf("the existing record should be printed before the stop, got %q", out.String())
	}
}
