package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	if err := HostAuditDump(context.Background(), paths, "coi-test", "coi-test", &out); err != nil {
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
	if err := copyHostAuditLines(context.Background(), in, "s1", "c1", &out); err != nil {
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
	if err := copyHostAuditLines(context.Background(), in, "", "", &out); err != nil {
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
	c := newHostAuditCopier(context.Background(), r, "", "", &out)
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
	if err := copyHostAuditLines(context.Background(), strings.NewReader(`{"id":"last"}`), "", "", &out); err != nil {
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
	if err := HostAuditDump(context.Background(), []string{legacy, day1, filepath.Join(dir, "gone.jsonl"), day2}, "s", "c", &out); err != nil {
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

// bigAuditRecord is a monitor-style record (no `type`, so it is passed
// through verbatim) larger than a Linux pipe buffer: writing it blocks while
// nobody reads.
var bigAuditRecord = `{"id":"big","pad":"` + strings.Repeat("x", 128*1024) + `"}`

// pausedWriter stands in for a reader that stopped consuming: the first
// Write blocks until release is closed. entered is closed when it begins.
type pausedWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Write blocks in the first call until release is closed, then reports the
// bytes as written.
func (w *pausedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

// stopWithPausedReader runs fn (a HostAuditTail or HostAuditDump call) and
// fails unless it returns nil within 2 seconds of the cancel that arrives
// while its first write is blocked on the paused reader.
func stopWithPausedReader(t *testing.T, fn func(ctx context.Context, out io.Writer) error) {
	t.Helper()
	w := &pausedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	defer close(w.release) // let the abandoned write finish

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- fn(ctx, w) }()

	<-w.entered // fn is inside the blocked write
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stopped with an error after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still blocked on the paused reader after the context was cancelled")
	}
}

// `coi audit --file <path>` (no --follow) stops on Ctrl+C or SIGTERM also
// while it prints: a write blocked by a paused reader ends with nil once ctx
// is done, instead of waiting for the reader forever.
func TestHostAuditTail_StopsOnCancelWithPausedReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	if err := os.WriteFile(path, []byte(bigAuditRecord+"\n"+`{"id":"after"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopWithPausedReader(t, func(ctx context.Context, out io.Writer) error {
		return HostAuditTail(ctx, path, false, "", "", out)
	})
}

// A stop during a dump's print must not print any further record: the copy
// loop checks ctx before every record, so the abandoned loop stops where
// the command stopped.
func TestHostAuditTail_NoRecordsAfterCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		sb.WriteString(`{"id":"r"}` + "\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var writes int
	var stoppedAt time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		writes++
		first := writes == 1
		mu.Unlock()
		if first {
			cancel()
			stoppedAt = time.Now()
		}
		return len(p), nil
	})
	done := make(chan error, 1)
	go func() { done <- HostAuditTail(ctx, path, false, "", "", w) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HostAuditTail after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HostAuditTail did not return after the context was cancelled")
	}
	// The loop stopped on its own, so the command returns at once; it must
	// not sit out the full write grace when nothing is in flight.
	if d := time.Since(stoppedAt); d > 400*time.Millisecond {
		t.Errorf("the command took %v to return after the loop stopped, want well under the %v write grace", d, writeGrace)
	}
	// The abandoned loop could print the rest of the file within
	// microseconds: give it a generous window to prove it prints none.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := writes
		mu.Unlock()
		if n > 1 {
			t.Fatalf("%d records printed after the stop, want only the one in flight", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// HostAuditDump honours ctx the same way: a dump blocked on a paused reader
// ends with nil on cancel.
func TestHostAuditDump_StopsOnCancelWithPausedReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.jsonl")
	if err := os.WriteFile(path, []byte(bigAuditRecord+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopWithPausedReader(t, func(ctx context.Context, out io.Writer) error {
		return HostAuditDump(ctx, []string{path}, "", "", out)
	})
}

// --follow blocked inside a write (not idle between polls) also ends with
// nil on cancel.
func TestHostAuditTail_FollowStopsOnCancelWithPausedReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	if err := os.WriteFile(path, []byte(bigAuditRecord+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopWithPausedReader(t, func(ctx context.Context, out io.Writer) error {
		return HostAuditTail(ctx, path, true, "", "", out)
	})
}

// gatedWriter stands in for a slow but live reader: every Write puts half
// its bytes out and blocks until release is closed, then completes the
// rest. entered is closed when the first Write blocks.
type gatedWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Write emits half of p, waits for release, then emits the rest.
func (w *gatedWriter) Write(p []byte) (int, error) {
	half := len(p) / 2
	w.mu.Lock()
	w.buf.Write(p[:half])
	w.mu.Unlock()
	w.once.Do(func() { close(w.entered) })
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p[half:])
	return len(p), nil
}

func (w *gatedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// A stop while a record is mid-write must not cut it in half for a reader
// that keeps consuming: the command waits for the write in flight and then
// starts no new record, so the reader receives whole records only. Only a
// reader that stays paused may get a cut record (see runUntil).
func TestStopWithLiveReaderGetsWholeRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	record := `{"id":"r","pad":"` + strings.Repeat("x", 64*1024) + `"}`
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		sb.WriteString(record + "\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct {
		name string
		fn   func(ctx context.Context, out io.Writer) error
	}{
		{"--file", func(ctx context.Context, out io.Writer) error { return HostAuditTail(ctx, path, false, "", "", out) }},
		{"dump", func(ctx context.Context, out io.Writer) error { return HostAuditDump(ctx, []string{path}, "", "", out) }},
		{"--follow", func(ctx context.Context, out io.Writer) error { return HostAuditTail(ctx, path, true, "", "", out) }},
	} {
		t.Run(mode.name, func(t *testing.T) {
			w := &gatedWriter{entered: make(chan struct{}), release: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- mode.fn(ctx, w) }()

			<-w.entered // half of the first record is out, the reader is slow
			cancel()
			select {
			case err := <-done:
				t.Fatalf("%s returned %v while the record in flight was still unwritten", mode.name, err)
			case <-time.After(100 * time.Millisecond):
			}
			close(w.release) // the reader catches up
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s after cancel: %v", mode.name, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not return after the reader caught up", mode.name)
			}
			got := strings.Split(strings.TrimSuffix(w.String(), "\n"), "\n")
			if len(got) != 1 || got[0] != record {
				t.Fatalf("%s printed %d record(s), want exactly the whole first one (last cut: %d bytes)",
					mode.name, len(got), len(got[len(got)-1]))
			}
		})
	}
}

// readerFunc adapts a function to io.Reader.
type readerFunc func(p []byte) (int, error)

// Read calls the adapted function.
func (fn readerFunc) Read(p []byte) (int, error) { return fn(p) }

// A stop that lands while a record is being read, not blocked in a write,
// must still print nothing: emit checks ctx just before the write, so the
// record read across the stop is dropped.
func TestCopyHostAuditLines_NoWriteAfterStopDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const line = `{"id":"a"}` + "\n"
	var reads int
	r := readerFunc(func(p []byte) (int, error) {
		reads++
		if reads > 1 {
			return 0, io.EOF // a lost ctx check fails the suite, not hangs it
		}
		cancel() // the stop lands mid-read
		return copy(p, line), nil
	})
	var out bytes.Buffer
	if err := copyHostAuditLines(ctx, r, "", "", &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Errorf("%d bytes printed after the stop, want none: %q", out.Len(), out.String())
	}
}

// The stop is the result: whatever the abandoned loop returns after it —
// here a write error landing during the grace wait — the command ends nil.
func TestHostAuditTail_IgnoresLoopErrorAfterStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coi-test.jsonl")
	if err := os.WriteFile(path, []byte(`{"id":"a"}`+"\n"+`{"id":"b"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var writes int
	w := writerFunc(func(p []byte) (int, error) {
		writes++
		if writes == 1 {
			cancel()
			// Land the error while the command is in its grace wait.
			time.Sleep(100 * time.Millisecond)
			return 0, errors.New("the reader broke after the stop")
		}
		return len(p), nil
	})
	done := make(chan error, 1)
	go func() { done <- HostAuditTail(ctx, path, false, "", "", w) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HostAuditTail after cancel: %v, want nil: the stop is the result", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HostAuditTail did not return after the context was cancelled")
	}
}

// A stop must end the reading too: the loop checks ctx before every read,
// so the abandoned loop does not pull the rest of the file through.
func TestCopyHostAuditLines_StopsReadingAfterCancel(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 5000; i++ {
		sb.WriteString(`{"id":"r","pad":"` + strings.Repeat("x", 1000) + `"}` + "\n")
	}
	src := strings.NewReader(sb.String())
	var reads atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := readerFunc(func(p []byte) (int, error) {
		reads.Add(1)
		return src.Read(p)
	})
	w := writerFunc(func(p []byte) (int, error) {
		cancel() // the stop lands after the first record
		return len(p), nil
	})
	if err := copyHostAuditLines(ctx, r, "", "", w); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if n := reads.Load(); n > 10 {
			t.Fatalf("%d reads after the stop, want the loop to stop reading too", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A stop mid-dump must print no further record, from the file being printed
// or from any later file: every file's copier carries the dump's ctx.
func TestHostAuditDump_NoRecordsAfterCancel(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 0; i < 25; i++ {
		sb.WriteString(`{"id":"r"}` + "\n")
	}
	day1 := filepath.Join(dir, "c.2026-12-09.jsonl")
	day2 := filepath.Join(dir, "c.2026-12-10.jsonl")
	for _, p := range []string{day1, day2} {
		if err := os.WriteFile(p, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var writes int
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		writes++
		first := writes == 1
		mu.Unlock()
		if first {
			cancel()
		}
		return len(p), nil
	})
	done := make(chan error, 1)
	go func() { done <- HostAuditDump(ctx, []string{day1, day2}, "", "", w) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HostAuditDump after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HostAuditDump did not return after the context was cancelled")
	}
	// The abandoned loop could print the rest of both files within
	// microseconds: give it a generous window to prove it prints none.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := writes
		mu.Unlock()
		if n > 1 {
			t.Fatalf("%d records printed after the stop, want only the one in flight", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A stop while the follow prints the next day's file must end it there: the
// copier of the new day carries the follow's ctx, not a fresh one.
func TestHostAuditTail_FollowNoRecordsAfterCancelInNextDay(t *testing.T) {
	dir := t.TempDir()
	day1 := auditfile.DayPath(filepath.Join(dir, "c.jsonl"), time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
	day2 := auditfile.DayPath(filepath.Join(dir, "c.jsonl"), time.Date(2000, 1, 2, 0, 0, 0, 0, time.UTC))
	appendAudit(t, day1, `{"id":"d1"}`+"\n")
	var sb strings.Builder
	for i := 0; i < 25; i++ {
		sb.WriteString(`{"id":"d2"}` + "\n")
	}
	appendAudit(t, day2, sb.String())

	var mu sync.Mutex
	var d2Writes int
	ctx, cancel := context.WithCancel(t.Context())
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		d2 := strings.Contains(string(p), `"d2"`)
		if d2 {
			d2Writes++
		}
		first := d2 && d2Writes == 1
		mu.Unlock()
		if first {
			cancel()
		}
		return len(p), nil
	})
	done := make(chan error, 1)
	go func() { done <- HostAuditTail(ctx, day1, true, "", "", w) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HostAuditTail after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HostAuditTail --follow did not return after the context was cancelled")
	}
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := d2Writes
		mu.Unlock()
		if n > 1 {
			t.Fatalf("%d next-day records printed after the stop, want only the one in flight", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// appendAudit appends text to the audit file at path, creating it if needed.
func appendAudit(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// followDays runs step inside a synctest bubble, whose fake clock starts at
// 2000-01-01 00:00 UTC, with a follower on dir/file started ten seconds
// before the end of that month's given day. The callback given to step
// advances the clock and fails unless the whole output so far is want. The
// follower must stop without an error on cancel, whatever state step leaves
// it in.
func followDays(t *testing.T, dir, file string, day int, step func(after func(d time.Duration, want ...string))) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Duration(day)*24*time.Hour - 10*time.Second)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var mu sync.Mutex
		var out bytes.Buffer
		w := writerFunc(func(p []byte) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			return out.Write(p)
		})
		done := make(chan error, 1)
		go func() { done <- HostAuditTail(ctx, filepath.Join(dir, file), true, "", "", w) }()

		step(func(d time.Duration, want ...string) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if got := strings.Fields(out.String()); strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("at %s the follower had printed %q, want %q", time.Now().UTC().Format(time.DateTime), got, want)
			}
		})

		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("HostAuditTail after cancel: %v", err)
			}
		default:
			t.Error("HostAuditTail did not return after the context was cancelled")
		}
	})
}

// A followed day file continues in the next day's file of the same log once
// that file exists, and each record is printed once.
func TestHostAuditTail_FollowContinuesInNextDay(t *testing.T) {
	for _, log := range []string{"c", "c-nft"} {
		t.Run(log, func(t *testing.T) {
			dir := t.TempDir()
			day1 := filepath.Join(dir, log+".2000-01-01.jsonl")
			day2 := filepath.Join(dir, log+".2000-01-02.jsonl")
			appendAudit(t, day1, `{"id":"d1-1"}`+"\n")
			for _, other := range []string{"c.jsonl", "other.2000-01-02.jsonl", "c-nft-x.2000-01-02.jsonl"} {
				appendAudit(t, filepath.Join(dir, other), `{"id":"OTHER"}`+"\n")
			}
			followDays(t, dir, filepath.Base(day1), 1, func(after func(time.Duration, ...string)) {
				after(0, `{"id":"d1-1"}`)
				appendAudit(t, day1, `{"id":"d1-2"}`+"\n")
				after(5*time.Second, `{"id":"d1-1"}`, `{"id":"d1-2"}`)
				// Midnight passes and no record is written for an hour.
				after(time.Hour, `{"id":"d1-1"}`, `{"id":"d1-2"}`)
				appendAudit(t, day2, `{"id":"d2-1"}`+"\n")
				after(2*time.Second, `{"id":"d1-1"}`, `{"id":"d1-2"}`, `{"id":"d2-1"}`)
				appendAudit(t, day2, `{"id":"d2-2"}`+"\n")
				after(time.Minute, `{"id":"d1-1"}`, `{"id":"d1-2"}`, `{"id":"d2-1"}`, `{"id":"d2-2"}`)
			})
		})
	}
}

// A day without records has no file: the follow goes on to the next day that
// has one, also when retention deleted the followed file in the meantime.
func TestHostAuditTail_FollowSkipsDayWithoutFile(t *testing.T) {
	dir := t.TempDir()
	day1 := filepath.Join(dir, "c.2000-01-01.jsonl")
	appendAudit(t, day1, `{"id":"d1"}`+"\n")
	followDays(t, dir, filepath.Base(day1), 2, func(after func(time.Duration, ...string)) {
		after(5*time.Second, `{"id":"d1"}`)
		if err := os.Remove(day1); err != nil {
			t.Fatal(err)
		}
		after(time.Minute, `{"id":"d1"}`)
		appendAudit(t, filepath.Join(dir, "c.2000-01-03.jsonl"), `{"id":"d3"}`+"\n")
		after(2*time.Second, `{"id":"d1"}`, `{"id":"d3"}`)
	})
}

// Records that land in the old day's file after the next file exists are
// printed, also one whose first half was read before the change.
func TestHostAuditTail_FollowPrintsLateRecordsOfOldDay(t *testing.T) {
	dir := t.TempDir()
	day1 := filepath.Join(dir, "c.2000-01-01.jsonl")
	appendAudit(t, day1, `{"id":"d1-1"}`+"\n"+`{"id":"d1`)
	followDays(t, dir, filepath.Base(day1), 1, func(after func(time.Duration, ...string)) {
		after(5*time.Second, `{"id":"d1-1"}`)
		appendAudit(t, filepath.Join(dir, "c.2000-01-02.jsonl"), `{"id":"d2-1"}`+"\n")
		after(time.Minute, `{"id":"d1-1"}`, `{"id":"d2-1"}`)
		appendAudit(t, day1, `-2"}`+"\n"+`{"id":"d1-3"}`+"\n")
		after(2*time.Second, `{"id":"d1-1"}`, `{"id":"d2-1"}`, `{"id":"d1-2"}`, `{"id":"d1-3"}`)
	})
}

// The file of a skipped day can be created after the follow went on to a
// later day: its records are printed too, until the next change of file.
func TestHostAuditTail_FollowPrintsLateFileOfSkippedDay(t *testing.T) {
	dir := t.TempDir()
	file := func(day string) string { return filepath.Join(dir, "c.2000-01-"+day+".jsonl") }
	appendAudit(t, file("01"), `{"id":"d1"}`+"\n")
	appendAudit(t, file("04"), `{"id":"d4"}`+"\n")
	followDays(t, dir, "c.2000-01-01.jsonl", 4, func(after func(time.Duration, ...string)) {
		after(0, `{"id":"d1"}`, `{"id":"d4"}`)
		appendAudit(t, file("03"), `{"id":"d3-1"}`+"\n")
		after(2*time.Second, `{"id":"d1"}`, `{"id":"d4"}`, `{"id":"d3-1"}`)
		appendAudit(t, file("02"), `{"id":"d2"}`+"\n")
		appendAudit(t, file("03"), `{"id":"d3-2"}`)
		appendAudit(t, file("04"), `{"id":"d4-2"}`+"\n")
		after(5*time.Second, `{"id":"d1"}`, `{"id":"d4"}`, `{"id":"d3-1"}`, `{"id":"d4-2"}`, `{"id":"d2"}`)
		appendAudit(t, file("05"), `{"id":"d5"}`+"\n")
		after(5*time.Second, `{"id":"d1"}`, `{"id":"d4"}`, `{"id":"d3-1"}`, `{"id":"d4-2"}`, `{"id":"d2"}`,
			`{"id":"d3-2"}`, `{"id":"d5"}`)
	})
}

// Following an older day's file prints every later day up to today, oldest
// first, then goes on with today's file. A final record without a newline is
// printed when its file is left for good. A file dated after today waits for
// its day.
func TestHostAuditTail_FollowOlderDayCatchesUp(t *testing.T) {
	dir := t.TempDir()
	appendAudit(t, filepath.Join(dir, "c.1999-12-29.jsonl"), `{"id":"a"}`)
	appendAudit(t, filepath.Join(dir, "c.1999-12-31.jsonl"), `{"id":"b"}`+"\n")
	today := filepath.Join(dir, "c.2000-01-01.jsonl")
	appendAudit(t, today, `{"id":"c"}`+"\n")
	appendAudit(t, filepath.Join(dir, "c.2000-01-02.jsonl"), `{"id":"e"}`+"\n")
	followDays(t, dir, "c.1999-12-29.jsonl", 1, func(after func(time.Duration, ...string)) {
		after(0, `{"id":"b"}`, `{"id":"a"}`, `{"id":"c"}`)
		appendAudit(t, today, `{"id":"d"}`+"\n")
		after(5*time.Second, `{"id":"b"}`, `{"id":"a"}`, `{"id":"c"}`, `{"id":"d"}`)
		after(10*time.Second, `{"id":"b"}`, `{"id":"a"}`, `{"id":"c"}`, `{"id":"d"}`, `{"id":"e"}`)
	})
}

// A stop while the follow catches up over older days ends it before the next
// file.
func TestHostAuditTail_FollowStopsDuringCatchUp(t *testing.T) {
	dir := t.TempDir()
	appendAudit(t, filepath.Join(dir, "c.2000-01-01.jsonl"), `{"id":"d1"}`+"\n")
	appendAudit(t, filepath.Join(dir, "c.2000-01-02.jsonl"), `{"id":"d2"}`+"\n")
	ctx, cancel := context.WithCancel(t.Context())
	var out bytes.Buffer
	written := make(chan struct{}, 1)
	w := writerFunc(func(p []byte) (int, error) {
		cancel()
		n, err := out.Write(p)
		written <- struct{}{}
		return n, err
	})
	if err := HostAuditTail(ctx, filepath.Join(dir, "c.2000-01-01.jsonl"), true, "", "", w); err != nil {
		t.Fatal(err)
	}
	// A stop abandons a write that is already in flight: wait for d1's to
	// land before judging what was printed.
	select {
	case <-written:
	case <-time.After(2 * time.Second):
		t.Fatal("the first record's write never completed")
	}
	if got := strings.TrimSpace(out.String()); got != `{"id":"d1"}` {
		t.Errorf("printed %q after the stop, want only the first day", got)
	}
}

// A followed file that is not a day file is followed alone across midnight:
// a recording, and the legacy single-file log.
func TestHostAuditTail_FollowOtherFileIgnoresDayFiles(t *testing.T) {
	for _, name := range []string{"session.jsonl", "c.jsonl", "c.2000-01-01.log"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			appendAudit(t, path, `{"id":"1"}`+"\n")
			for _, day := range []string{"session.2000-01-02.jsonl", "c.2000-01-02.jsonl"} {
				appendAudit(t, filepath.Join(dir, day), `{"id":"OTHER"}`+"\n")
			}
			followDays(t, dir, name, 1, func(after func(time.Duration, ...string)) {
				after(time.Minute, `{"id":"1"}`)
				appendAudit(t, path, `{"id":"2"}`+"\n")
				after(2*time.Second, `{"id":"1"}`, `{"id":"2"}`)
			})
		})
	}
}

// Agent events of the next day's file are stamped like those of the first.
func TestHostAuditTail_FollowStampsNextDayEvents(t *testing.T) {
	dir := t.TempDir()
	event := `{"ts":"2000-01-01T00:00:00Z","type":"exec","comm":"ls"}` + "\n"
	appendAudit(t, filepath.Join(dir, "c.2000-01-01.jsonl"), event)
	appendAudit(t, filepath.Join(dir, "c.2000-01-02.jsonl"), event)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	w := writerFunc(func(p []byte) (int, error) {
		defer func() {
			if strings.Count(out.String(), "\n") == 2 {
				cancel()
			}
		}()
		return out.Write(p)
	})
	if err := HostAuditTail(ctx, filepath.Join(dir, "c.2000-01-01.jsonl"), true, "sess", "cont", w); err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []string{`"sessionId":"sess"`, `"container":"cont"`} {
		if n := strings.Count(out.String(), stamp); n != 2 {
			t.Errorf("%s is on %d of 2 events: %s", stamp, n, out.String())
		}
	}
}

// A next day's file that exists but cannot be opened ends the follow with an
// error instead of skipping its records.
func TestHostAuditTail_FollowReportsUnreadableNextDay(t *testing.T) {
	dir := t.TempDir()
	appendAudit(t, filepath.Join(dir, "c.2000-01-01.jsonl"), `{"id":"d1"}`+"\n")
	loop := filepath.Join(dir, "c.2000-01-02.jsonl")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	err := HostAuditTail(ctx, filepath.Join(dir, "c.2000-01-01.jsonl"), true, "", "", &out)
	if err == nil || !strings.Contains(err.Error(), loop) {
		t.Errorf("err = %v, want the open failure of %s", err, loop)
	}
}
