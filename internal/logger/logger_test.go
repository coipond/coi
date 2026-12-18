package logger

import (
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestNew_CreatesFiles(t *testing.T) {
	dir := t.TempDir()
	l := New("test-container", dir)
	defer l.Close()

	l.Printf("info message %d", 1)
	l.Println("info line")
	l.Errorf("error message %d", 1)
	l.Errorln("error line")

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	outData, err := os.ReadFile(l.OutPath())
	if err != nil {
		t.Fatalf("read stdout log: %v", err)
	}
	if !strings.Contains(string(outData), "info message 1") {
		t.Errorf("stdout log missing expected content: %s", outData)
	}

	errData, err := os.ReadFile(l.ErrPath())
	if err != nil {
		t.Fatalf("read stderr log: %v", err)
	}
	if !strings.Contains(string(errData), "error message 1") {
		t.Errorf("stderr log missing expected content: %s", errData)
	}
}

func TestNew_FallbackOnBadDir(t *testing.T) {
	// Point homeDir at a file so MkdirAll fails.
	f, err := os.CreateTemp("", "not-a-dir")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(f.Name())

	l := New("test-container", f.Name())
	if l == nil {
		t.Fatal("expected non-nil logger on fallback")
	}
	// Must not panic.
	l.Printf("should discard")
	l.Errorf("should discard")
	if err := l.Close(); err != nil {
		t.Fatalf("Close on discard logger: %v", err)
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	l := New("concurrent", dir)
	defer l.Close()

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			l.Printf("info %d", n)
		}(i)
		go func(n int) {
			defer wg.Done()
			l.Errorf("error %d", n)
		}(i)
	}
	wg.Wait()
}

func TestClose_Idempotent(t *testing.T) {
	dir := t.TempDir()
	l := New("idempotent", dir)
	if err := l.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// Second close must not panic or return an error about already-closed file.
	_ = l.Close()
}

// TestWriteAfterClose verifies that a write racing/following Close (e.g. the
// background IP-refresh goroutine that outlives the session — issue #372) is
// silently discarded rather than written to a now-closed fd or panicking.
func TestWriteAfterClose(t *testing.T) {
	dir := t.TempDir()
	l := New("post-close", dir)
	l.Printf("before close")
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// These must not panic and must not reach the (closed) fd.
	l.Printf("after close info")
	l.Errorf("after close warn")
	l.Println("after close println")
	l.Errorln("after close errorln")

	outData, err := os.ReadFile(l.OutPath())
	if err != nil {
		t.Fatalf("read stdout log: %v", err)
	}
	if strings.Contains(string(outData), "after close") {
		t.Errorf("post-close write reached the log file: %s", outData)
	}
	if !strings.Contains(string(outData), "before close") {
		t.Errorf("pre-close content missing: %s", outData)
	}
}

func TestNewDiscard(t *testing.T) {
	l := NewDiscard()
	if l == nil {
		t.Fatal("expected non-nil discard logger")
	}
	l.Printf("anything")
	l.Errorf("anything")
	if l.OutPath() != "" || l.ErrPath() != "" {
		t.Error("discard logger should have empty paths")
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close on discard: %v", err)
	}
}

func TestNewStderr(t *testing.T) {
	old := os.Stderr
	rp, wp, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = wp
	defer func() { os.Stderr = old }()

	l := NewStderr()
	l.Printf("info %d", 1)
	l.Errorf("error %d", 2)
	_ = wp.Close()
	data, _ := io.ReadAll(rp)

	if got, want := string(data), "info 1\nerror 2\n"; got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
}

// NewFunc routes informational lines to out and warnings to errf, each
// without the trailing newline log.Logger appends.
func TestNewFunc(t *testing.T) {
	var out, errs []string
	l := NewFunc(func(s string) { out = append(out, s) }, func(s string) { errs = append(errs, s) })
	l.Printf("info %d", 1)
	l.Println("line")
	l.Errorf("error %d", 2)

	if want := []string{"info 1", "line"}; len(out) != len(want) || out[0] != want[0] || out[1] != want[1] {
		t.Errorf("out = %q, want %q", out, want)
	}
	if want := []string{"error 2"}; len(errs) != 1 || errs[0] != want[0] {
		t.Errorf("errs = %q, want %q", errs, want)
	}
}
