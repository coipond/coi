//go:build linux
// +build linux

package nftmonitor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

// TestJournalReaderDoubleClose ensures calling Close() twice doesn't crash
func TestJournalReaderDoubleClose(t *testing.T) {
	// Create a minimal JournalReader without actually opening the journal
	// to test the close logic
	jr := &JournalReader{
		journal: nil, // nil journal simulates already-closed or failed state
		closed:  false,
	}

	// First close should succeed
	if err := jr.Close(); err != nil {
		t.Errorf("First close failed: %v", err)
	}

	// Second close should be a no-op (sync.Once)
	if err := jr.Close(); err != nil {
		t.Errorf("Second close should be no-op, got: %v", err)
	}

	// Third close should also be a no-op
	if err := jr.Close(); err != nil {
		t.Errorf("Third close should be no-op, got: %v", err)
	}
}

// TestJournalReaderConcurrentClose tests closing from multiple goroutines
func TestJournalReaderConcurrentClose(t *testing.T) {
	jr := &JournalReader{
		journal: nil,
		closed:  false,
	}

	var wg sync.WaitGroup
	closeCount := 100

	// Spawn multiple goroutines all trying to close
	for i := 0; i < closeCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = jr.Close()
		}()
	}

	// Wait for all to complete - should not panic
	wg.Wait()

	// Verify closed state
	jr.mu.Lock()
	if !jr.closed {
		t.Error("Expected closed to be true after concurrent closes")
	}
	if jr.journal != nil {
		t.Error("Expected journal to be nil after close")
	}
	jr.mu.Unlock()
}

// TestJournalReaderClosedFlag tests that closed flag prevents operations
func TestJournalReaderClosedFlag(t *testing.T) {
	jr := &JournalReader{
		journal: nil,
		closed:  true, // Already closed
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	msgChan := make(chan string, 10)

	// StreamLogs should return immediately when already closed
	err := jr.StreamLogs(ctx, msgChan)
	if err != nil {
		t.Errorf("StreamLogs with closed reader should return nil, got: %v", err)
	}
}

// TestJournalReaderContextCancel tests graceful shutdown on context cancel
func TestJournalReaderContextCancel(t *testing.T) {
	jr := &JournalReader{
		journal: nil,
		closed:  false,
	}

	ctx, cancel := context.WithCancel(context.Background())
	msgChan := make(chan string, 10)

	done := make(chan struct{})
	go func() {
		// This should return quickly since journal is nil
		_ = jr.StreamLogs(ctx, msgChan)
		close(done)
	}()

	// Cancel after short delay
	time.Sleep(10 * time.Millisecond)
	cancel()

	// Should complete without hanging
	select {
	case <-done:
		// Success
	case <-time.After(2 * time.Second):
		t.Fatal("StreamLogs did not return after context cancel")
	}
}

// TestLogReaderDoubleClose ensures LogReader handles double close safely
func TestLogReaderDoubleClose(t *testing.T) {
	// Create LogReader with minimal mock
	jr := &JournalReader{
		journal: nil,
		closed:  false,
	}

	lr := &LogReader{
		config:      &Config{ContainerIP: "10.0.0.1"},
		journal:     jr,
		eventChan:   make(chan *NetworkEvent, 10),
		journalChan: make(chan string, 10),
		closeOnce:   sync.Once{},
	}

	// First close
	if err := lr.Close(); err != nil {
		t.Errorf("First LogReader close failed: %v", err)
	}

	// Second close should be safe
	if err := lr.Close(); err != nil {
		t.Errorf("Second LogReader close should be no-op, got: %v", err)
	}
}

// TestLogReaderConcurrentClose tests LogReader with concurrent close calls
func TestLogReaderConcurrentClose(t *testing.T) {
	jr := &JournalReader{
		journal: nil,
		closed:  false,
	}

	lr := &LogReader{
		config:      &Config{ContainerIP: "10.0.0.1"},
		journal:     jr,
		eventChan:   make(chan *NetworkEvent, 10),
		journalChan: make(chan string, 10),
		closeOnce:   sync.Once{},
	}

	var wg sync.WaitGroup
	closeCount := 100

	for i := 0; i < closeCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = lr.Close()
		}()
	}

	// Wait for all to complete - should not panic
	wg.Wait()
}

// fakeJournal models the sd-journal cursor for the calls the reader makes.
// Its cursor states mirror sd_journal (v255 and v259): from the position
// SeekTail leaves, Previous() yields the last entry or 0 when nothing
// matches and Next() never advances, even when entries are appended later;
// from any other position, a Next() that returns 0 leaves the cursor where
// it is and finds entries appended later.
type fakeJournal struct {
	mu        sync.Mutex
	entries   []string // MESSAGE values of the matching entries
	at        string   // "head", "tail" or "at"
	idx       int      // index into entries when at == "at"
	match     string
	seekHeads int
	prevErr   error
	seekErr   error
	appended  chan struct{}
	closed    bool
}

func newFakeJournal(entries ...string) *fakeJournal {
	return &fakeJournal{entries: entries, at: "head", appended: make(chan struct{}, 1)}
}

func (f *fakeJournal) append(msg string) {
	f.mu.Lock()
	f.entries = append(f.entries, msg)
	f.mu.Unlock()
	select {
	case f.appended <- struct{}{}:
	default:
	}
}

func (f *fakeJournal) AddMatch(match string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.match = match
	return nil
}

func (f *fakeJournal) SeekTail() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = "tail"
	return nil
}

func (f *fakeJournal) SeekHead() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seekHeads++
	if f.seekErr != nil {
		return f.seekErr
	}
	f.at = "head"
	return nil
}

func (f *fakeJournal) Previous() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prevErr != nil {
		return 0, f.prevErr
	}
	switch f.at {
	case "tail":
		if len(f.entries) == 0 {
			return 0, nil // stays past the last entry
		}
		f.at, f.idx = "at", len(f.entries)-1
		return 1, nil
	case "head":
		return 0, nil
	default:
		if f.idx == 0 {
			f.at = "head"
			return 0, nil
		}
		f.idx--
		return 1, nil
	}
}

func (f *fakeJournal) Next() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.at {
	case "tail":
		return 0, nil // past the last entry: never advances
	case "head":
		if len(f.entries) == 0 {
			return 0, nil // stays at the head
		}
		f.at, f.idx = "at", 0
		return 1, nil
	default:
		if f.idx+1 >= len(f.entries) {
			return 0, nil // the cursor stays: entries appended later are found
		}
		f.idx++
		return 1, nil
	}
}

func (f *fakeJournal) Wait(timeout time.Duration) int {
	select {
	case <-f.appended:
		return sdjournal.SD_JOURNAL_APPEND
	case <-time.After(timeout):
		return sdjournal.SD_JOURNAL_NOP
	}
}

func (f *fakeJournal) GetData(field string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if field != "MESSAGE" || f.at != "at" {
		return "", fmt.Errorf("no %s at the current position", field)
	}
	return "MESSAGE=" + f.entries[f.idx], nil
}

func (f *fakeJournal) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// useFakeJournal points journalOpen at f for the duration of t.
func useFakeJournal(t *testing.T, f *fakeJournal) {
	t.Helper()
	// keep the kernel filter on whatever the developer's env sets: the
	// tests assert the match the reader adds
	t.Setenv("COI_NFT_NO_FILTER", "")
	orig := journalOpen
	journalOpen = func() (journalHandle, error) { return f, nil }
	t.Cleanup(func() { journalOpen = orig })
}

// TestNewJournalReaderSeeksHeadWhenNoEntryMatches: with no matching entry at
// start the cursor would stay past the last entry and StreamLogs would never
// deliver the first new one; the reader must rewind to the journal head and
// then deliver every entry appended after it.
func TestNewJournalReaderSeeksHeadWhenNoEntryMatches(t *testing.T) {
	fake := newFakeJournal()
	useFakeJournal(t, fake)

	jr, err := newJournalReaderInternal()
	if err != nil {
		t.Fatalf("newJournalReaderInternal: %v", err)
	}
	if fake.match != "_TRANSPORT=kernel" {
		t.Errorf("journal match = %q, want _TRANSPORT=kernel", fake.match)
	}
	if fake.seekHeads != 1 {
		t.Errorf("SeekHead called %d times, want 1 (no entry matched at start)", fake.seekHeads)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msgs := make(chan string, 10)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = jr.StreamLogs(ctx, msgs)
	}()
	// StreamLogs notices the cancel only after its Wait timeout: drain the
	// goroutine so its debugf calls cannot outlive the test.
	t.Cleanup(func() { <-done })

	fake.append("first kernel event")
	select {
	case got := <-msgs:
		if got != "first kernel event" {
			t.Errorf("delivered %q, want the entry appended after start", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the entry appended after start was never delivered")
	}

	fake.append("second kernel event")
	select {
	case got := <-msgs:
		if got != "second kernel event" {
			t.Errorf("delivered %q, want the second entry appended after start", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second entry appended after start was never delivered")
	}
}

// TestNewJournalReaderFromTailSkipsOldEntries: with matching entries present
// at start the reader keeps the tail position and delivers only entries
// appended after it, never the older ones.
func TestNewJournalReaderFromTailSkipsOldEntries(t *testing.T) {
	fake := newFakeJournal("old kernel event")
	useFakeJournal(t, fake)

	jr, err := newJournalReaderInternal()
	if err != nil {
		t.Fatalf("newJournalReaderInternal: %v", err)
	}
	if fake.seekHeads != 0 {
		t.Errorf("SeekHead called %d times, want 0 (entries matched at start)", fake.seekHeads)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msgs := make(chan string, 10)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = jr.StreamLogs(ctx, msgs)
	}()
	t.Cleanup(func() { <-done })

	fake.append("new kernel event")
	select {
	case got := <-msgs:
		if got != "new kernel event" {
			t.Errorf("delivered %q, want the entry appended after start", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the entry appended after start was never delivered")
	}
	select {
	case extra := <-msgs:
		t.Errorf("replayed an old entry: %q", extra)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestNewJournalReaderPreviousError: a failing Previous must fail the open
// instead of leaving the reader positioned nowhere and silent.
func TestNewJournalReaderPreviousError(t *testing.T) {
	fake := newFakeJournal("old kernel event")
	fake.prevErr = errors.New("journal step failed")
	useFakeJournal(t, fake)

	jr, err := newJournalReaderInternal()
	if err == nil {
		t.Fatal("newJournalReaderInternal succeeded despite a failing Previous()")
	}
	if !errors.Is(err, fake.prevErr) {
		t.Errorf("error %v does not wrap the Previous() failure", err)
	}
	if !fake.closed {
		t.Error("journal not closed after the failed open")
	}
	if jr != nil {
		t.Error("reader returned despite the failed open")
	}
}

// TestNewJournalReaderSeekHeadError: when nothing matches at start the open
// must fail if the rewind to the head fails, not stream from nowhere.
func TestNewJournalReaderSeekHeadError(t *testing.T) {
	fake := newFakeJournal()
	fake.seekErr = errors.New("journal seek failed")
	useFakeJournal(t, fake)

	jr, err := newJournalReaderInternal()
	if err == nil {
		t.Fatal("newJournalReaderInternal succeeded despite a failing SeekHead()")
	}
	if !errors.Is(err, fake.seekErr) {
		t.Errorf("error %v does not wrap the SeekHead() failure", err)
	}
	if !fake.closed {
		t.Error("journal not closed after the failed open")
	}
	if jr != nil {
		t.Error("reader returned despite the failed open")
	}
}
