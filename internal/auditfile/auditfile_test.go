package auditfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// DayPath names the file of t's UTC day, whatever t's own zone: a writer in
// UTC+2 at 01:00 local still appends to the previous UTC day's file.
func TestDayPathUsesUTC(t *testing.T) {
	base := filepath.Join("/home/u", ".coi", "audit", "coi-abc.jsonl")
	east := time.FixedZone("UTC+2", 2*3600)
	local := time.Date(2026, 12, 11, 1, 0, 0, 0, east) // 2026-12-10 23:00 UTC
	want := filepath.Join("/home/u", ".coi", "audit", "coi-abc.2026-12-10.jsonl")
	if got := DayPath(base, local); got != want {
		t.Errorf("DayPath = %s, want %s", got, want)
	}
}

func TestParseDayName(t *testing.T) {
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	base, got, ok := ParseDayName("coi-abc.2026-12-10.jsonl")
	if !ok || base != "coi-abc.jsonl" || !got.Equal(day) {
		t.Errorf("ParseDayName(coi-abc.2026-12-10.jsonl) = (%q, %v, %v)", base, got, ok)
	}
	base, got, ok = ParseDayName("coi-abc-nft.2026-12-10.jsonl")
	if !ok || base != "coi-abc-nft.jsonl" || !got.Equal(day) {
		t.Errorf("nft day name = (%q, %v, %v)", base, got, ok)
	}
	for _, name := range []string{
		"coi-abc.jsonl",            // the legacy single file
		"coi-abc.2026-13-01.jsonl", // month 13 is not a day
		"coi-abc.2026-02-30.jsonl", // February 30 is not a day
		".coi-abc.jsonl.lock",      // the lock sidecar
		".coi-abc.jsonl.prune-1",   // a prune temp
		"coi-abc.2026-12-10.jsonl.tmp",
		".jsonl",
	} {
		if b, d, ok := ParseDayName(name); ok {
			t.Errorf("ParseDayName(%q) = (%q, %v, true), want ok false", name, b, d)
		}
	}
}

// Aged cuts at the day boundary: the whole day must have passed the cutoff.
func TestAged(t *testing.T) {
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	if !Aged(day, day.Add(24*time.Hour)) {
		t.Error("a day ending exactly at the cutoff must be aged")
	}
	if Aged(day, day.Add(24*time.Hour-time.Nanosecond)) {
		t.Error("a day ending after the cutoff must be kept")
	}
	if !Aged(day, day.Add(48*time.Hour)) {
		t.Error("a day ending before the cutoff must be aged")
	}
}

// Files lists the legacy file first, then the day files oldest first, and
// never the day files of another container or the nft log of a plain base.
func TestFiles(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c.jsonl")
	names := []string{
		"c.jsonl",
		"c.2026-12-11.jsonl",
		"c.2026-12-09.jsonl",
		"c.2026-12-10.jsonl",
		"c-nft.2026-12-09.jsonl", // another log's day file
		"c.2026-12-08.jsonl.tmp", // not a log file
		"c.nope.jsonl",           // not a day
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Files(base)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		base,
		filepath.Join(dir, "c.2026-12-09.jsonl"),
		filepath.Join(dir, "c.2026-12-10.jsonl"),
		filepath.Join(dir, "c.2026-12-11.jsonl"),
	}
	if len(got) != len(want) {
		t.Fatalf("Files = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Files[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	// With no legacy file the day files stand alone; with neither, empty.
	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	got, err = Files(base)
	if err != nil || len(got) != 3 {
		t.Errorf("Files without legacy = (%v, %v), want 3 day files", got, err)
	}
	if err := os.Remove(filepath.Join(dir, "c.2026-12-09.jsonl")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"c.2026-12-10.jsonl", "c.2026-12-11.jsonl"} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	got, err = Files(filepath.Join(dir, "gone.jsonl"))
	if err != nil || len(got) != 0 {
		t.Errorf("Files of an absent log = (%v, %v), want empty", got, err)
	}

	// A base with glob metacharacters must not pull in another log's day
	// file: the glob "c[1].*.jsonl" matches c1.2026-12-09.jsonl, which
	// belongs to the log c1.jsonl.
	if err := os.WriteFile(filepath.Join(dir, "c1.2026-12-09.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = Files(filepath.Join(dir, "c[1].jsonl"))
	if err != nil || len(got) != 0 {
		t.Errorf("Files with a glob-metacharacter base = (%v, %v), want empty", got, err)
	}
}

// CountLines counts newline-terminated records; a torn final line without a
// newline is not counted.
func TestCountLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.2026-12-10.jsonl")
	if err := os.WriteFile(path, []byte("{}\n{}\n{"), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := CountLines(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("CountLines = %d, want 2", n)
	}
	if _, err := CountLines(filepath.Join(t.TempDir(), "gone.jsonl")); err == nil {
		t.Error("CountLines of a missing file must fail")
	}
}

// DayPattern spells the day file's name with the day left as a placeholder.
func TestDayPattern(t *testing.T) {
	got := DayPattern("/home/u/.coi/audit/coi-abc.jsonl")
	want := "/home/u/.coi/audit/coi-abc.<YYYY-MM-DD>.jsonl"
	if got != want {
		t.Errorf("DayPattern = %s, want %s", got, want)
	}
}
