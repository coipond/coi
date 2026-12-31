package monitor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/auditfile"
)

func testThreat(level ThreatLevel, category, title, action string, ts time.Time) ThreatEvent {
	return ThreatEvent{
		ID:        "id-" + title,
		Timestamp: ts,
		Level:     level,
		Category:  category,
		Title:     title,
		Action:    action,
	}
}

func threatLine(t *testing.T, ev ThreatEvent) []byte {
	t.Helper()
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func titles(events []ThreatEvent) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Title)
	}
	return out
}

func TestThreatHistoryRecentOrdersNewestFirst(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "old-high", "paused", now.Add(-time.Hour))))
	h.AddRecord(threatLine(t, testThreat(ThreatLevelInfo, "env", "new-info", "logged", now.Add(-time.Minute))))

	got := h.Recent(now)
	want := []string{"new-info", "old-high"}
	if fmt.Sprint(titles(got)) != fmt.Sprint(want) {
		t.Errorf("Recent = %v, want %v", titles(got), want)
	}
}

// Snapshot lines, policy records, agent events and malformed lines are not
// threats and never enter the history.
func TestThreatHistoryAddRecordSkipsOtherLines(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	lines := []string{
		`{"timestamp":"2026-12-28T12:00:00Z","container":"c1","threats":[]}`,
		`{"id":"p1","timestamp":"2026-12-28T12:00:00Z","level":"info","category":"policy","title":"Network policy applied","evidence":{"policy":{"point":"network_setup"}},"action":"applied"}`,
		`{"ts":"2026-12-28T12:00:00Z","container":"c1","type":"exec","comm":"cat"}`,
		`not json`,
		`{"id":"broken"`,
		``,
	}
	for _, line := range lines {
		h.AddRecord([]byte(line))
	}
	if got := h.Recent(now); len(got) != 0 {
		t.Errorf("history holds %v, want nothing", titles(got))
	}
}

// A repeat whose action only re-alerts or re-pauses keeps the held record,
// so the row keeps the action and time of the alert that acted. Any other
// repeat replaces it.
func TestThreatHistoryRepeatKeepsActedRecord(t *testing.T) {
	now := time.Now()
	early := now.Add(-2 * time.Hour)
	same := func(action string, ts time.Time) []byte {
		return threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "Sensitive file read", action, ts))
	}

	h := NewThreatHistory()
	h.AddRecord(same("paused", early))
	h.AddRecord(same("deduplicated", now))
	h.AddRecord(same("logged (already paused)", now))

	got := h.Recent(now)
	if len(got) != 1 {
		t.Fatalf("history = %v, want one held threat", titles(got))
	}
	if got[0].Action != "paused" || !got[0].Timestamp.Equal(early) {
		t.Errorf("held threat = action %q at %v, want paused at %v", got[0].Action, got[0].Timestamp, early)
	}

	h.AddRecord(same("killed", now))
	got = h.Recent(now)
	if len(got) != 1 || got[0].Action != "killed" {
		t.Errorf("after a stronger repeat: %v, want one killed threat", titles(got))
	}
}

// A repeat of a threat nothing holds is not a row: the repeat carries no
// action of its own, only the alert that acted does.
func TestThreatHistoryDeduplicatedRepeatOfNothingHeldIsSkipped(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	h.AddRecord(threatLine(t, testThreat(ThreatLevelWarning, "network", "Rejected burst", "deduplicated", now)))
	if got := h.Recent(now); len(got) != 0 {
		t.Errorf("history = %v, want nothing", titles(got))
	}
}

// A threat first logged while the container is already paused gets its own
// row: its record says "logged (already paused)", nothing else holds that
// threat, and dropping the record would hide the threat entirely.
func TestThreatHistoryAlreadyPausedThreatsGetTheirRows(t *testing.T) {
	now := time.Now()
	file := func(path string) ThreatEvent {
		ev := testThreat(ThreatLevelHigh, "credential_access", "Sensitive file read", "logged (already paused)", now)
		ev.Evidence = Evidence{SensitiveFile: &SensitiveFileThreat{Path: path, Access: "read"}}
		return ev
	}

	// The container was running for the first threat and paused for the
	// second: the log holds "paused" and "logged (already paused)".
	h := NewThreatHistory()
	first := file("etc/shadow")
	first.Action = "paused"
	h.AddRecord(threatLine(t, first))
	h.AddRecord(threatLine(t, file("home/code/.ssh/id_rsa")))
	if got := h.Recent(now); len(got) != 2 {
		t.Errorf("running container: history = %v, want both threats", titles(got))
	}

	// The container was already frozen before both threats: both records
	// say "logged (already paused)" and both are held.
	h2 := NewThreatHistory()
	h2.AddRecord(threatLine(t, file("etc/shadow")))
	h2.AddRecord(threatLine(t, file("home/code/.ssh/id_rsa")))
	if got := h2.Recent(now); len(got) != 2 {
		t.Errorf("frozen container: history = %v, want both threats", titles(got))
	}

	// A repeat of a held threat keeps the first record and adds no row.
	h2.AddRecord(threatLine(t, file("etc/shadow")))
	if got := h2.Recent(now); len(got) != 2 {
		t.Errorf("after a repeat: history = %v, want both threats", titles(got))
	}
}

// At one level, a record that only logged a threat while the container was
// already paused is evicted before one whose alert acted: repeats of a
// threat whose acted record left the history cannot push the acted rows
// out.
func TestThreatHistoryEvictionKeepsActedRows(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	// The acted record is the oldest HIGH, then the cap in logged-only
	// records, then one more to force an eviction.
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "acted", "paused",
		now.Add(-time.Duration(threatHistoryMax+2)*time.Minute))))
	for i := 0; i < threatHistoryMax; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access",
			fmt.Sprintf("logged-%d", i), "logged (already paused)",
			now.Add(-time.Duration(threatHistoryMax-i)*time.Minute))))
	}
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "logged-new", "logged (already paused)", now)))

	names := fmt.Sprint(titles(h.Recent(now)))
	if !strings.Contains(names, "acted") {
		t.Errorf("the acted record was evicted: %v", names)
	}
	if strings.Contains(names, "logged-0") {
		t.Errorf("the oldest logged-only record survived eviction: %v", names)
	}
}

// With more distinct threats than the cap, the repeats the responder writes
// for every threat it still sees do not displace the acted records: the
// rows keep the real actions, not "deduplicated".
func TestThreatHistoryRepeatsDoNotDisplaceActedRecords(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	n := threatHistoryMax + 2
	for i := 0; i < n; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "filesystem",
			fmt.Sprintf("scan-%d", i), "alerted",
			now.Add(-time.Duration(n-i)*time.Minute))))
	}
	for round := 0; round < 3; round++ {
		for i := 0; i < n; i++ {
			h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "filesystem",
				fmt.Sprintf("scan-%d", i), "deduplicated", now)))
		}
	}

	got := h.Recent(now)
	if len(got) != threatHistoryMax {
		t.Fatalf("history holds %d, want %d", len(got), threatHistoryMax)
	}
	for _, e := range got {
		if e.Action != "alerted" {
			t.Errorf("row %q shows action %q, want the acted alert", e.Title, e.Action)
		}
	}
}

// Past the cap the lowest level goes first, oldest within it, so a burst of
// INFOs cannot push out an old HIGH.
func TestThreatHistoryEvictionDropsLowestOldestFirst(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "high-old", "logged", now.Add(-10*time.Hour))))
	for i := 0; i < threatHistoryMax-1; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelInfo, "env", fmt.Sprintf("info-%d", i), "logged", now.Add(-time.Duration(threatHistoryMax-i)*time.Hour))))
	}
	if got := h.Recent(now); len(got) != threatHistoryMax {
		t.Fatalf("history holds %d, want %d", len(got), threatHistoryMax)
	}

	h.AddRecord(threatLine(t, testThreat(ThreatLevelInfo, "env", "info-new", "logged", now)))

	got := h.Recent(now)
	if len(got) != threatHistoryMax {
		t.Fatalf("history holds %d after the 11th threat, want %d", len(got), threatHistoryMax)
	}
	names := fmt.Sprint(titles(got))
	if !strings.Contains(names, "high-old") {
		t.Errorf("the old HIGH was evicted: %v", titles(got))
	}
	if strings.Contains(names, "info-0") {
		t.Errorf("the oldest INFO survived eviction: %v", titles(got))
	}
}

// Eviction is by level before age: a CRITICAL outlives the HIGHs and a
// WARNING outlives the INFOs, even when it is the oldest held.
func TestThreatHistoryEvictionOrdersLevels(t *testing.T) {
	now := time.Now()
	h := NewThreatHistory()
	// The oldest held is the CRITICAL, then a WARNING, then INFOs.
	h.AddRecord(threatLine(t, testThreat(ThreatLevelCritical, "persistence", "critical-old", "paused", now.Add(-12*time.Hour))))
	h.AddRecord(threatLine(t, testThreat(ThreatLevelWarning, "network", "warning-old", "logged", now.Add(-11*time.Hour))))
	for i := 0; i < threatHistoryMax-1; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelInfo, "env", fmt.Sprintf("info-%d", i), "logged", now.Add(-time.Duration(threatHistoryMax-i)*time.Minute))))
	}
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "high-new", "paused", now)))

	got := h.Recent(now)
	names := fmt.Sprint(titles(got))
	if !strings.Contains(names, "critical-old") {
		t.Errorf("the CRITICAL was evicted: %v", titles(got))
	}
	if !strings.Contains(names, "warning-old") {
		t.Errorf("the WARNING was evicted: %v", titles(got))
	}
	if strings.Contains(names, "info-0") {
		t.Errorf("the oldest INFO survived eviction: %v", titles(got))
	}

	// The same between the two top levels: the oldest HIGH goes before
	// the oldest CRITICAL.
	h2 := NewThreatHistory()
	h2.AddRecord(threatLine(t, testThreat(ThreatLevelCritical, "persistence", "critical-old", "paused", now.Add(-12*time.Hour))))
	for i := 0; i < threatHistoryMax-1; i++ {
		h2.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", fmt.Sprintf("high-%d", i), "paused", now.Add(-time.Duration(threatHistoryMax-i)*time.Minute))))
	}
	h2.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "high-new", "paused", now)))

	names = fmt.Sprint(titles(h2.Recent(now)))
	if !strings.Contains(names, "critical-old") {
		t.Errorf("the CRITICAL was evicted before the HIGHs: %v", names)
	}
	if strings.Contains(names, "high-0") {
		t.Errorf("the oldest HIGH survived eviction: %v", names)
	}
}

// A threat older than the window is not shown, also when it ages out while
// a --watch runs: the same history returns it before the cutoff and not
// after.
func TestThreatHistoryRecentAgesOut(t *testing.T) {
	ts := time.Now()
	h := NewThreatHistory()
	h.AddRecord(threatLine(t, testThreat(ThreatLevelWarning, "network", "aging", "logged", ts)))

	if got := h.Recent(ts.Add(ThreatHistoryWindow)); len(got) != 1 {
		t.Errorf("at the window edge: %v, want the threat", titles(got))
	}
	if got := h.Recent(ts.Add(ThreatHistoryWindow + time.Second)); len(got) != 0 {
		t.Errorf("past the window: %v, want nothing", titles(got))
	}
}

// Aged threats are dropped when a record is added: they do not hold their
// slots against fresh threats, and a fresh record of an aged threat is held
// as that threat's own record.
func TestThreatHistoryAgedThreatsFreeTheirSlots(t *testing.T) {
	t0 := time.Now()
	h := NewThreatHistory()
	for i := 0; i < threatHistoryMax; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access",
			fmt.Sprintf("aged-%d", i), "paused", t0)))
	}
	// The watch runs on: the held threats are now older than the window.
	h.now = func() time.Time { return t0.Add(ThreatHistoryWindow + time.Hour) }
	later := t0.Add(ThreatHistoryWindow + time.Hour)

	// A fresh record of one aged threat: its acted record left with it, so
	// this record is the threat's only one and is held.
	h.AddRecord(threatLine(t, testThreat(ThreatLevelHigh, "credential_access", "aged-0", "logged (already paused)", later)))
	got := h.Recent(later)
	if len(got) != 1 || got[0].Title != "aged-0" {
		t.Fatalf("history = %v, want the aged records dropped and the fresh record held", titles(got))
	}

	// With the aged records gone, the fresh threats fit under the cap.
	for i := 0; i < 3; i++ {
		h.AddRecord(threatLine(t, testThreat(ThreatLevelWarning, "network",
			fmt.Sprintf("fresh-%d", i), "logged", later)))
	}
	if got := h.Recent(later); len(got) != 4 {
		t.Errorf("history = %v, want the fresh record and the three fresh threats", titles(got))
	}
}

// Records written by the real AuditLog are read back: a change of the JSON
// field order ThreatEvent marshals with fails this test, because the line
// prefix decides what is a threat record.
func TestThreatHistoryReadsRealAuditLog(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "c1.jsonl")
	log, err := NewAuditLog(base)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	now := time.Now()
	threat := testThreat(ThreatLevelHigh, "credential_access", "Sensitive file read", "paused", now)
	threat.Evidence = Evidence{SensitiveFile: &SensitiveFileThreat{Path: "etc/shadow", Access: "read", Pid: 7}}
	if err := log.WriteSnapshot(MonitorSnapshot{Timestamp: now, ContainerName: "c1"}); err != nil {
		t.Fatal(err)
	}
	if err := log.WriteThreat(threat); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(auditfile.DayPath(base, now))
	if err != nil {
		t.Fatal(err)
	}
	h := NewThreatHistory()
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		h.AddRecord([]byte(line))
	}

	got := h.Recent(time.Now())
	if len(got) != 1 || got[0].Title != "Sensitive file read" {
		t.Fatalf("history = %v, want the one threat the log holds", titles(got))
	}
	if got[0].Evidence.SensitiveFile == nil || got[0].Evidence.SensitiveFile.Path != "etc/shadow" {
		t.Errorf("evidence = %+v, want the sensitive file", got[0].Evidence.SensitiveFile)
	}
}
