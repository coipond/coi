package monitor

import (
	"strings"
	"testing"
	"time"
	"unicode"
)

func TestWriteFilesystemReadsScope(t *testing.T) {
	tests := []struct {
		device string
		want   string
	}{
		{"252:1", "  Workspace Reads:     12.00 MB (6.00 MB/sec)\n"},
		{"", "  Container I/O Reads: 12.00 MB (6.00 MB/sec)\n"},
	}
	for _, tt := range tests {
		var sb strings.Builder
		writeFilesystem(&sb, MonitorSnapshot{Filesystem: FilesystemStats{
			Available:        true,
			WorkspaceDevice:  tt.device,
			TotalReadMB:      12,
			ReadRateMBPerSec: 6,
		}})
		if !strings.Contains(sb.String(), tt.want) {
			t.Errorf("device %q: output %q, want line %q", tt.device, sb.String(), tt.want)
		}
	}
}

func loggedSensitive(ts time.Time, action string, ev *SensitiveFileThreat) ThreatEvent {
	return ThreatEvent{
		ID:          "id-1",
		Timestamp:   ts,
		Level:       ThreatLevelHigh,
		Category:    "credential_access",
		Title:       "Sensitive file read",
		Description: "etc/shadow was read",
		Evidence:    Evidence{SensitiveFile: ev},
		Action:      action,
	}
}

func TestFormatSnapshotLoggedOnly(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	logged := []ThreatEvent{loggedSensitive(ts, "paused", &SensitiveFileThreat{
		Path: "etc/shadow", Access: "read", Pid: 7,
		Comm: "cat", ContainerPID: 42, Cmdline: "cat /etc/shadow",
	})}

	out := FormatSnapshot(MonitorSnapshot{ContainerName: "c1"}, logged)
	want := []string{
		"⚠ THREATS DETECTED: 1 high",
		"RECENT THREATS",
		"[" + ts.Local().Format("01-02 15:04:05") + "] HIGH      Sensitive file read (credential_access)",
		"etc/shadow was read",
		"File: /etc/shadow",
		"Process: cat (container pid 42): cat /etc/shadow",
		"→ Action: paused",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

// A threat both live and logged is one row: the live row, with the logged
// record's action.
func TestFormatSnapshotLiveAndLoggedMerge(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	live := ThreatEvent{ID: "live", Timestamp: ts, Level: ThreatLevelHigh, Category: "credential_access", Title: "Sensitive file read", Description: "d", Action: "pending"}
	logged := ThreatEvent{ID: "logged", Timestamp: ts.Add(-time.Minute), Level: ThreatLevelHigh, Category: "credential_access", Title: "Sensitive file read", Description: "d", Action: "paused"}

	out := FormatSnapshot(MonitorSnapshot{Threats: []ThreatEvent{live}}, []ThreatEvent{logged})
	if strings.Count(out, "Sensitive file read") != 1 {
		t.Errorf("the merged threat printed twice:\n%s", out)
	}
	if !strings.Contains(out, "→ Action: paused") {
		t.Errorf("the merged row lacks the logged action:\n%s", out)
	}
	if strings.Contains(out, "pending") {
		t.Errorf("the merged row still shows the live action:\n%s", out)
	}
}

// Live rows come first, then the logged rows the live snapshot does not show.
func TestFormatSnapshotLiveRowsFirstThenLogged(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	live := ThreatEvent{ID: "live", Timestamp: ts, Level: ThreatLevelWarning, Category: "network", Title: "Live threat", Action: "pending"}
	logged := loggedSensitive(ts.Add(-time.Hour), "logged", &SensitiveFileThreat{Path: "etc/shadow", Access: "read"})

	out := FormatSnapshot(MonitorSnapshot{Threats: []ThreatEvent{live}}, []ThreatEvent{logged})
	iLive := strings.Index(out, "Live threat")
	iLogged := strings.Index(out, "Sensitive file read")
	if iLive < 0 || iLogged < 0 || iLive > iLogged {
		t.Errorf("live row must come first (live=%d logged=%d):\n%s", iLive, iLogged, out)
	}
	if strings.Count(out, "RECENT THREATS") != 1 {
		t.Errorf("want exactly one RECENT THREATS section:\n%s", out)
	}
}

// Without logged threats the output is exactly what it was before logged
// threats existed.
func TestFormatSnapshotNilLoggedUnchanged(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	snap := MonitorSnapshot{
		Timestamp:     ts,
		ContainerName: "c1",
		Threats: []ThreatEvent{{
			ID: "live", Timestamp: ts, Level: ThreatLevelHigh,
			Title: "T", Description: "D", Action: "pending",
		}},
	}
	want := "Container: c1\nTimestamp: 2026-12-28T09:15:33Z\n" +
		"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n" +
		"⚠ THREATS DETECTED: 1 high\n\n" +
		"RECENT THREATS\n" +
		"  [09:15:33] HIGH      T\n" +
		"                      D\n" +
		"                      → Action: pending\n\n" +
		"NETWORK (0 active connections)\n  No active connections\n\n" +
		"PROCESSES\n  Not available\n\n"
	got := FormatSnapshot(snap, nil)
	if !strings.HasPrefix(got, want) {
		t.Errorf("output changed:\n got:\n%s\nwant:\n%s", got, want)
	}
	if FormatSnapshot(snap, nil) != FormatSnapshot(snap, []ThreatEvent{}) {
		t.Errorf("empty logged slice differs from nil")
	}
}

// The process line shows only the parts the record carries.
func TestFormatSnapshotProcessParts(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	tests := []struct {
		name string
		ev   *SensitiveFileThreat
		want string
	}{
		{"all", &SensitiveFileThreat{Path: "p", Comm: "cat", ContainerPID: 42, Cmdline: "cat /p"}, "Process: cat (container pid 42): cat /p"},
		{"comm only", &SensitiveFileThreat{Path: "p", Comm: "cat"}, "Process: cat"},
		{"pid only", &SensitiveFileThreat{Path: "p", ContainerPID: 42}, "Process: (container pid 42)"},
		{"cmdline only", &SensitiveFileThreat{Path: "p", Cmdline: "cat /p"}, "Process: cat /p"},
		{"none", &SensitiveFileThreat{Path: "p"}, "File: /p"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := FormatSnapshot(MonitorSnapshot{}, []ThreatEvent{loggedSensitive(ts, "logged", tt.ev)})
			if !strings.Contains(out, tt.want) {
				t.Errorf("output lacks %q:\n%s", tt.want, out)
			}
			if tt.name == "none" && strings.Contains(out, "Process:") {
				t.Errorf("a record without process parts printed a Process line:\n%s", out)
			}
		})
	}
}

// Threat fields are printed on one line, shortened: control characters and
// newlines never reach the terminal and long values are cut.
func TestFormatSnapshotThreatFieldsOneLineShortened(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	long := strings.Repeat("é", 5000)
	ev := &SensitiveFileThreat{Path: "etc/shadow\netc/passwd", Access: "read", Comm: "or\x1bgh", Cmdline: long}
	threat := loggedSensitive(ts, "logged", ev)
	threat.Title = "Ti\x9btle"
	threat.Description = "line1\nline2\x00"

	out := FormatSnapshot(MonitorSnapshot{}, []ThreatEvent{threat})

	for _, r := range out {
		if r != '\n' && unicode.IsControl(r) {
			t.Errorf("control character %#x in output:\n%s", r, out)
		}
	}
	if strings.Contains(out, "\x9b") {
		t.Errorf("raw byte 0x9b survived:\n%s", out)
	}
	if !strings.Contains(out, "line1 line2") {
		t.Errorf("newline not turned into a space:\n%s", out)
	}
	if strings.Contains(out, long) {
		t.Errorf("the 5000-rune cmdline was not cut:\n%s", out)
	}
	if !strings.Contains(out, strings.Repeat("é", threatFieldMaxRunes)) {
		t.Errorf("the cmdline was not cut at %d runes:\n%s", threatFieldMaxRunes, out)
	}
	if strings.Contains(out, strings.Repeat("é", threatFieldMaxRunes+1)) {
		t.Errorf("the cmdline cut is not at rune %d:\n%s", threatFieldMaxRunes, out)
	}
}

// The live threats of the snapshot are not changed by the merge.
func TestFormatSnapshotDoesNotChangeLiveThreats(t *testing.T) {
	ts := time.Date(2026, 12, 28, 9, 15, 33, 0, time.UTC)
	live := ThreatEvent{ID: "live", Timestamp: ts, Level: ThreatLevelHigh, Category: "credential_access", Title: "Sensitive file read", Action: "pending"}
	snap := MonitorSnapshot{Threats: []ThreatEvent{live}}
	FormatSnapshot(snap, []ThreatEvent{loggedSensitive(ts, "paused", nil)})
	if snap.Threats[0].Action != "pending" {
		t.Errorf("the live threat was changed to %q", snap.Threats[0].Action)
	}
}

// The table prints process command lines on one line, shortened.
func TestFormatSnapshotProcessCommandOneLine(t *testing.T) {
	snapshot := MonitorSnapshot{
		ContainerName: "c1",
		Timestamp:     time.Now(),
		Processes: ProcessStats{
			Available:  true,
			TotalCount: 1,
			Processes: []Process{{
				PID: 7, User: "1000",
				Command: "svc\x1b]0;label\x07\nnext line",
			}},
		},
	}
	out := FormatSnapshot(snapshot, nil)
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Errorf("control characters reached the output:\n%s", out)
	}
	if !strings.Contains(out, "svc]0;label next line") {
		t.Errorf("the command did not print on one line:\n%s", out)
	}
}

// The live threat's title and description print on one line, shortened,
// like the logged rows.
func TestFormatSnapshotLiveThreatFieldsOneLine(t *testing.T) {
	snap := MonitorSnapshot{Threats: []ThreatEvent{{
		ID: "live", Timestamp: time.Now(), Level: ThreatLevelHigh,
		Category: "network", Title: "Reverse\x1b shell\nattempt",
		Description: "conn\x07 to 1.2.3.4\nport 9",
	}}}
	out := FormatSnapshot(snap, nil)
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Errorf("control characters reached the output:\n%s", out)
	}
	if !strings.Contains(out, "Reverse shell attempt") {
		t.Errorf("the title did not print on one line:\n%s", out)
	}
	if !strings.Contains(out, "conn to 1.2.3.4 port 9") {
		t.Errorf("the description did not print on one line:\n%s", out)
	}
}
