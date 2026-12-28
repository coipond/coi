package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/monitor"
)

// writeLoggedThreat appends one threat record to the container's legacy
// audit log, as the session monitor writes it.
func writeLoggedThreat(t *testing.T, container, title, action string) {
	t.Helper()
	auditDir := filepath.Join(os.Getenv("HOME"), ".coi", "audit")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	record := monitor.ThreatEvent{
		ID:          "id-" + title,
		Timestamp:   time.Now(),
		Level:       monitor.ThreatLevelHigh,
		Category:    "credential_access",
		Title:       title,
		Description: "etc/shadow was read",
		Evidence: monitor.Evidence{SensitiveFile: &monitor.SensitiveFileThreat{
			Path: "etc/shadow", Access: "read", Pid: 7,
		}},
		Action: action,
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(auditDir, container+".jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}

// A watch frame shows a threat logged between two frames: the reader polls
// incrementally, it is not rebuilt per frame.
func TestShowMonitorListsThreatLoggedBetweenFrames(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	reader := newLoggedThreatReader(ctx, "c1")
	defer reader.close()
	collector := monitor.NewCollector("c1", "", "", nil)
	detector := monitor.NewDetector(1e9, 1e9)

	first := captureOutput(t, &os.Stdout, func() {
		if err := showMonitor(ctx, collector, detector, reader); err != nil {
			t.Error(err)
		}
	})
	if strings.Contains(first, "RECENT THREATS") {
		t.Errorf("the first frame lists threats with none logged:\n%s", first)
	}

	writeLoggedThreat(t, "c1", "Sensitive file read", "paused")

	second := captureOutput(t, &os.Stdout, func() {
		if err := showMonitor(ctx, collector, detector, reader); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(second, "RECENT THREATS") || !strings.Contains(second, "Sensitive file read") {
		t.Errorf("the second frame lacks the logged threat:\n%s", second)
	}
}

// coi monitor prints the logged threat in text output and not in JSON.
func TestMonitorCommandTextShowsLoggedThreatJSONDoesNot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "config.toml"),
		[]byte("[network]\nmode = \"open\"\n\n[monitoring]\nenabled = true\nfile_read_threshold_mb = 1000000.0\nfile_read_rate_mb_per_sec = 1000000.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeMonitorIncus(t, "coi-a1b2c3d4-1")
	writeLoggedThreat(t, "coi-a1b2c3d4-1", "Sensitive file read", "paused")

	text := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "monitor", "coi-a1b2c3d4-1"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(text, "RECENT THREATS") || !strings.Contains(text, "Sensitive file read") {
		t.Errorf("text output lacks the logged threat:\n%s", text)
	}

	out := captureOutput(t, &os.Stdout, func() {
		if err := executeArgs(t, "monitor", "coi-a1b2c3d4-1", "--format", "json"); err != nil {
			t.Error(err)
		}
	})
	var snapshot map[string]any
	if err := json.Unmarshal([]byte(out), &snapshot); err != nil {
		t.Fatalf("json output does not parse: %v\n%s", err, out)
	}
	if strings.Contains(out, "credential_access") {
		t.Errorf("json output carries the logged threat:\n%s", out)
	}
}

// A container without an audit log is the normal case: no error, no threat
// rows.
func TestMonitorTextNoLogIsNoError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	reader := newLoggedThreatReader(context.Background(), "c1")
	defer reader.close()

	snapshot := monitor.MonitorSnapshot{ContainerName: "c1"}
	out := monitorText(reader, snapshot)
	if strings.Contains(out, "ERRORS") {
		t.Errorf("a missing log was reported:\n%s", out)
	}
}

// A log file that cannot be read is one line in the ERRORS section; the
// snapshot still prints.
func TestMonitorTextPollErrorInErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	auditDir := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(auditDir, "c1.2026-12-27.jsonl")
	if err := os.Mkdir(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	reader := newLoggedThreatReader(context.Background(), "c1")
	defer reader.close()

	out := monitorText(reader, monitor.MonitorSnapshot{ContainerName: "c1"})
	if !strings.Contains(out, "ERRORS") || !strings.Contains(out, "audit log:") {
		t.Errorf("the poll error is not in the ERRORS section:\n%s", out)
	}
	if !strings.Contains(out, "Container: c1") {
		t.Errorf("the snapshot did not print:\n%s", out)
	}
}

// fakeMonitorIncus puts an incus script on PATH that lists the container as
// running and answers every other call with success and no output, so the
// live collectors fail fast and the test proves only the logged-threat path.
func fakeMonitorIncus(t *testing.T, container string) {
	t.Helper()
	dir := t.TempDir()
	script := fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"list ^%s\$ --format=csv --columns=ns"*) echo '%s,Running' ;;
esac
exit 0
`, container, container)
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
