package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// coi audit <container> prints the container's whole host-side log: the
// legacy single file first, then the day files oldest first.
func TestRunAuditDump_ReadsLegacyAndDays(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	audit := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"c1.jsonl":                `{"id":"legacy"}` + "\n",
		"c1.2026-12-10.jsonl":     `{"id":"d2"}` + "\n",
		"c1.2026-12-09.jsonl":     `{"id":"d1"}` + "\n",
		"c1-nft.2026-12-09.jsonl": `{"id":"nft"}` + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(audit, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := captureOutput(t, &os.Stdout, func() {
		if err := runAuditDump("c1"); err != nil {
			t.Error(err)
		}
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{`{"id":"legacy"}`, `{"id":"d1"}`, `{"id":"d2"}`}
	if len(lines) != len(want) {
		t.Fatalf("dumped %d records, want %d:\n%s", len(lines), len(want), out)
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("record %d = %s, want %s", i, lines[i], w)
		}
	}
}

// A container that has only an nft log has no security audit log: coi audit
// reports it as before.
func TestRunAuditDump_OnlyNftFilesIsNoLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	audit := filepath.Join(home, ".coi", "audit")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(audit, "c2-nft.2026-12-09.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runAuditDump("c2")
	if err == nil || !strings.Contains(err.Error(), "no audit log found for container c2") {
		t.Errorf("runAuditDump = %v, want the no-audit-log error", err)
	}
}
