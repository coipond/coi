package policyaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/audit"
	"github.com/coipond/coi/internal/auditfile"
)

// useTempAuditDir points the audit log directory at a temp dir.
func useTempAuditDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	orig := auditDir
	auditDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { auditDir = orig })
	return dir
}

// readRecords parses every line of the audit log at base: its legacy file
// and its day files, in read order (never a computed day name: the test
// could cross midnight between the write and the read).
func readRecords(t *testing.T, base string) []Record {
	t.Helper()
	paths, err := auditfile.Files(base)
	if err != nil {
		t.Fatal(err)
	}
	var out []Record
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var r Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("line %q: %v", line, err)
			}
			out = append(out, r)
		}
	}
	return out
}

func TestWrite_OneRecordPerDecision(t *testing.T) {
	dir := useTempAuditDir(t)
	path := filepath.Join(dir, "coi-test-1.jsonl")
	// An existing monitor record stays first and unchanged.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	threat := `{"id":"x","level":"high","category":"network","action":"paused"}` + "\n"
	if err := os.WriteFile(path, []byte(threat), 0o644); err != nil {
		t.Fatal(err)
	}

	err := Write("coi-test-1",
		Decision{Point: PointTrustGate, Action: ActionRefused, Title: "Untrusted mount dropped", Reason: "not trusted", Resource: "/a -> /b", Source: "/w/.coi/config.toml"},
		Decision{Point: PointNetworkPolicy, Action: ActionApplied, Title: "Network policy applied", Reason: "restricted", Resource: "restricted", Network: &Network{Mode: "restricted", BlockPrivateNetworks: true}},
	)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), threat) {
		t.Fatalf("existing record changed:\n%s", data)
	}
	records := readRecords(t, path)[1:]
	if len(records) != 2 {
		t.Fatalf("got %d policy records, want 2", len(records))
	}
	r := records[0]
	if r.ID == "" || r.Timestamp.IsZero() || r.Level != "info" || r.Category != "policy" {
		t.Errorf("record header = %+v", r)
	}
	if r.Title != "Untrusted mount dropped" || r.Description != "not trusted" || r.Action != ActionRefused {
		t.Errorf("record = %+v", r)
	}
	if p := r.Evidence.Policy; p.Point != PointTrustGate || p.Resource != "/a -> /b" || p.Source != "/w/.coi/config.toml" || p.Network != nil {
		t.Errorf("evidence.policy = %+v", p)
	}
	n := records[1].Evidence.Policy.Network
	if n == nil || n.Mode != "restricted" || !n.BlockPrivateNetworks {
		t.Errorf("evidence.policy.network = %+v", n)
	}
	if records[0].ID == records[1].ID {
		t.Error("two records share an id")
	}
}

func TestWrite_NoContainerOrDecisionsIsNoop(t *testing.T) {
	dir := useTempAuditDir(t)
	if err := Write("", Decision{Point: PointTrustGate}); err != nil {
		t.Fatal(err)
	}
	if err := Write("coi-test-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("audit dir created for a no-op write: %v", err)
	}
}

func TestWrite_CoiAuditPrintsRecords(t *testing.T) {
	dir := useTempAuditDir(t)
	if err := Write("coi-test-1", Decision{Point: PointProtectedPath, Action: ActionApplied, Title: "Protected path mounted read-only", Resource: ".git/hooks"}); err != nil {
		t.Fatal(err)
	}
	paths, err := auditfile.Files(filepath.Join(dir, "coi-test-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := audit.HostAuditDump(context.Background(), paths, "coi-test-1", "coi-test-1", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"category":"policy"`) || !strings.Contains(out.String(), `"resource":".git/hooks"`) {
		t.Errorf("coi audit output lacks the policy record:\n%s", out.String())
	}
}

// WriteOrWarn passes a failed write to warn once, writes nothing when the
// write succeeds, and does not panic with a nil warn.
func TestWriteOrWarn(t *testing.T) {
	d := Decision{Point: PointNetworkPolicy, Action: ActionApplied, Title: "t", Reason: "r", Resource: "open"}

	dir := useTempAuditDir(t)
	var warnings []string
	warn := func(msg string) { warnings = append(warnings, msg) }
	WriteOrWarn(warn, "coi-test-1", d)
	if len(warnings) != 0 {
		t.Fatalf("warn called on a good write: %v", warnings)
	}
	if got := readRecords(t, filepath.Join(dir, "coi-test-1.jsonl")); len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}

	// An audit dir that is a file makes the write fail.
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	auditDir = func() (string, error) { return file, nil }
	WriteOrWarn(warn, "coi-test-1", d)
	if len(warnings) != 1 {
		t.Fatalf("warn called %d times on a failed write, want 1: %v", len(warnings), warnings)
	}
	if !strings.Contains(warnings[0], "failed to record policy decisions in the audit log") ||
		!strings.Contains(warnings[0], "audit log directory") {
		t.Errorf("warning = %q, want the write error", warnings[0])
	}

	WriteOrWarn(nil, "coi-test-1", d) // must not panic
}
