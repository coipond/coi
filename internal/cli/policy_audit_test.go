package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
	"github.com/coipond/coi/internal/session"
)

// policyRecords returns the policy records in home's audit log for c.
func policyRecords(t *testing.T, home, c string) []policyaudit.Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, ".coi", "audit", c+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []policyaudit.Record
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r policyaudit.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

// findRecord returns the record with this point, action and resource, or nil.
func findRecord(records []policyaudit.Record, point policyaudit.Point, action policyaudit.Action, resource string) *policyaudit.Record {
	for i, r := range records {
		if r.Evidence.Policy.Point == point && r.Action == action && r.Evidence.Policy.Resource == resource {
			return &records[i]
		}
	}
	return nil
}

// coi run records each protected path and git common-dir path it mounts
// read-only, and each common-dir path it refuses.
func TestApplySecurityMounts_RecordsProtectedPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	common := t.TempDir()
	if err := os.Mkdir(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(common, "config")); err != nil {
		t.Fatal(err)
	}
	cfg := config.GetDefaultConfig()
	off := false
	cfg.Security.HostImmutable = &off
	cfg.Security.ProtectedPaths = []string{".vscode"}

	if err := (&App{cfg: cfg}).applySecurityMounts(&mountRecorder{}, ws, "/workspace", "c1", false, &session.GitWorktreeLayout{CommonDir: common}, session.NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	records := policyRecords(t, home, "c1")
	for _, resource := range []string{".vscode", filepath.Join(common, "hooks")} {
		if findRecord(records, policyaudit.PointProtectedPath, policyaudit.ActionApplied, resource) == nil {
			t.Errorf("no applied record for %s in %+v", resource, records)
		}
	}
	if r := findRecord(records, policyaudit.PointProtectedPath, policyaudit.ActionRefused, filepath.Join(common, "config")); r == nil || !strings.Contains(r.Description, "symlink") {
		t.Errorf("no refused record for the symlinked common-dir config in %+v", records)
	}
}

// coi run's trust gate records the settings refused from untrusted config
// and each dropped resource; a restarted container's kept mounts are
// recorded as applied.
func TestGateRunForwarding_RecordsDecisions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Setenv(session.TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("[network]\nmode = \"open\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	cfg, err := config.LoadWithoutProfiles()
	if err != nil {
		t.Fatal(err)
	}
	mc := func() *session.MountConfig {
		return &session.MountConfig{Mounts: []session.MountEntry{{HostPath: "/etc", ContainerPath: "/mnt/etc", Untrusted: true, SourcePath: src}}}
	}
	sc := &session.SocketConfig{Sockets: []session.SocketEntry{{HostPath: "/run/x.sock", ContainerPath: "/x.sock", Untrusted: true, SourcePath: src}}}
	a := &App{cfg: cfg}

	a.gateRunForwarding(mc(), sc, nil, nil, ws, "c1", false)
	records := policyRecords(t, home, "c1")
	if r := findRecord(records, policyaudit.PointUntrustedConfig, policyaudit.ActionRefused, "network.mode=open"); r == nil || r.Evidence.Policy.Source != src {
		t.Errorf("refused network.mode=open with source %s missing: %+v", src, records)
	}
	for _, resource := range []string{"/etc -> /mnt/etc", "/run/x.sock -> /x.sock"} {
		if findRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, resource) == nil {
			t.Errorf("no refused record for %s in %+v", resource, records)
		}
	}

	a.gateRunForwarding(mc(), nil, nil, nil, ws, "c2", true)
	if findRecord(policyRecords(t, home, "c2"), policyaudit.PointTrustGate, policyaudit.ActionApplied, "/etc -> /mnt/etc") == nil {
		t.Errorf("restarted container: kept mount not recorded as applied")
	}
}

// coi run in open mode records the network policy, though it sets up no
// network manager.
func TestApplyNetworkIsolation_OpenModeRecordsPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncusLog(t) // the user-hosts reconcile clears an unknown-state block
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	r := findRecord(policyRecords(t, home, "c1"), policyaudit.PointNetworkPolicy, policyaudit.ActionApplied, "open")
	if r == nil || r.Evidence.Policy.Network == nil || r.Evidence.Policy.Network.BlockMetadataEndpoint {
		t.Errorf("open-mode record = %+v, want open with no metadata block", r)
	}
}
