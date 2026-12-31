package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
)

func TestTrustGateDecisions(t *testing.T) {
	mounts := []MountEntry{{HostPath: "/h", ContainerPath: "/c", SourcePath: "/w/.coi/config.toml"}}
	sockets := []SocketEntry{{HostPath: "/run/s.sock", ContainerPath: "/s.sock", SourcePath: "/w/.coi/config.toml"}}
	creds := []CredentialEntry{{HostPath: "/k", ContainerPath: "/root/k", SourcePath: "/w/.coi/config.toml"}}
	ports := []PortEntry{{Name: "web", ContainerPort: 80, SourcePath: "/w/.coi/config.toml"}}

	got := TrustGateDecisions(mounts, sockets, creds, ports, false)
	want := []string{"/h -> /c", "/run/s.sock -> /s.sock", "/k -> /root/k", `port "web" (container:80)`}
	if len(got) != len(want) {
		t.Fatalf("got %d decisions, want %d: %+v", len(got), len(want), got)
	}
	for i, d := range got {
		if d.Point != policyaudit.PointTrustGate || d.Action != policyaudit.ActionRefused || d.Resource != want[i] || d.Source != "/w/.coi/config.toml" || !strings.Contains(d.Reason, "coi trust") {
			t.Errorf("decision %d = %+v, want resource %q", i, d, want[i])
		}
	}

	// A reused container keeps its mounts: recorded as applied.
	got = TrustGateDecisions(mounts, nil, nil, nil, true)
	if len(got) != 1 || got[0].Action != policyaudit.ActionApplied || got[0].Resource != "/h -> /c" || got[0].Source != "/w/.coi/config.toml" || !strings.Contains(got[0].Reason, "recreate") {
		t.Errorf("kept mount decisions = %+v, want one applied", got)
	}
}

func TestUntrustedConfigDecisions(t *testing.T) {
	got := UntrustedConfigDecisions([]config.UntrustedRefusal{{Source: "/w/.coi/config.toml", Setting: "network.mode=open", Reason: "downgrade"}})
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	d := got[0]
	if d.Point != policyaudit.PointUntrustedConfig || d.Action != policyaudit.ActionRefused || d.Resource != "network.mode=open" || d.Source != "/w/.coi/config.toml" || d.Reason != "downgrade" {
		t.Errorf("decision = %+v", d)
	}
}

func TestProtectedPathDecisions(t *testing.T) {
	ws := t.TempDir()
	for _, p := range []string{".vscode", ".git/hooks", ".idea"} {
		if err := os.MkdirAll(filepath.Join(ws, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	warn := &ProtectWarningsError{Refused: []ProtectRefusal{{Path: ".idea", Reason: "symlinked path"}}, Other: []string{"pin failed"}}

	got := ProtectedPathDecisions(ws, []string{".vscode", ".git/hooks", ".idea", ".missing"}, warn)
	type key struct {
		action   policyaudit.Action
		resource string
	}
	want := []key{{policyaudit.ActionApplied, ".vscode"}, {policyaudit.ActionApplied, ".git/hooks"}, {policyaudit.ActionRefused, ".idea"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %v", got, want)
	}
	for i, d := range got {
		if d.Point != policyaudit.PointProtectedPath || (key{d.Action, d.Resource}) != want[i] || d.Reason == "" {
			t.Errorf("decision %d = %+v, want %v", i, d, want[i])
		}
	}
	if got[2].Reason != "symlinked path" {
		t.Errorf("refused reason = %q", got[2].Reason)
	}

	// Common-dir paths are named by their absolute path.
	got = CommonDirDecisions("/repo/.git", []string{"hooks"}, &ProtectWarningsError{Refused: []ProtectRefusal{{Path: "config", Reason: "symlink"}}})
	if len(got) != 2 || got[0].Resource != "/repo/.git/hooks" || got[0].Action != policyaudit.ActionApplied ||
		got[1].Resource != "/repo/.git/config" || got[1].Action != policyaudit.ActionRefused || got[1].Reason != "symlink" {
		t.Errorf("common-dir decisions = %+v", got)
	}
}

func TestProtectWarningsError_Error(t *testing.T) {
	var err error = &ProtectWarningsError{Refused: []ProtectRefusal{{Path: "a", Reason: "x"}, {Path: "b", Reason: "y"}}, Other: []string{"z"}}
	if err.Error() != "a: x; b: y; z" {
		t.Errorf("Error() = %q", err.Error())
	}
	var w *ProtectWarningsError
	if !errors.As(err, &w) || errors.Is(err, ErrProtectFailed) {
		t.Error("ProtectWarningsError must be non-fatal and reachable with errors.As")
	}
}

// phaseFilterTrusted records each dropped resource in the container's audit
// log.
func TestPhaseFilterTrusted_RecordsDecisions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	st := &setupState{
		opts: SetupOptions{
			WorkspacePath:     ws,
			Logger:            func(string) {},
			MountConfig:       &MountConfig{Mounts: []MountEntry{{HostPath: "/etc", ContainerPath: "/mnt/etc", Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml")}}},
			CredentialConfig:  &CredentialConfig{Entries: []CredentialEntry{{HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", BundleName: "codex", Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml")}, {HostPath: "/home/u/.codex/config.toml", ContainerPath: ".codex/config.toml", BundleName: "codex", Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml")}}},
			UntrustedRefusals: []config.UntrustedRefusal{{Source: filepath.Join(ws, ".coi", "config.toml"), Setting: "network.mode=open", Reason: "downgrade"}},
			UnapprovedDomains: []UnapprovedDomains{{PendingDomains: config.PendingDomains{Source: filepath.Join(ws, ".coi", "config.toml"), Domains: []string{"evil.example"}}}},
		},
		result: &SetupResult{ContainerName: "coi-test-1"},
	}
	if _, err := st.phaseFilterTrusted(context.Background()); err != nil {
		t.Fatal(err)
	}
	records := policyRecords(t, home, "coi-test-1")
	if !hasRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, "/etc -> /mnt/etc") {
		t.Errorf("no refused mount record in %+v", records)
	}
	if !hasRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, "/home/u/.codex/auth.json -> .codex/auth.json") {
		t.Errorf("no refused record for the first bundle file in %+v", records)
	}
	if !hasRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, "/home/u/.codex/config.toml -> .codex/config.toml") {
		t.Errorf("no refused record for the second bundle file in %+v", records)
	}
	if !hasRecord(records, policyaudit.PointUntrustedConfig, policyaudit.ActionRefused, "network.mode=open") {
		t.Errorf("no refused setting record in %+v", records)
	}
	if !hasRecord(records, policyaudit.PointTrustGate, policyaudit.ActionRefused, `"evil.example"`) {
		t.Errorf("no refused allowed_domains record in %+v", records)
	}
}

// On a reused container phaseFilterTrusted warns that dropped mounts stay
// attached and records them as applied, and the launch gets none of the
// untrusted mounts, sockets, credential entries or ports.
func TestPhaseFilterTrusted_ReusedContainer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	src := filepath.Join(ws, ".coi", "config.toml")
	var logged []string
	st := &setupState{
		skipLaunch: true,
		opts: SetupOptions{
			WorkspacePath:    ws,
			Logger:           func(msg string) { logged = append(logged, msg) },
			MountConfig:      &MountConfig{Mounts: []MountEntry{{HostPath: "/etc", ContainerPath: "/mnt/etc", Untrusted: true, SourcePath: src}}},
			CredentialConfig: &CredentialConfig{Entries: []CredentialEntry{{HostPath: "/etc/cred", ContainerPath: "/cred", Untrusted: true, SourcePath: src}}},
			Network: NetworkOptions{
				Sockets: &SocketConfig{Sockets: []SocketEntry{{HostPath: "/run/x.sock", ContainerPath: "/x.sock", Untrusted: true, SourcePath: src}}},
				Ports:   &PortConfig{Ports: []PortEntry{{Name: "web", ContainerPort: 80, Untrusted: true, SourcePath: src}}},
			},
		},
		result: &SetupResult{ContainerName: "coi-test-2"},
	}
	if _, err := st.phaseFilterTrusted(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hasRecord(policyRecords(t, home, "coi-test-2"), policyaudit.PointTrustGate, policyaudit.ActionApplied, "/etc -> /mnt/etc") {
		t.Errorf("kept mount not recorded as applied")
	}
	if len(logged) == 0 || !strings.Contains(logged[0], "remain attached") {
		t.Errorf("warnings = %q, want the remain-attached warning first", logged)
	}
	if st.opts.Network.Sockets == nil || len(st.opts.Network.Sockets.Sockets) != 0 {
		t.Errorf("sockets = %+v, want the untrusted socket dropped", st.opts.Network.Sockets)
	}
	if st.opts.MountConfig == nil || len(st.opts.MountConfig.Mounts) != 0 {
		t.Errorf("mounts = %+v, want the untrusted mount dropped", st.opts.MountConfig)
	}
	if st.opts.CredentialConfig == nil || len(st.opts.CredentialConfig.Entries) != 0 {
		t.Errorf("credentials = %+v, want the untrusted entry dropped", st.opts.CredentialConfig)
	}
	if st.opts.Network.Ports == nil || len(st.opts.Network.Ports.Ports) != 0 {
		t.Errorf("ports = %+v, want the untrusted port dropped", st.opts.Network.Ports)
	}
}

// A refused protected path comes back as a ProtectWarningsError entry, so the
// caller can record it.
func TestSetupSecurityMounts_RefusedPathInProtectWarningsError(t *testing.T) {
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".real", filepath.Join(ws, ".vscode")); err != nil {
		t.Fatal(err)
	}
	_, err := SetupSecurityMounts(&recordingDevices{}, ws, "/workspace", []string{".vscode"}, false, nil, NestedGitScan{}, false)
	var w *ProtectWarningsError
	if !errors.As(err, &w) || len(w.Refused) != 1 || w.Refused[0].Path != ".vscode" || w.Refused[0].Reason == "" {
		t.Fatalf("err = %v, want one ProtectWarningsError refusal for .vscode", err)
	}
	got := ProtectedPathDecisions(ws, []string{".vscode"}, err)
	if len(got) != 1 || got[0].Action != policyaudit.ActionRefused {
		t.Errorf("decisions = %+v, want one refused", got)
	}
}

// policyRecords returns the policy records in home's audit log for c: its
// legacy file and its day files, in read order.
func policyRecords(t *testing.T, home, c string) []policyaudit.Record {
	t.Helper()
	paths, err := auditfile.Files(filepath.Join(home, ".coi", "audit", c+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []policyaudit.Record
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var r policyaudit.Record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			out = append(out, r)
		}
	}
	return out
}

// hasRecord reports whether records hold one with this point, action and
// resource.
func hasRecord(records []policyaudit.Record, point policyaudit.Point, action policyaudit.Action, resource string) bool {
	for _, r := range records {
		if r.Evidence.Policy.Point == point && r.Action == action && r.Evidence.Policy.Resource == resource {
			return true
		}
	}
	return false
}

// The coi shell security setup records each protected path and git
// common-dir path applied or refused.
func TestApplySessionSecurity_RecordsProtectedPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(ws, ".real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".real", filepath.Join(ws, ".idea")); err != nil {
		t.Fatal(err)
	}
	common := t.TempDir()
	if err := os.Mkdir(filepath.Join(common, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(common, "config")); err != nil {
		t.Fatal(err)
	}
	opts := SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
	opts.Security.ProtectedPaths = []string{".vscode", ".idea"}

	if _, _, err := applySessionSecurity(&sessionMountRecorder{}, opts, "/workspace", false, &GitWorktreeLayout{CommonDir: common}, false, "c1", NestedGitScan{}); err != nil {
		t.Fatal(err)
	}
	records := policyRecords(t, home, "c1")
	for _, want := range []struct {
		action   policyaudit.Action
		resource string
	}{
		{policyaudit.ActionApplied, ".vscode"},
		{policyaudit.ActionRefused, ".idea"},
		{policyaudit.ActionApplied, filepath.Join(common, "hooks")},
		{policyaudit.ActionRefused, filepath.Join(common, "config")},
	} {
		if !hasRecord(records, policyaudit.PointProtectedPath, want.action, want.resource) {
			t.Errorf("no %s record for %s in %+v", want.action, want.resource, records)
		}
	}
}
