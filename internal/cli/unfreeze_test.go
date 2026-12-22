package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/spf13/cobra"
)

// Incus matches the `incus list` name argument as a case-insensitive regex:
// an unquoted prefix (c10 for c1) or metacharacter query (cX1 for c.1)
// matched another container, and an anchored query still listed a case
// variant (C1 for c1). getContainerStatus answers only for the exact name.
func TestGetContainerStatus_MatchesTheNameExactly(t *testing.T) {
	tests := []struct {
		name  string
		query string
		cases string
	}{
		{"prefix", "c1", `  *"list c1 --format csv -c s"*) echo Running ;;
`},
		{"metacharacter", "c.1", `  *"list c.1 --format csv -c s"*) echo Running ;;
`},
		{"case variant", "c1", `  *"list ^c1\$ --format=csv --columns=ns"*) echo C1,Running ;;
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusCases(t, tt.query, "", "", tt.cases)
			if _, err := getContainerStatus(tt.query); err == nil || err.Error() != "container not found" {
				t.Errorf("getContainerStatus(%q) error = %v, want \"container not found\"", tt.query, err)
			}
		})
	}
}

func TestGetContainerStatus_ExactNameIsFound(t *testing.T) {
	fakeIncusCases(t, "c1", "", "", `  *"list ^c1\$ --format=csv --columns=ns"*) echo c1,Frozen ;;
`)
	status, err := getContainerStatus("c1")
	if err != nil {
		t.Fatal(err)
	}
	if status != "Frozen" {
		t.Errorf("getContainerStatus(c1) = %q, want Frozen", status)
	}
}

// A frozen coi container resumes only when its policy situation is safe: a
// mode that needs no host rules (open without the metadata block) resumes as
// it is; a mode whose policy cannot be enforced (nft unusable) is never
// started. The rebuild of a torn-down policy is proven by
// TestUnfreezeContainer_RebuildsTheSessionPolicy and the e2e.
func TestUnfreezeContainer_RefusesWhenPolicyCannotBeEnforced(t *testing.T) {
	const name = "coi-abc12345-1"
	for _, tc := range []struct {
		name, netCfg string
		wantErr      string
		wantStart    bool
	}{
		{name: "open mode without the metadata block just resumes", netCfg: "mode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n", wantStart: true},
		{name: "restricted without usable nft refuses before the resume", netCfg: "mode = \"restricted\"\nuse_sudo = false\nblock_metadata_endpoint = false\n", wantErr: "nft is not usable"},
		{name: "open mode blocking metadata without usable nft refuses", netCfg: "mode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = true\n", wantErr: "nft is not usable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\n"+tc.netCfg)
			logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")

			err := executeArgs(t, "unfreeze", name)
			b, _ := os.ReadFile(logPath)
			log := string(b)
			start := callIndex(log, "start "+name)
			if tc.wantStart != (start >= 0) {
				t.Errorf("start logged = %v, want %v; calls:\n%s", start >= 0, tc.wantStart, log)
			}
			if pause := callIndex(log, "pause "+name); pause >= 0 {
				t.Errorf("want no pause (the resume is refused before it, or it succeeded); calls:\n%s", log)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Errorf("err = %v, want success", err)
			}
		})
	}
}

// An intact policy is the container's own — its mode, its `coi hosts add`
// entries, its learned addresses. Re-applying the caller's config would
// replace it, so an intact policy must not be touched: the resume is a bare
// start. use_sudo = false makes any rebuild fail, so success proves the
// policy path was skipped.
func TestUnfreezeContainer_IntactPolicyIsLeftAlone(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	stubPolicyIntact(t, true, true)

	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) < 0 {
		t.Errorf("want the container resumed; calls:\n%s", log)
	}
}

// When the policy is gone, the one to rebuild is the container's own session
// policy (the supervisor state `coi shell` saved), not the config of whoever
// runs unfreeze.
func TestUnfreezeContainer_RebuildsTheSessionPolicy(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	stubPolicyIntact(t, false, true)

	statePath, _, err := supervisorPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(supervisorState{
		ContainerName: name,
		Network:       config.NetworkConfig{Mode: config.NetworkModeAllowlist},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	prevStarted := containerStartedAt
	containerStartedAt = func(string) (time.Time, error) { return time.Now().Add(-time.Hour), nil }
	t.Cleanup(func() { containerStartedAt = prevStarted })

	var gotMode config.NetworkMode
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	preStartIsolation = func(_ *App, _ *cobra.Command, _ string, cfg *config.Config) error {
		gotMode = cfg.Network.Mode
		return nil
	}
	applyStartedIsolation = func(*cobra.Command, string, *config.Config) error { return nil }
	t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })

	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	if gotMode != config.NetworkModeAllowlist {
		t.Errorf("rebuild used mode %q, want the session's %q", gotMode, config.NetworkModeAllowlist)
	}
}

// stubPolicyIntact pins the answer of the intact-policy check.
func stubPolicyIntact(t *testing.T, present, known bool) {
	t.Helper()
	prev := policyIntact
	policyIntact = func(string) (bool, bool) { return present, known }
	t.Cleanup(func() { policyIntact = prev })
}

// A rebuild whose full policy fails after the resume puts the container
// back to frozen rather than leaving it running with only the boot block.
func TestUnfreezeContainer_RefreezesWhenFullPolicyFails(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	stubPolicyIntact(t, false, true)
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	preStartIsolation = func(*App, *cobra.Command, string, *config.Config) error { return nil }
	applyStartedIsolation = func(*cobra.Command, string, *config.Config) error { return errors.New("setup failed") }
	t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })

	err := executeArgs(t, "unfreeze", name)
	if err == nil || !strings.Contains(err.Error(), "container left frozen") {
		t.Errorf("err = %v, want the left-frozen error", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	start, pause := callIndex(log, "start "+name), callIndex(log, "pause "+name)
	if start < 0 || pause < start {
		t.Errorf("want %s resumed then refrozen; calls:\n%s", name, log)
	}
}

// A container that is not frozen is refused and left as it is.
func TestUnfreezeContainer_RefusesNotFrozen(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, "coi-abc12345-1", nicBareConfig, "RUNNING", "")

	err := executeArgs(t, "unfreeze", "coi-abc12345-1")
	if err == nil || !strings.Contains(err.Error(), "is not frozen") {
		t.Errorf("err = %v, want the not-frozen error", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "start coi-abc12345-1") {
		t.Errorf("want the running container untouched; calls:\n%s", b)
	}
}

// Unfreeze-all: a container whose policy cannot be enforced is never started,
// stays frozen, and is named in the exit error; the others are still tried.
func TestUnfreezeAllFrozen_ExitsErrorOnFailedContainer(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeScopeIncus(t, nil, `coi-aaa11111-1,FROZEN\ncoi-bbb22222-1,FROZEN\n`)

	err := executeArgs(t, "unfreeze")
	if err == nil {
		t.Fatal("want a non-zero exit when a container stays frozen")
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	for _, name := range []string{"coi-aaa11111-1", "coi-bbb22222-1"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("err = %v, want %s named", err, name)
		}
		if callIndex(log, "start "+name) >= 0 {
			t.Errorf("want %s never started (policy cannot be enforced); calls:\n%s", name, log)
		}
	}
}
