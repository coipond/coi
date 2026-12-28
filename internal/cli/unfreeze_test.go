package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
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

// writeUnfreezeState writes the saved policy (the supervisor state file) of
// name with the given network config, fresh for the container's current
// start.
func writeUnfreezeState(t *testing.T, name string, net config.NetworkConfig) {
	t.Helper()
	statePath, _, err := supervisorPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(supervisorState{
		ContainerName: name,
		Network:       net,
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
}

// stubPolicyIntact pins the answer of the intact-policy check and returns the
// modes the checks asked for, so a test can pin which policy was requested.
func stubPolicyIntact(t *testing.T, intact, known bool) *[]config.NetworkMode {
	t.Helper()
	var asked []config.NetworkMode
	prev := policyIntact
	policyIntact = func(_ string, mode config.NetworkMode) (bool, bool) {
		asked = append(asked, mode)
		return intact, known
	}
	t.Cleanup(func() { policyIntact = prev })
	return &asked
}

// stubNftUsable pins whether nft can enforce a policy.
func stubNftUsable(t *testing.T, usable bool) {
	t.Helper()
	prev := nftUsable
	nftUsable = func(*config.NetworkConfig) bool { return usable }
	t.Cleanup(func() { nftUsable = prev })
}

// A frozen coi container resumes only when its policy situation is safe: no
// saved policy means the policy is unknown and the container stays frozen; a
// policy that cannot be enforced is refused with the same fix steps setup
// prints; a mode that needs no enforcement resumes as it is. The rebuild of
// a torn-down policy is proven by the session-policy test and the
// boot-block test.
func TestUnfreezeContainer_RefusesWhenPolicyCannotBeEnforced(t *testing.T) {
	const name = "coi-abc12345-1"
	for _, tc := range []struct {
		name     string
		saved    *config.NetworkConfig // nil: no saved policy
		wantErrs []string
	}{
		{name: "no saved policy refuses", saved: nil, wantErrs: []string{"no saved network policy"}},
		{
			name:     "restricted without usable nft refuses",
			saved:    &config.NetworkConfig{Mode: config.NetworkModeRestricted},
			wantErrs: []string{"passwordless sudo"},
		},
		{
			name:     "open mode blocking metadata without usable nft refuses",
			saved:    &config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(true)},
			wantErrs: []string{"cannot block the cloud metadata endpoint", "so coi refuses to continue without it"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
			if tc.saved != nil {
				writeUnfreezeState(t, name, *tc.saved)
			}

			err := executeArgs(t, "unfreeze", name)
			for _, want := range tc.wantErrs {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			}
			b, _ := os.ReadFile(logPath)
			if callIndex(string(b), "start "+name) >= 0 {
				t.Errorf("want the container never started; calls:\n%s", b)
			}
		})
	}
}

// Open or learn mode without the metadata block asks the firewall for no
// enforcement: with no usable nft there is nothing to rebuild and nothing to
// enforce, so the resume proceeds (what base did).
func TestUnfreezeContainer_OpenWithoutMetadataBlockResumes(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(false)})

	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("want the container resumed; calls:\n%s", b)
	}
}

// An intact policy is the container's own — its mode, its `coi hosts add`
// entries, its learned addresses. Re-applying anything would replace it, so
// an intact policy must not be touched: the resume is a bare start.
// use_sudo = false makes any rebuild fail, so success proves the policy path
// was skipped.
func TestUnfreezeContainer_IntactPolicyIsLeftAlone(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	asked := stubPolicyIntact(t, true, true)

	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	if want := []config.NetworkMode{config.NetworkModeRestricted}; !slices.Equal(*asked, want) {
		t.Errorf("intact check asked for %v, want the saved %v", *asked, want)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) < 0 {
		t.Errorf("want the container resumed; calls:\n%s", log)
	}
	if callIndex(log, "pause "+name) >= 0 {
		t.Errorf("want no pause; calls:\n%s", log)
	}
}

// When the policy is gone, the one to rebuild is the container's saved
// policy — not the config of whoever runs unfreeze — and both rebuild steps
// must receive it.
func TestUnfreezeContainer_RebuildsTheSessionPolicy(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeAllowlist})
	asked := stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)

	var preMode, applyMode config.NetworkMode
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	preStartIsolation = func(_ *App, _ *cobra.Command, _ string, cfg *config.Config, _ bool) error {
		preMode = cfg.Network.Mode
		return nil
	}
	applyStartedIsolation = func(_ *cobra.Command, _ string, cfg *config.Config) error {
		applyMode = cfg.Network.Mode
		return nil
	}
	t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })

	if err := executeArgs(t, "unfreeze", name); err != nil {
		t.Fatalf("err = %v, want success", err)
	}
	if want := []config.NetworkMode{config.NetworkModeAllowlist}; !slices.Equal(*asked, want) {
		t.Errorf("intact check asked for %v, want the saved %v", *asked, want)
	}
	if preMode != config.NetworkModeAllowlist {
		t.Errorf("pre-start rebuild used mode %q, want the saved %q", preMode, config.NetworkModeAllowlist)
	}
	if applyMode != config.NetworkModeAllowlist {
		t.Errorf("full policy used mode %q, want the saved %q", applyMode, config.NetworkModeAllowlist)
	}
}

// The boot block must be in place before the resume: the container never
// runs unfiltered. Enforcing modes always boot-block; open mode only with
// the metadata block (the resume path).
func TestUnfreezeContainer_BootBlockGoesInBeforeTheResume(t *testing.T) {
	const name = "coi-abc12345-1"
	for _, tc := range []struct {
		name  string
		saved config.NetworkConfig
		block string // boot-block line to expect before the resume, "" for none
	}{
		{name: "restricted mode blocks the boot", saved: config.NetworkConfig{Mode: config.NetworkModeRestricted}, block: "boot block restricted"},
		{
			name:  "open mode with the metadata block blocks the boot",
			saved: config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(true)}, block: "boot block open",
		},
		{
			name:  "open mode without the metadata block does not",
			saved: config.NetworkConfig{Mode: config.NetworkModeOpen, BlockMetadataEndpoint: boolPtr(false)}, block: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
			writeUnfreezeState(t, name, tc.saved)
			stubPolicyIntact(t, false, true)
			stubNftUsable(t, true)
			prevBoot, prevApply := applyBootIsolation, applyStartedIsolation
			applyBootIsolation = func(_ string, mode config.NetworkMode) error {
				f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				_, err = f.WriteString("boot block " + string(mode) + "\n")
				return err
			}
			applyStartedIsolation = func(*cobra.Command, string, *config.Config) error { return nil }
			t.Cleanup(func() { applyBootIsolation, applyStartedIsolation = prevBoot, prevApply })

			if err := executeArgs(t, "unfreeze", name); err != nil {
				t.Fatalf("err = %v, want success", err)
			}
			b, _ := os.ReadFile(logPath)
			log := string(b)
			boot := callIndex(log, tc.block)
			start := callIndex(log, "start "+name)
			if tc.block != "" {
				if boot < 0 {
					t.Errorf("want the boot block installed; calls:\n%s", log)
				} else if boot > start {
					t.Errorf("want the boot block before the resume; calls:\n%s", log)
				}
			} else if strings.Contains(log, "boot block") {
				t.Errorf("want no boot block; calls:\n%s", log)
			}
		})
	}
}

// A boot block that cannot be installed refuses the resume before the
// container starts: it would run with no filter at all.
func TestUnfreezeContainer_RefusesWhenBootBlockFails(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)
	prev := applyBootIsolation
	applyBootIsolation = func(string, config.NetworkMode) error { return errors.New("nft refused") }
	t.Cleanup(func() { applyBootIsolation = prev })

	err := executeArgs(t, "unfreeze", name)
	if err == nil || !strings.Contains(err.Error(), "boot network block failed") {
		t.Errorf("err = %v, want the boot-block error", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) >= 0 {
		t.Errorf("want the container never started; calls:\n%s", b)
	}
}

// A rebuild whose full policy fails after the resume puts the container
// back to frozen rather than leaving it running with only the boot block.
func TestUnfreezeContainer_RefreezesWhenFullPolicyFails(t *testing.T) {
	const name = "coi-abc12345-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")
	writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
	stubPolicyIntact(t, false, true)
	stubNftUsable(t, true)
	prevPre, prevApply := preStartIsolation, applyStartedIsolation
	preStartIsolation = func(*App, *cobra.Command, string, *config.Config, bool) error { return nil }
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

// Unfreeze-all: a container whose policy is unknown or unenforceable is
// never started, stays frozen, and is named in the exit error; the others
// are still tried.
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
			t.Errorf("want %s never started (policy unknown or unenforceable); calls:\n%s", name, log)
		}
	}
}
