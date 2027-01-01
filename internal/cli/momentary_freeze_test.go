package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// portDevice is a published port in a fakeIncusCases config.
const portDevice = "  coi-port-8080:\n    type: proxy\n    listen: tcp:127.0.0.1:8080\n    connect: tcp:127.0.0.1:8080\n"

// statusSequence returns a fakeIncusCases line that answers the status reads
// of name with states in turn, then with the last one. It also makes the
// freeze lock file, which every container that was frozen for a moment has.
func statusSequence(t *testing.T, name string, states ...string) string {
	t.Helper()
	container.LockFreeze(t.Context(), name)()
	path := filepath.Join(t.TempDir(), "states")
	if err := os.WriteFile(path, []byte(strings.Join(states, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return `  *"list "*"--columns=ns"*) echo "` + name + `,$(head -n 1 ` + path + `)"; [ "$(wc -l < ` + path + `)" -gt 1 ] && sed -i 1d ` + path + ` ;;
`
}

// A launch on the slot of a container that is frozen only for a moment
// neither deletes nor starts it, and neither does one that cannot read the
// status.
func TestLaunchOrReuse_LeavesALiveContainerAlone(t *testing.T) {
	const name = "coi-abc12345-60"
	for _, persistent := range []bool{false, true} {
		for status, wantErr := range map[string]string{"short freeze": "is already running", "unreadable": "failed to check"} {
			t.Run(status, func(t *testing.T) {
				t.Setenv("HOME", t.TempDir())
				cases := `  *"list "*) echo "Error: no answer" >&2; exit 1 ;;
`
				if status == "short freeze" {
					cases = statusSequence(t, name, "FROZEN", "RUNNING")
				}
				logPath := fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "", cases)
				err := launchOrReuseContainer(t.Context(), container.NewManager(name), "img", "", name, true, persistent, nil, nil, container.HardeningPolicy{})
				if err == nil || !strings.Contains(err.Error(), wantErr) {
					t.Errorf("persistent = %v: err = %v, want %q", persistent, err, wantErr)
				}
				if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "delete "+name) || strings.Contains(string(b), " start "+name) {
					t.Errorf("persistent = %v: calls:\n%s", persistent, b)
				}
			})
		}
	}
}

// Another launch won the name: the cleanup of the failed one leaves that
// container alone, also in a short freeze or with an unreadable status.
func TestLaunchOrReuse_FailedLaunchKeepsTheOtherContainer(t *testing.T) {
	const name = "coi-abc12345-61"
	for _, readable := range []bool{true, false} {
		t.Setenv("HOME", t.TempDir())
		cases := `  *" init "*) echo "Error: already exists" >&2; exit 1 ;;
`
		if readable {
			cases += statusSequence(t, name, "FROZEN", "RUNNING")
		} else {
			cases += `  *"list "*) exit 1 ;;
`
		}
		logPath := fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "", cases)
		err := launchOrReuseContainer(t.Context(), container.NewManager(name), "img", "", name, false, false, nil, nil, container.HardeningPolicy{})
		if err == nil || !strings.Contains(err.Error(), "failed to launch container") {
			t.Fatalf("err = %v", err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "delete "+name) {
			t.Errorf("readable = %v: the other container was deleted:\n%s", readable, b)
		}
	}
}

// coi run neither resumes nor deletes a frozen container with secret masks.
func TestLaunchOrReuse_RefusesFrozenWithMasks(t *testing.T) {
	const name, other = "coi-abc12345-62", "coi-abc12345-68"
	for _, persistent := range []bool{false, true} {
		t.Setenv("HOME", t.TempDir())
		logPath := fakeIncusCases(t, name, maskedContainerYAML(t.TempDir()), "FROZEN", "")
		err := launchOrReuseContainer(t.Context(), container.NewManager(name), "img", "", name, true, persistent, nil, func() error {
			t.Error("the frozen container was changed")
			return nil
		}, container.HardeningPolicy{})
		if err == nil || !strings.Contains(err.Error(), "coi unfreeze "+name) {
			t.Errorf("persistent = %v: err = %v, want the refusal that names coi unfreeze", persistent, err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " start "+name) || strings.Contains(string(b), "delete "+name) {
			t.Errorf("persistent = %v: the frozen container was resumed or deleted:\n%s", persistent, b)
		}

		logPath = fakeIncusCases(t, other, maskedContainerYAML(t.TempDir())+portDevice, "FROZEN", "")
		s := &runState{absWorkspace: t.TempDir(), containerName: other, img: "coi-default", slot: 1}
		if _, err := runWorkspaceKeyApp(persistent).launchContainerRunPhase(s).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "coi unfreeze "+other) {
			t.Errorf("persistent = %v: err = %v, want the refusal that names coi unfreeze", persistent, err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "device remove") {
			t.Errorf("persistent = %v: the frozen container was changed:\n%s", persistent, b)
		}
	}
}

// The ports of a live container stay when coi run is refused on its slot.
func TestLaunchContainerRunPhase_KeepsPortsInAShortFreeze(t *testing.T) {
	const name = "coi-abc12345-63"
	for _, readable := range []bool{true, false} {
		t.Setenv("HOME", t.TempDir())
		var cases string
		if readable {
			// Exists, then the two status reads of Running.
			cases = statusSequence(t, name, "FROZEN", "FROZEN", "RUNNING")
		} else {
			failed := filepath.Join(t.TempDir(), "read")
			cases = `  *"list "*"--columns=ns"*) [ -f ` + failed + ` ] && exit 1; : > ` + failed + `; echo "` + name + `,RUNNING" ;;
`
		}
		logPath := fakeIncusCases(t, name, runEgressWorkspace(t.TempDir(), "")+portDevice, "", cases)
		a := runWorkspaceKeyApp(true)
		s := &runState{absWorkspace: t.TempDir(), containerName: name, img: "coi-default", slot: 1}
		if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err == nil {
			t.Error("want the launch refused")
		}
		if !s.wasRestarted {
			t.Fatal("the container was not found, so nothing was tested")
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "device remove "+name+" coi-port") {
			t.Errorf("readable = %v: a live port device was removed:\n%s", readable, b)
		}
	}
}

// coi unfreeze without a name passes over a container that is frozen only for
// a moment.
func TestUnfreezeAllFrozen_SkipsAShortFreeze(t *testing.T) {
	const name = "coi-abc12345-64"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	logPath := fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "", `  *" -c ns"*) echo "`+name+`,FROZEN" ;;
`+statusSequence(t, name, "RUNNING"))
	if err := executeArgs(t, "unfreeze"); err != nil {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " start "+name) {
		t.Errorf("a running container was resumed:\n%s", b)
	}
}

// Someone freezes the container while its network policy is rebuilt: a
// rebuild that fails then leaves their reason as it is.
func TestResume_FailedRebuildKeepsTheReasonOfALaterFreeze(t *testing.T) {
	for cmd, name := range map[string]string{"unfreeze": "coi-abc12345-65", "container start": "coi-abc12345-66"} {
		t.Run(cmd, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\n")
			logPath := fakeIncusCases(t, name, frozenWithReason, "FROZEN", `  *"pause "*) echo "Error: The container is already frozen" >&2; exit 1 ;;
`)
			writeUnfreezeState(t, name, config.NetworkConfig{Mode: config.NetworkModeRestricted})
			stubPolicyIntact(t, false, true)
			stubNftUsable(t, true)
			prevPre, prevApply := preStartIsolation, applyStartedIsolation
			t.Cleanup(func() { preStartIsolation, applyStartedIsolation = prevPre, prevApply })
			preStartIsolation = func(*App, *cobra.Command, string, *config.Config, bool) error { return nil }
			applyStartedIsolation = func(*cobra.Command, string, *config.Config) error { return errors.New("setup failed") }
			if err := executeArgs(t, append(strings.Fields(cmd), name)...); err == nil || !strings.Contains(err.Error(), "container left frozen") {
				t.Fatalf("err = %v, want the left-frozen error", err)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "config set "+name+" user.coi.state_reason") {
				t.Errorf("the reason of the later freeze was overwritten:\n%s", b)
			}
		})
	}
}

// coi container start on a container that already runs starts no second
// supervisor for its masks.
func TestContainerStart_RunningGetsNoSecondSupervisor(t *testing.T) {
	const name = "coi-abc12345-67"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	_, states := captureSupervisorState(t)
	fakeIncusCases(t, name, maskedContainerYAML(t.TempDir()), "RUNNING", "")
	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatal(err)
	}
	if len(*states) != 0 {
		t.Errorf("supervisor states = %+v, want none", *states)
	}
}
