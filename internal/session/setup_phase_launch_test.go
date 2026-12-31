package session

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// The shell's fresh-container `incus init` argv: the managed, image,
// persistence, delete-protection and workspace keys ride on init, in this
// order, before the hardening-policy tail.
func TestCreateAndStartContainer_InitArgs(t *testing.T) {
	for _, tc := range []struct {
		name, ctr string
		opts      SetupOptions
		want      string
	}{
		{
			name: "pool workspace persistent", ctr: "ci-pool",
			opts: SetupOptions{StoragePool: "fast", WorkspacePath: "/home/u/my proj", Persistent: true},
			want: "init img ci-pool -s fast -c user.coi.managed=true -c user.coi.image=img -c user.coi.persistent=true -c user.coi.workspace=/home/u/my proj",
		},
		{
			name: "delete protection", ctr: "ci-prot",
			opts: SetupOptions{Persistent: true, DeleteProtection: true},
			want: "init img ci-prot -c user.coi.managed=true -c user.coi.image=img -c user.coi.persistent=true -c security.protection.delete=true -c user.coi.delete_protection=true",
		},
		{
			name: "no workspace", ctr: "ci-nows",
			opts: SetupOptions{},
			want: "init img ci-nows -c user.coi.managed=true -c user.coi.image=img -c user.coi.persistent=false",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.Logger = func(string) {}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			logPath := fakeLimitsIncusCases(t, tc.ctr, "", "", failInitCase)
			result := &SetupResult{ContainerName: tc.ctr, Manager: container.NewManager(tc.ctr)}
			if err := createAndStartContainer(context.Background(), result, &opts, "img", tc.ctr); err == nil {
				t.Fatal("want the failed init to fail the create")
			}
			b, _ := os.ReadFile(logPath)
			want := tc.want + " " + strings.Join(container.InitConfigArgs(hardeningPolicyFrom(&opts)), " ")
			if got := strings.TrimPrefix(strings.TrimSpace(string(b)), "--project default "); got != want {
				t.Errorf("init call = %q, want %q", got, want)
			}
		})
	}
}

// phaseRemapUID runs the groupmod/usermod remap and the best-effort home
// chown only for a fresh container whose image has the code user and whose
// configured UID differs from the image default (1000).
func TestPhaseRemapUID_RemapCommands(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		hasCodeUser, skipLaunch bool
		codeUID                 int
		wantRemap               bool
	}{
		{name: "remaps", hasCodeUser: true, codeUID: 1001, wantRemap: true},
		{name: "skip-launch", hasCodeUser: true, skipLaunch: true, codeUID: 1001},
		{name: "no-code-user", codeUID: 1001},
		{name: "default-uid", hasCodeUser: true, codeUID: 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := container.CodeUID
			container.CodeUID = tc.codeUID
			t.Cleanup(func() { container.CodeUID = orig })
			ctr := "pru-" + tc.name
			logPath := fakeLimitsIncus(t, ctr, "config: {}\ndevices: {}\n")
			st := &setupState{
				opts:        SetupOptions{Logger: func(string) {}},
				result:      &SetupResult{ContainerName: ctr, Manager: container.NewManager(ctr)},
				hasCodeUser: tc.hasCodeUser,
				skipLaunch:  tc.skipLaunch,
			}
			if _, err := st.phaseRemapUID(context.Background()); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			log := string(b)
			if !tc.wantRemap {
				if strings.Contains(log, "groupmod") {
					t.Errorf("no remap expected; incus calls:\n%s", log)
				}
				return
			}
			remap := strings.Index(log, "bash -c groupmod -g 1001 code && usermod -u 1001 -g 1001 code")
			chown := strings.Index(log, "bash -c chown -R code:code /home/code")
			if remap < 0 || chown < 0 || remap > chown {
				t.Errorf("want the remap command then the home chown; calls:\n%s", log)
			}
		})
	}
}

// When usermod exits non-zero but the UID moved, the shell path logs its own
// walk warning and still runs the home chown.
func TestPhaseRemapUID_WalkWarning(t *testing.T) {
	orig := container.CodeUID
	container.CodeUID = 1001
	t.Cleanup(func() { container.CodeUID = orig })
	ctr := "pru-walk"
	logPath := fakeLimitsIncusCases(t, ctr, "config: {}\ndevices: {}\n", "", `  *" bash -c groupmod"*) printf 'usermod: Permission not satisfied' >&2; exit 1 ;;
  *" id -u code"*) echo 1001 ;;
`)
	var logged []string
	st := &setupState{
		opts:        SetupOptions{Logger: func(s string) { logged = append(logged, s) }},
		result:      &SetupResult{ContainerName: ctr, Manager: container.NewManager(ctr)},
		hasCodeUser: true,
	}
	if _, err := st.phaseRemapUID(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "Warning: UID/GID remap for code succeeded but usermod's home-directory ownership walk hit an unwritable path: exit status 1: usermod: Permission not satisfied"
	found := false
	for _, s := range logged {
		if s == want {
			found = true
		}
	}
	if !found {
		t.Errorf("logged = %q, want %q", logged, want)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "bash -c chown -R code:code /home/code") {
		t.Errorf("the home chown must still run after the walk failure; calls:\n%s", b)
	}
}

func TestPhaseCreateContainer_ReuseSetsWorkspaceKey(t *testing.T) {
	for _, tc := range []struct {
		name, container, configYAML string
		explicit                    bool
		want                        []string
	}{
		{"keys missing", "pcc-missing", "config: {}\ndevices: {}\n", false, []string{"config set pcc-missing user.coi.workspace=/home/u/proj", "config set pcc-missing user.coi.persistent=false"}},
		{"workspace moved", "pcc-moved", "config:\n  user.coi.workspace: /old\n  user.coi.persistent: \"false\"\ndevices: {}\n", false, []string{"config set pcc-moved user.coi.workspace=/home/u/proj"}},
		{"keys current", "pcc-current", "config:\n  user.coi.workspace: /home/u/proj\n  user.coi.persistent: \"false\"\ndevices: {}\n", false, nil},
		{"stop reason set", "pcc-reason", "config:\n  user.coi.workspace: /home/u/proj\n  user.coi.persistent: \"false\"\n  user.coi.state_reason: max_duration\n  user.coi.state_reason_at: \"2026-11-28T03:00:00Z\"\ndevices: {}\n", false, []string{"config unset pcc-reason user.coi.state_reason", "config unset pcc-reason user.coi.state_reason_at"}},
		// --container enters the container as it is: its own workspace stays,
		// but this session's mode is recorded.
		{"explicit --container", "pcc-explicit", "config:\n  user.coi.workspace: /home/u/orig\n  user.coi.persistent: \"true\"\ndevices: {}\n", true, []string{"config set pcc-explicit user.coi.persistent=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeLimitsIncus(t, tc.container, tc.configYAML)
			opts := SetupOptions{WorkspacePath: "/home/u/proj", Logger: func(string) {}}
			if tc.explicit {
				opts.ContainerName = tc.container
			}
			st := &setupState{
				opts:       opts,
				result:     &SetupResult{ContainerName: tc.container},
				skipLaunch: true,
			}
			if _, err := st.phaseCreateContainer(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := limitWrites(t, logPath); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("writes = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPhaseCreateContainer_ReuseReconcilesDeleteProtection(t *testing.T) {
	for _, tc := range []struct {
		name, container, configYAML string
		protect                     bool
		want                        []string
		wantNote                    bool
	}{
		{
			name:       "protection turned on",
			container:  "dpp-on",
			configYAML: "config:\n  user.coi.persistent: \"true\"\ndevices: {}\n",
			protect:    true,
			want:       []string{"config set dpp-on security.protection.delete=true", "config set dpp-on user.coi.delete_protection=true"},
		},
		{
			name:       "protection already on",
			container:  "dpp-current",
			configYAML: "config:\n  user.coi.persistent: \"true\"\n  security.protection.delete: \"true\"\n  user.coi.delete_protection: \"true\"\ndevices: {}\n",
			protect:    true,
			want:       nil,
		},
		{
			name:       "config off keeps protection",
			container:  "dpp-off",
			configYAML: "config:\n  user.coi.persistent: \"true\"\n  security.protection.delete: \"true\"\ndevices: {}\n",
			protect:    false,
			want:       nil,
			wantNote:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeLimitsIncus(t, tc.container, tc.configYAML)
			var logged []string
			st := &setupState{
				opts:       SetupOptions{Persistent: true, DeleteProtection: tc.protect, Logger: func(s string) { logged = append(logged, s) }},
				result:     &SetupResult{ContainerName: tc.container},
				skipLaunch: true,
			}
			if _, err := st.phaseCreateContainer(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := limitWrites(t, logPath); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("writes = %q, want %q", got, tc.want)
			}
			note := false
			for _, s := range logged {
				if strings.Contains(s, "coi container unprotect "+tc.container) {
					note = true
				}
			}
			if note != tc.wantNote {
				t.Errorf("unprotect note logged = %v, want %v (log: %v)", note, tc.wantNote, logged)
			}
		})
	}
}

func TestPhaseReconcileExisting_ProtectedLeftoverRefused(t *testing.T) {
	name := "dpp-leftover"
	logPath := fakeLimitsIncusCases(t, name, "", "STOPPED", `  *"config get --expanded `+name+` security.protection.delete"*) echo true ;;
`)
	st := &setupState{
		opts:   SetupOptions{Slot: 1, Logger: func(string) {}},
		result: &SetupResult{ContainerName: name, Manager: container.NewManager(name)},
	}
	if _, err := st.phaseReconcileExisting(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "dpp-leftover is delete-protected") ||
		!strings.Contains(err.Error(), "coi container unprotect dpp-leftover") {
		t.Fatalf("err = %v, want the delete-protection refusal naming the override", err)
	}
	calls, _ := os.ReadFile(logPath)
	if strings.Contains(string(calls), " delete ") {
		t.Errorf("the protected leftover was deleted; incus calls:\n%s", calls)
	}
}

// The address wait may restart only a container this launch started: a fresh
// create must set containerStarted, or the wait would never restart a new
// container and a lost DHCP exchange would fail the launch instead of being
// healed by the restart.
func TestPhaseCreateContainer_FreshStartSetsContainerStarted(t *testing.T) {
	fakeLimitsIncusCases(t, "pcc-fresh", "config: {}\ndevices: {}\n", "RUNNING", "")
	st := &setupState{
		opts:   SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}},
		result: &SetupResult{ContainerName: "pcc-fresh", Manager: container.NewManager("pcc-fresh")},
		image:  "img",
	}
	if _, err := st.phaseCreateContainer(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !st.containerStarted {
		t.Error("containerStarted not set after a fresh create and start")
	}
}
