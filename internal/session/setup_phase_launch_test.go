package session

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

func TestContainerInitArgs_RecordsWorkspace(t *testing.T) {
	got := containerInitArgs("coi-default", "coi-abc-1", &SetupOptions{StoragePool: "fast", WorkspacePath: "/home/u/my proj", Persistent: true})
	want := []string{"init", "coi-default", "coi-abc-1", "-s", "fast", "-c", "user.coi.managed=true", "-c", "user.coi.image=coi-default", "-c", "user.coi.persistent=true", "-c", "user.coi.workspace=/home/u/my proj"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("init args = %q, want %q", got, want)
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

func TestContainerInitArgs_DeleteProtection(t *testing.T) {
	got := containerInitArgs("coi-default", "coi-abc-1", &SetupOptions{Persistent: true, DeleteProtection: true})
	want := []string{
		"init", "coi-default", "coi-abc-1", "-c", "user.coi.managed=true", "-c", "user.coi.image=coi-default",
		"-c", "user.coi.persistent=true", "-c", "security.protection.delete=true", "-c", "user.coi.delete_protection=true",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("init args = %q, want %q", got, want)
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
			// Reconcile only turns protection ON: config false never unprotects,
			// it notes the override instead.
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

// Delete protection outlives config edits — only `coi container unprotect`
// removes it — so a stopped protected container is never deleted as a leftover.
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
