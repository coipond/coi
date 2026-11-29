package session

import (
	"context"
	"reflect"
	"testing"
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
