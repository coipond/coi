package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// The fork warning of a stopped container suggests --slot N, except when
// config explicitly sets [container] persistent = false: --slot N then
// deletes that container instead of reusing it — and so does --resume, which
// restores the conversation into a NEW container — so the remedy names the
// container for a `coi shell --container` restart instead, whether or not
// the container is marked persistent. An explicit true keeps the plain
// remedy: that launch reuses the slot's container. A launch that names the
// container with --container attaches to it and gets no fork warning.
func TestWarnNamedSessionFork_StoppedRemedy(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	workspace := "/home/u/fork"
	slot1 := session.ContainerName(workspace, "named", 1)
	slot2 := session.ContainerName(workspace, "named", 2)
	yes, no := true, false
	for _, tt := range []struct {
		name      string
		slot      int
		cfg       *bool
		container string
		rows      string
		warn      string
		want      string
		deny      string
	}{
		{
			name: "config unset", rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`, want: "reuse it with --slot 1 or --resume",
		},
		{
			name: "explicit persistent = false", cfg: &no, rows: slot1 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "--slot 1",
		},
		{
			name: "explicit false, mark false", cfg: &no, rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "remove [container] persistent = false",
		},
		{
			name: "explicit persistent = true", cfg: &yes, rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`, want: "reuse it with --slot 1 or --resume",
		},
		{
			name: "--slot occupied, explicit false", slot: 1, cfg: &no, rows: slot1 + ",RUNNING,true\n" + slot2 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "restart it with 'coi shell --container " + slot2 + "'", deny: "--slot 2",
		},
		{
			name: "--container attaches, no fork warning", container: slot1, rows: slot1 + ",STOPPED,false\n",
			deny: "already has",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeSlotIncus(t, tt.rows)
			if tt.container != "" {
				containerName = tt.container
				defer func() { containerName = "" }()
			}
			a := &App{cfg: &config.Config{}, slot: tt.slot}
			a.cfg.Container.Persistent = tt.cfg
			a.cfg.Container.SessionName = "named"
			out := captureOutput(t, &os.Stderr, func() {
				if _, err := a.chooseShellSlot(workspace, 0); err != nil {
					t.Error(err)
				}
			})
			if tt.warn != "" && !strings.Contains(out, tt.warn) {
				t.Errorf("no fork warning; stderr:\n%s", out)
			}
			if tt.want != "" && !strings.Contains(out, tt.want) {
				t.Errorf("remedy %q missing; stderr:\n%s", tt.want, out)
			}
			if tt.deny != "" && strings.Contains(out, tt.deny) {
				t.Errorf("stderr claims %q; stderr:\n%s", tt.deny, out)
			}
		})
	}
}
