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
// container for a `coi shell --container` restart instead. An explicit true
// keeps the plain remedy: that launch reuses the slot's container.
func TestWarnNamedSessionFork_StoppedRemedy(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	workspace := "/home/u/fork"
	slot1 := session.ContainerName(workspace, "named", 1)
	slot2 := session.ContainerName(workspace, "named", 2)
	yes, no := true, false
	for _, tt := range []struct {
		name string
		slot int
		cfg  *bool
		rows string
		warn string
		want string
		deny string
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
			name: "explicit persistent = true", cfg: &yes, rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`, want: "reuse it with --slot 1 or --resume",
		},
		{
			name: "--slot occupied, explicit false", slot: 1, cfg: &no, rows: slot1 + ",RUNNING,true\n" + slot2 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "restart it with 'coi shell --container " + slot2 + "'", deny: "--slot 2",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeSlotIncus(t, tt.rows)
			a := &App{cfg: &config.Config{}, slot: tt.slot}
			a.cfg.Container.Persistent = tt.cfg
			a.cfg.Container.SessionName = "named"
			out := captureOutput(t, &os.Stderr, func() {
				if _, err := a.chooseShellSlot(workspace, 0); err != nil {
					t.Error(err)
				}
			})
			if !strings.Contains(out, tt.warn) {
				t.Errorf("no fork warning; stderr:\n%s", out)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("remedy %q missing; stderr:\n%s", tt.want, out)
			}
			if tt.deny != "" && strings.Contains(out, tt.deny) {
				t.Errorf("remedy names %q, which deletes the container here; stderr:\n%s", tt.deny, out)
			}
		})
	}
}
