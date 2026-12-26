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
// deletes that container instead of reusing it, so only --resume remains.
func TestWarnNamedSessionFork_StoppedRemedy(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	workspace := "/home/u/fork"
	slot1 := session.ContainerName(workspace, "named", 1)
	no := false
	for _, tt := range []struct {
		name string
		cfg  *bool
		rows string
		want string
		deny string
	}{
		{name: "config unset", rows: slot1 + ",STOPPED,false\n", want: "reuse it with --slot 1 or --resume"},
		{name: "explicit persistent = false", cfg: &no, rows: slot1 + ",STOPPED,true\n", want: "reuse it with --resume", deny: "--slot 1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeSlotIncus(t, tt.rows)
			a := &App{cfg: &config.Config{}}
			a.cfg.Container.Persistent = tt.cfg
			a.cfg.Container.SessionName = "named"
			out := captureOutput(t, &os.Stderr, func() {
				if _, err := a.chooseShellSlot(workspace, 0); err != nil {
					t.Error(err)
				}
			})
			if !strings.Contains(out, `named session "named" already has a stopped container on slot 1`) {
				t.Errorf("no fork warning for slot 1; stderr:\n%s", out)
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
