package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// The fork warning of a stopped container suggests --slot N only where a
// launch pointed at that slot restarts the container: an explicit
// [container] persistent decides (true restarts; false can delete it as a
// leftover — and so can --resume, which restores the conversation into a
// NEW container); with the setting unset, delete_protection restarts it,
// else only a container whose persistent mark reads true is. Every other
// stopped container gets the `coi shell --container` remedy, which restarts
// it at that launch: mark false, absent (an absent mark can still be an
// older persistent container) or unreadable. The mark is read only when the
// setting is unset, delete_protection is off, and the container is stopped.
// A launch that names the container with --container attaches to it and
// gets no fork warning.
func TestWarnNamedSessionFork_StoppedRemedy(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	workspace := "/home/u/fork"
	slot1 := session.ContainerName(workspace, "named", 1)
	slot2 := session.ContainerName(workspace, "named", 2)
	yes, no := true, false
	for _, tt := range []struct {
		name       string
		slot       int
		cfg        *bool
		protect    *bool
		container  string
		rows       string
		warn       string
		want       string
		deny       string
		noMarkRead bool
	}{
		{
			name: "config unset, mark false", rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "--slot 1",
		},
		{
			name: "config unset, no mark", rows: slot1 + ",STOPPED,\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "--slot 1",
		},
		{
			name: "config unset, mark unreadable", rows: slot1 + ",STOPPED,ERR\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "--slot 1",
		},
		{
			name: "config unset, marked", slot: 1, rows: slot1 + ",RUNNING,true\n" + slot2 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "reuse it with --slot 2 or --resume", deny: "coi shell --container",
		},
		{
			name: "config unset, running: no mark read", rows: slot1 + ",RUNNING,true\n",
			warn: `named session "named" already has a RUNNING container on slot 1`,
			want: "attach to it (coi attach --slot 1) or stop it first", noMarkRead: true,
		},
		{
			name: "delete_protection on, no mark", slot: 1, protect: &yes, rows: slot1 + ",RUNNING,\n" + slot2 + ",STOPPED,\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "reuse it with --slot 2 or --resume", deny: "coi shell --container", noMarkRead: true,
		},
		{
			name: "delete_protection on, mark false", slot: 1, protect: &yes, rows: slot1 + ",RUNNING,false\n" + slot2 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "reuse it with --slot 2 or --resume", deny: "coi shell --container", noMarkRead: true,
		},
		{
			name: "delete_protection on, mark unreadable", slot: 1, protect: &yes, rows: slot1 + ",RUNNING,ERR\n" + slot2 + ",STOPPED,ERR\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "reuse it with --slot 2 or --resume", deny: "coi shell --container", noMarkRead: true,
		},
		{
			name: "explicit persistent = false", cfg: &no, rows: slot1 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "--slot 1",
			noMarkRead: true,
		},
		{
			name: "explicit false, mark false", cfg: &no, rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "restart it with 'coi shell --container " + slot1 + "'", deny: "remove [container] persistent = false",
		},
		{
			name: "explicit persistent = true", cfg: &yes, rows: slot1 + ",STOPPED,false\n",
			warn: `named session "named" already has a stopped container on slot 1`,
			want: "reuse it with --slot 1 or --resume", noMarkRead: true,
		},
		{
			name: "--slot occupied, explicit false", slot: 1, cfg: &no, rows: slot1 + ",RUNNING,true\n" + slot2 + ",STOPPED,true\n",
			warn: `named session "named" already has a stopped container on slot 2`,
			want: "restart it with 'coi shell --container " + slot2 + "'", deny: "--slot 2",
		},
		{
			name: "no other containers: no fork warning", rows: "", deny: "already has", noMarkRead: true,
		},
		{
			name: "--container attaches, no fork warning", container: slot1, rows: slot1 + ",STOPPED,false\n",
			deny: "already has",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeSlotIncus(t, tt.rows)
			if tt.container != "" {
				containerName = tt.container
				defer func() { containerName = "" }()
			}
			a := &App{cfg: &config.Config{}, slot: tt.slot}
			a.cfg.Container.Persistent = tt.cfg
			a.cfg.Container.DeleteProtection = tt.protect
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
			if tt.noMarkRead {
				b, _ := os.ReadFile(logPath)
				if strings.Contains(string(b), "config get") {
					t.Errorf("the warning read the persistent mark; calls:\n%s", b)
				}
			}
		})
	}
}
