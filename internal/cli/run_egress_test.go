package cli

import (
	"context"
	"os"
	"strings"
	"testing"
)

// runEgressSetCase makes the fake `incus` keep a limits.egress written with
// `config device set`: afterwards `config show` prints after, so the read-back
// shows the cap. runEgressRefuseCase refuses the write.
func runEgressSetCase(rate, after string) string {
	return `  *"config device set "*"limits.egress=` + rate + `"*) printf '` +
		strings.ReplaceAll(after, "\n", "\\n") + `' > "$d/config.yaml" ;;
`
}

const runEgressRefuseCase = `  *"config device set "*"limits.egress="*) echo "Error: limits.egress refused" >&2; exit 1 ;;
`

// runEgressWorkspace is a stopped persistent container's config: eth0 and the
// workspace mount, plus extra eth0 lines.
func runEgressWorkspace(ws, nicExtra string) string {
	return "config: {}\ndevices:\n  eth0:\n    type: nic\n" + nicExtra +
		"  workspace:\n    path: /workspace\n    source: " + ws + "\n    type: disk\n"
}

// `coi run` on a fresh container sets the configured cap on eth0, verified,
// before the start; a cap Incus refuses aborts the launch and nothing starts.
func TestLaunchContainerRunPhase_CreateEgressCap(t *testing.T) {
	t.Run("set before start", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := t.TempDir()
		logPath := fakeIncusCases(t, "run-eg-create", "", "", runEgressSetCase("10Mbit", "config: {}\ndevices:\n  eth0:\n    type: nic\n    limits.egress: 10Mbit\n"))
		a := runWorkspaceKeyApp(false)
		a.cfg.Limits.Network.Egress = "10Mbit"
		s := &runState{absWorkspace: ws, containerName: "run-eg-create", img: "coi-default", slot: 1}
		if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(logPath)
		set, start := strings.Index(string(b), "config device set run-eg-create eth0 limits.egress=10Mbit"), strings.Index(string(b), "start run-eg-create")
		if set < 0 || start < 0 || set > start {
			t.Errorf("want the cap set before the start; calls:\n%s", b)
		}
	})
	t.Run("refused cap never starts", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		logPath := fakeIncusCases(t, "run-eg-create-bad", "", "", runEgressRefuseCase)
		a := runWorkspaceKeyApp(false)
		a.cfg.Limits.Network.Egress = "10Mbit"
		s := &runState{absWorkspace: t.TempDir(), containerName: "run-eg-create-bad", img: "coi-default", slot: 1}
		_, err := a.launchContainerRunPhase(s).Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
			t.Fatalf("want an error naming limits.network.egress, got %v", err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start run-eg-create-bad") {
			t.Errorf("want no start; calls:\n%s", b)
		}
	})
}

// `coi run` on a stopped persistent container re-applies the configured cap
// before the restart; a cap Incus refuses aborts the restart.
func TestLaunchContainerRunPhase_RestartEgressCap(t *testing.T) {
	t.Run("set before start", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := t.TempDir()
		logPath := fakeIncusCases(t, "run-eg-restart", runEgressWorkspace(ws, ""), "STOPPED",
			runEgressSetCase("10Mbit", runEgressWorkspace(ws, "    limits.egress: 10Mbit\n")))
		a := runWorkspaceKeyApp(true)
		a.cfg.Limits.Network.Egress = "10Mbit"
		s := &runState{absWorkspace: ws, containerName: "run-eg-restart", img: "coi-default", slot: 1}
		if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(logPath)
		set, start := strings.Index(string(b), "config device set run-eg-restart eth0 limits.egress=10Mbit"), strings.Index(string(b), "start run-eg-restart")
		if set < 0 || start < 0 || set > start {
			t.Errorf("want the cap set before the start; calls:\n%s", b)
		}
	})
	t.Run("refused cap never starts", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		ws := t.TempDir()
		logPath := fakeIncusCases(t, "run-eg-restart-bad", runEgressWorkspace(ws, ""), "STOPPED", runEgressRefuseCase)
		a := runWorkspaceKeyApp(true)
		a.cfg.Limits.Network.Egress = "10Mbit"
		s := &runState{absWorkspace: ws, containerName: "run-eg-restart-bad", img: "coi-default", slot: 1}
		_, err := a.launchContainerRunPhase(s).Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
			t.Fatalf("want an error naming limits.network.egress, got %v", err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start run-eg-restart-bad") {
			t.Errorf("want no start; calls:\n%s", b)
		}
	})
}
