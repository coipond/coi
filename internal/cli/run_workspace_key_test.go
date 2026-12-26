package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

func runWorkspaceKeyApp(persistent bool) *App {
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	return &App{cfg: cfg, persistent: persistent}
}

func TestLaunchContainerRunPhase_FreshLaunchRecordsWorkspace(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	// An incus that knows no container: the phase creates a fresh one.
	logPath := fakeIncusCases(t, "run-wsfresh", "", "", "")
	s := &runState{absWorkspace: ws, containerName: "run-wsfresh", img: "coi-default", slot: 1}

	if _, err := runWorkspaceKeyApp(false).launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "init coi-default run-wsfresh --ephemeral -c user.coi.managed=true -c user.coi.image=coi-default -c user.coi.workspace="+ws+" -c user.coi.persistent=false -c ") {
		t.Errorf("want the workspace key on incus init; calls:\n%s", b)
	}
}

func TestLaunchContainerRunPhase_RestartRecordsWorkspace(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	// A persistent container from an older coi: no workspace key.
	logPath := fakeStoppedIncus(t, "run-wsrestart",
		"config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n")
	s := &runState{absWorkspace: ws, containerName: "run-wsrestart", img: "coi-default", slot: 1}

	if _, err := runWorkspaceKeyApp(true).launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	start := strings.Index(log, "start run-wsrestart")
	for _, kv := range []string{"user.coi.workspace=" + ws, "user.coi.persistent=true"} {
		set := strings.Index(log, "config set run-wsrestart "+kv)
		if set < 0 || start < 0 || set > start {
			t.Errorf("want %s set before the start; calls:\n%s", kv, log)
		}
	}
}

// A protected fresh run carries the whole protection pair on init, right
// after the persistence key.
func TestLaunchContainerRunPhase_FreshLaunchProtected(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	logPath := fakeIncusCases(t, "run-protfresh", "", "", "")
	a := runWorkspaceKeyApp(false)
	on := true
	a.cfg.Container.DeleteProtection = &on
	s := &runState{absWorkspace: ws, containerName: "run-protfresh", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	want := "init coi-default run-protfresh --ephemeral -c user.coi.managed=true -c user.coi.image=coi-default" +
		" -c user.coi.workspace=" + ws + " -c user.coi.persistent=false" +
		" -c security.protection.delete=true -c user.coi.delete_protection=true -c "
	if !strings.Contains(string(b), want) {
		t.Errorf("want the protection pair after the persistence key on incus init; calls:\n%s", b)
	}
}

// A restart with protection on sets both keys of the pair before the start.
func TestLaunchContainerRunPhase_RestartProtectedSetsPair(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	logPath := fakeStoppedIncus(t, "run-protrestart",
		"config: {}\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n")
	a := runWorkspaceKeyApp(true)
	on := true
	a.cfg.Container.DeleteProtection = &on
	s := &runState{absWorkspace: ws, containerName: "run-protrestart", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	start := strings.Index(log, "start run-protrestart")
	for _, kv := range []string{"security.protection.delete=true", "user.coi.delete_protection=true"} {
		set := strings.Index(log, "config set run-protrestart "+kv)
		if set < 0 || start < 0 || set > start {
			t.Errorf("want %s set before the start; calls:\n%s", kv, log)
		}
	}
}

// A restart whose config turned protection off never clears the pair an
// earlier launch set: the note names the override command instead.
func TestLaunchContainerRunPhase_RestartConfigOffKeepsProtection(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	logPath := fakeStoppedIncus(t, "run-protoff",
		"config:\n  security.protection.delete: \"true\"\n  user.coi.delete_protection: \"true\"\n"+
			"devices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n")
	a := runWorkspaceKeyApp(true)
	s := &runState{absWorkspace: ws, containerName: "run-protoff", img: "coi-default", slot: 1}

	errMsg := captureOutput(t, &os.Stderr, func() {
		if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	b, _ := os.ReadFile(logPath)
	log := string(b)
	for _, sub := range []string{"security.protection.delete", "user.coi.delete_protection"} {
		if strings.Contains(log, "config set run-protoff "+sub) || strings.Contains(log, "config unset run-protoff "+sub) {
			t.Errorf("a config-off restart must not touch %s; calls:\n%s", sub, log)
		}
	}
	if !strings.Contains(errMsg, "run-protoff is delete-protected; config changes never remove it") {
		t.Errorf("stderr lacks the unprotect note:\n%s", errMsg)
	}
}
