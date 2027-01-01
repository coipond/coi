package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

const gcTestMarker = "GIT_CONFIG_COUNT,GIT_CONFIG_KEY_0,GIT_CONFIG_KEY_1,GIT_CONFIG_VALUE_0,GIT_CONFIG_VALUE_1"

// gcTestDeviceName mirrors session.commonDirDeviceName: the fixture device
// name must be the one the read-only sibling mount carries.
func gcTestDeviceName(rel string) string {
	sum := sha256.Sum256([]byte("gitcommon/" + rel))
	return "gitc-" + hex.EncodeToString(sum[:])[:16]
}

// gcTestSiblingConfigYAML is a fake config show answer whose devices mount a
// sibling worktree admin dir read-only.
func gcTestSiblingConfigYAML() string {
	n := gcTestDeviceName("worktrees/sib")
	return "config: {}\ndevices:\n" +
		"  git-worktree-common:\n    type: disk\n    source: /repo/.git\n    path: /repo/.git\n" +
		"  " + n + ":\n    type: disk\n    source: /repo/.git/worktrees/sib\n    path: /repo/.git/worktrees/sib\n    readonly: \"true\"\n"
}

// The coi run setup phase reaches the reconcile: a container whose devices
// mount a sibling read-only gets the git gc env during configure-container.
// Deleting the ApplyWorktreeGCEnv call there fails this test.
func TestConfigureContainerRunPhase_SetsWorktreeGCEnv(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	name := "run-gcenv"
	editPath := filepath.Join(t.TempDir(), "edit.yaml")
	fakeIncusCases(t, name, gcTestSiblingConfigYAML(), "RUNNING",
		`  *"config edit "*`+name+`) cat > `+editPath+` ;;
`)
	orig := ensureContainerAddress
	ensureContainerAddress = func(context.Context, string, session.AddressWaitOptions) error {
		return fmt.Errorf("container got no IPv4 address: %w", container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: t.TempDir(), containerName: name, mgr: container.NewManager(name)}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("configure-container with no address = %v, exit code %d, want 7", err, got)
	}

	body, readErr := os.ReadFile(editPath)
	if readErr != nil {
		t.Fatalf("configure-container wrote no config edit: %v", readErr)
	}
	for _, want := range []string{
		"environment.GIT_CONFIG_COUNT: \"2\"",
		"environment.GIT_CONFIG_KEY_0: gc.reflogExpire",
		"environment.GIT_CONFIG_KEY_1: gc.reflogExpireUnreachable",
		"user.coi.worktree_gc_env_keys: " + gcTestMarker,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the run setup phase did not set the git gc env (%s):\n%s", want, body)
		}
	}
}

// A forwarded GIT_CONFIG_* set reaches the command with coi's two entries
// folded in, so neither side is lost; the host's own copies are dropped from
// the fake's exec so only the staged env can supply them.
func TestRunCommandPhase_MergesForwardedGitConfig(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "user.email")
	t.Setenv("GIT_CONFIG_VALUE_0", "host@coi.test")
	out := filepath.Join(t.TempDir(), "out")
	name := "run-gcmerge"
	fakeIncusCases(t, name, "config:\n  user.coi.worktree_gc_env_keys: "+gcTestMarker+"\ndevices: {}\n", "",
		`  *"file push "*) for a; do :; done; cat > "/${a#*/}" ;;
  *" exec "*) while [ "$1" != "--" ]; do shift; done; shift; exec env -u GIT_CONFIG_COUNT -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 "$@" ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Defaults.ForwardEnv = []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"}
	a := &App{cfg: cfg}
	s := &runState{containerName: name, containerWorkspace: "/workspace"}

	var err error
	captureOutput(t, &os.Stderr, func() {
		_, err = a.runCommandPhase([]string{
			"sh", "-c",
			`printf '%s|%s|%s|%s|%s' "$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_KEY_1" "$GIT_CONFIG_KEY_2" "$GIT_CONFIG_VALUE_2" > ` + container.ShellQuote(out),
		}, s).Run(t.Context())
	})
	if err != nil {
		t.Fatalf("run-command: %v", err)
	}
	got, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatal(readErr)
	}
	want := "3|user.email|gc.reflogExpire|gc.reflogExpireUnreachable|never"
	if string(got) != want {
		t.Errorf("command GIT_CONFIG_* = %q, want %q", got, want)
	}
}

// The shell launch env merges the forwarded GIT_CONFIG_* the same way.
// Deleting the MergeWorktreeGCEnv call in buildContainerEnv fails this test.
func TestBuildContainerEnv_MergesForwardedGitConfig(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "2")
	t.Setenv("GIT_CONFIG_KEY_0", "user.email")
	t.Setenv("GIT_CONFIG_VALUE_0", "host@coi.test")
	t.Setenv("GIT_CONFIG_KEY_1", "user.name")
	t.Setenv("GIT_CONFIG_VALUE_1", "Host")
	name := "shell-gcmerge"
	fakeIncusCases(t, name, "config:\n  user.coi.worktree_gc_env_keys: "+gcTestMarker+"\ndevices: {}\n", "", "")
	cfg := config.GetDefaultConfig()
	cfg.Defaults.ForwardEnv = []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1"}
	a := &App{cfg: cfg}

	env, _, _, err := a.buildContainerEnv(context.Background(), &session.SetupResult{ContainerName: name, HomeDir: "/home/code"})
	if err != nil {
		t.Fatalf("buildContainerEnv: %v", err)
	}
	want := map[string]string{
		"GIT_CONFIG_COUNT":   "4",
		"GIT_CONFIG_KEY_0":   "user.email",
		"GIT_CONFIG_VALUE_0": "host@coi.test",
		"GIT_CONFIG_KEY_1":   "user.name",
		"GIT_CONFIG_VALUE_1": "Host",
		"GIT_CONFIG_KEY_2":   "gc.reflogExpire",
		"GIT_CONFIG_VALUE_2": "never",
		"GIT_CONFIG_KEY_3":   "gc.reflogExpireUnreachable",
		"GIT_CONFIG_VALUE_3": "never",
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("env[%s] = %q, want %q", k, env[k], v)
		}
	}
}

// When the launch's device PATCH folded the decision, the configure phase
// must not write the gc env again: deleting the flag check in
// configureContainerRunPhase fails this test. The write rides `config edit`
// stdin, so the fake saves the edit body for the assertion.
func TestConfigureContainerRunPhase_SkipsWhenFolded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	name := "run-gcfolded"
	editPath := filepath.Join(t.TempDir(), "edit.yaml")
	fakeIncusCases(t, name, gcTestSiblingConfigYAML(), "RUNNING",
		`  *"config edit "*`+name+`) cat > `+editPath+` ;;
`)
	orig := ensureContainerAddress
	ensureContainerAddress = func(context.Context, string, session.AddressWaitOptions) error {
		return fmt.Errorf("container got no IPv4 address: %w", container.ErrNoIPv4Address)
	}
	t.Cleanup(func() { ensureContainerAddress = orig })
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{
		absWorkspace: t.TempDir(), containerName: name, mgr: container.NewManager(name),
		worktreeGCEnvFolded: true,
	}
	var err error
	captureOutput(t, &os.Stderr, func() { _, err = a.configureContainerRunPhase(s).Run(context.Background()) })
	if got := ExitCodeFor(err); got != 7 {
		t.Fatalf("configure-container with no address = %v, exit code %d, want 7", err, got)
	}
	body, readErr := os.ReadFile(editPath)
	if os.IsNotExist(readErr) {
		return // nothing written at all: correctly skipped
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, v := range []string{"GIT_CONFIG", "gc.reflogExpire", "worktree_gc_env_keys"} {
		if strings.Contains(string(body), v) {
			t.Errorf("folded launch wrote the gc env (%s):\n%s", v, body)
		}
	}
}

// gcExecFake puts an incus on PATH whose config show carries coi's gc marker
// and whose exec saves the env script its stdin carries (both exec branches
// pass --env entries that way): the fixture for the container exec merge
// tests.
func gcExecFake(t *testing.T, name, envPath string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *"config show "*` + name + `) printf 'config:\n  user.coi.worktree_gc_env_keys: ` + gcTestMarker + `\ndevices: {}\n' ;;
  *" exec "*|exec*) case "$*" in *eval*) cat > ` + envPath + ` ;; esac ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// An exec-level GIT_CONFIG_COUNT replaces the container-level one Incus
// injects, so both exec branches fold coi's entries in after the caller's:
// neither side is silently lost. Deleting the MergeWorktreeGCEnv call in
// either branch of containerExecCmd fails this test.
func TestContainerExec_MergesGitConfig(t *testing.T) {
	for _, capture := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture=%v", capture), func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			name := fmt.Sprintf("exec-gcmerge-%v", capture)
			envPath := filepath.Join(t.TempDir(), "env")
			gcExecFake(t, name, envPath)
			args := []string{"container", "exec", name}
			if capture {
				args = append(args, "--capture")
			}
			args = append(args,
				"--env", "GIT_CONFIG_COUNT=1", "--env", "GIT_CONFIG_KEY_0=user.name", "--env", "GIT_CONFIG_VALUE_0=Exec",
				"--", "true")
			var err error
			captureOutput(t, &os.Stdout, func() { err = executeArgs(t, args...) })
			if err != nil {
				t.Fatalf("container exec: %v", err)
			}
			b, readErr := os.ReadFile(envPath)
			if readErr != nil {
				t.Fatalf("the exec carried no env script: %v", readErr)
			}
			got := string(b)
			for _, want := range []string{
				"export GIT_CONFIG_COUNT='3'", "export GIT_CONFIG_KEY_0='user.name'", "export GIT_CONFIG_VALUE_0='Exec'",
				"export GIT_CONFIG_KEY_1='gc.reflogExpire'", "export GIT_CONFIG_VALUE_1='never'",
				"export GIT_CONFIG_KEY_2='gc.reflogExpireUnreachable'", "export GIT_CONFIG_VALUE_2='never'",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("the exec env lost %s:\n%s", want, got)
				}
			}
		})
	}
}

// gcTestSiblingAPIJSON is a fake instance GET whose devices carry a read-only
// sibling worktree admin dir beside the RW common dir: the fold reads the
// container's devices from this GET.
func gcTestSiblingAPIJSON() string {
	n := gcTestDeviceName("worktrees/sib")
	return `{"description":"","devices":{` +
		`"git-worktree-common":{"type":"disk","source":"/repo/.git","path":"/repo/.git"},` +
		`"` + n + `":{"type":"disk","source":"/repo/.git/worktrees/sib","path":"/repo/.git/worktrees/sib","readonly":"true"}}}`
}

// The run launch records the fold on the runState, so the configure phase
// skips the reconciler write: deleting the s.worktreeGCEnvFolded assignment
// in launchContainerRunPhase's preStart hook fails the sibling case here,
// hardcoding it true fails the plain case.
func TestLaunchContainerRunPhase_RecordsGcEnvFold(t *testing.T) {
	for _, sibling := range []bool{true, false} {
		t.Run(fmt.Sprintf("sibling=%v", sibling), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws := t.TempDir()
			name := fmt.Sprintf("run-fold-%v", sibling)
			cases := ""
			if sibling {
				cases = `  *"query -X GET /1.0/instances/"*) echo '` + gcTestSiblingAPIJSON() + `' ;;
`
			}
			fakeIncusCases(t, name, "config: {}\ndevices: {}\n", "", cases)
			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Limits = config.LimitsConfig{}
			a := &App{cfg: cfg}
			s := &runState{absWorkspace: ws, containerName: name, img: "coi-default", slot: 1}
			var err error
			captureOutput(t, &os.Stderr, func() { _, err = a.launchContainerRunPhase(s).Run(context.Background()) })
			if err != nil {
				t.Fatalf("launch: %v", err)
			}
			if s.worktreeGCEnvFolded != sibling {
				t.Errorf("worktreeGCEnvFolded = %v, want %v", s.worktreeGCEnvFolded, sibling)
			}
		})
	}
}
