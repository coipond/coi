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
