package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/spf13/cobra"
)

func TestExitCodeFor(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"generic", errors.New("boom"), ExitGeneric},
		{"explicit ExitCodeError wins", &ExitCodeError{Code: 2, Message: "bad flag"}, 2},
		{"explicit ExitCodeError wrapped", fmt.Errorf("ctx: %w", &ExitCodeError{Code: 7}), 7},
		{"incus unavailable", fmt.Errorf("ctx: %w", container.ErrIncusUnavailable), ExitIncusUnavailable},
		{"container not found", fmt.Errorf("ctx: %w", container.ErrContainerNotFound), ExitContainerNotFound},
		{"config error", &config.ConfigError{Err: errors.New("bad toml")}, ExitConfig},
		{"incus not installed (shell/run/build check)", fmt.Errorf("validate-env: %w", container.SentinelError(container.ErrIncusUnavailable, "incus is not installed — please install Incus first")), ExitIncusUnavailable},
		{"--container target missing", container.SentinelError(container.ErrContainerNotFound, "container 'x' not found"), ExitContainerNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExitCodeFor(tc.err); got != tc.want {
				t.Errorf("ExitCodeFor(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

// An explicit ExitCodeError must take precedence even when a sentinel is also
// present in the chain, so a command's deliberate code is never overridden.
func TestExitCodeFor_ExitCodeErrorBeatsSentinel(t *testing.T) {
	err := fmt.Errorf("%w: %w", &ExitCodeError{Code: 9}, container.ErrContainerNotFound)
	if got := ExitCodeFor(err); got != 9 {
		t.Errorf("explicit ExitCodeError must win: got %d, want 9", got)
	}
}

func TestCommandArgsErrorsExitUsage(t *testing.T) {
	cases := [][]string{
		{"attach", "a", "b"},
		{"audit", "c1", "extra"},
		{"build", "x"},
		{"clean", "x"},
		{"completion", "bash", "x"},
		{"container", "launch", "img"},
		{"container", "list", "x"},
		{"container", "start"},
		{"container", "stop"},
		{"container", "delete"},
		{"container", "exec", "c1"},
		{"container", "exists"},
		{"container", "running"},
		{"container", "mount", "c1", "dev", "/src"},
		{"container", "info"},
		{"file", "push", "src"},
		{"file", "pull", "c1:/src"},
		{"health", "x"},
		{"hosts", "add", "c1", "10.0.0.1"},
		{"hosts", "list"},
		{"hosts", "remove", "c1"},
		{"image", "list", "x"},
		{"image", "publish", "c1"},
		{"image", "delete"},
		{"image", "exists"},
		{"image", "cleanup"},
		{"image", "info"},
		{"info", "a", "b"},
		{"kill"},
		{"list", "foo"},
		{"logs", "c1", "extra"},
		{"monitor", "c1", "extra"},
		{"persist"},
		{"profile", "info"},
		{"profile", "list", "x"},
		{"profile", "show"},
		{"profile", "create"},
		{"profile", "edit"},
		{"profile", "delete"},
		{"schema", "profile", "x"},
		{"shell", "a", "b"},
		{"shutdown"},
		{"snapshot", "create", "a", "b"},
		{"snapshot", "list", "x"},
		{"snapshot", "restore"},
		{"snapshot", "delete", "a", "b"},
		{"snapshot", "info"},
		{"supervise", "x"},
		{"tmux", "send", "s1"},
		{"tmux", "capture"},
		{"tmux", "list", "x"},
		{"tool", "spec", "x"},
		{"top", "a", "b"},
		{"trust", "x"},
		{"unfreeze", "a", "b"},
		{"untrust", "x"},
		{"update", "x"},
		{"update", "core", "x"},
		{"update", "patterns", "x"},
		{"validate", "profile"},
		{"version", "x"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := executeWithProfiles(t, nil, "", args...)
			var ece *ExitCodeError
			if !errors.As(err, &ece) || ece.Code != ExitUsage {
				t.Fatalf("coi %s = %v, want an ExitCodeError with code %d", strings.Join(args, " "), err, ExitUsage)
			}
		})
	}
}

// Every command's positional-argument check, including ones added later, must
// fail with ExitUsage: a plain cobra validator would exit 1.
func TestAllCommandArgsChecksUseExitUsage(t *testing.T) {
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Args != nil {
			for _, args := range [][]string{nil, make([]string, 9)} {
				err := cmd.Args(cmd, args)
				var ece *ExitCodeError
				if err != nil && (!errors.As(err, &ece) || ece.Code != ExitUsage) {
					t.Errorf("%s with %d args: %v, want an ExitCodeError with code %d", cmd.CommandPath(), len(args), err, ExitUsage)
				}
			}
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
}

// A runnable command with a nil Args silently accepts extra positional
// arguments (cobra defaults to ArbitraryArgs), so every command that can run
// must declare its check. The root is the one exception: with Args nil,
// cobra's Find applies legacyArgs to a root that has subcommands and rejects
// any positional as "unknown command" before Run; an Args validator cannot
// replace that path (help's Run calls Find), so the root must keep Args nil.
func TestEveryRunnableCommandHasArgsCheck(t *testing.T) {
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Run != nil || cmd.RunE != nil {
			switch {
			case cmd == rootCmd && cmd.Args != nil:
				t.Errorf("rootCmd must keep Args nil so cobra's Find rejects unknown commands, got a set Args")
			case cmd != rootCmd && cmd.Args == nil:
				t.Errorf("%s is runnable but has no Args check: extra positional arguments would be silently accepted", cmd.CommandPath())
			}
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
}

// A positional that names no subcommand is an unknown command on the root,
// not a shell alias: the typo must not reach the alias path.
func TestRootRejectsUnknownCommand(t *testing.T) {
	err := executeWithProfiles(t, nil, "", "nosuch")
	if err == nil || !strings.Contains(err.Error(), `unknown command "nosuch"`) {
		t.Fatalf("coi nosuch = %v, want an unknown-command error", err)
	}
	err = executeWithProfiles(t, nil, "", "lst")
	if err == nil || !strings.Contains(err.Error(), `unknown command "lst"`) {
		t.Fatalf("coi lst = %v, want an unknown-command error", err)
	}
	if !strings.Contains(err.Error(), "Did you mean this?") {
		t.Errorf("coi lst = %v, want a suggestion of list", err)
	}
}

// Each Args check must match its Use line: accept the documented maximum and
// reject one more. max is the largest accepted count (-1: any number).
func TestArgsChecksMatchTheirUseLine(t *testing.T) {
	byPath := map[string]*cobra.Command{}
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		byPath[cmd.CommandPath()] = cmd
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)

	cases := []struct {
		path string
		max  int
	}{
		{"coi audit", 1},
		{"coi clean", 0},
		{"coi container list", 0},
		{"coi health", 0},
		{"coi image list", 0},
		{"coi kill", -1},
		{"coi logs", 1},
		{"coi monitor", 1},
		{"coi persist", -1},
		{"coi profile list", 0},
		{"coi schema profile", 0},
		{"coi shutdown", -1},
		{"coi snapshot list", 0},
		{"coi tmux list", 0},
		{"coi tool spec", 0},
		{"coi trust", 0},
		{"coi untrust", 0},
		{"coi update", 0},
		{"coi update core", 0},
		{"coi update patterns", 0},
		{"coi version", 0},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			cmd, ok := byPath[tc.path]
			if !ok {
				t.Fatalf("%s not in the command tree", tc.path)
			}
			if cmd.Args == nil {
				t.Fatalf("%s has no Args check", tc.path)
			}
			if tc.max >= 0 {
				if err := cmd.Args(cmd, make([]string, tc.max)); err != nil {
					t.Errorf("%s with %d args: %v, want no error", tc.path, tc.max, err)
				}
			}
			probe := tc.max + 1
			if probe < 0 {
				probe = 10
			}
			err := cmd.Args(cmd, make([]string, probe))
			var ece *ExitCodeError
			if tc.max < 0 {
				if err != nil {
					t.Errorf("%s with %d args: %v, want no error (variadic)", tc.path, probe, err)
				}
				return
			}
			if !errors.As(err, &ece) || ece.Code != ExitUsage {
				t.Errorf("%s with %d args: %v, want an ExitCodeError with code %d", tc.path, probe, err, ExitUsage)
			}
		})
	}
}
