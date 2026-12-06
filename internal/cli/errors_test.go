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
		{"build", "x"},
		{"completion", "bash", "x"},
		{"container", "launch", "img"},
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
		{"hosts", "add", "c1", "10.0.0.1"},
		{"hosts", "list"},
		{"hosts", "remove", "c1"},
		{"image", "publish", "c1"},
		{"image", "delete"},
		{"image", "exists"},
		{"image", "cleanup"},
		{"image", "info"},
		{"info", "a", "b"},
		{"kill"},
		{"list", "foo"},
		{"persist"},
		{"profile", "info"},
		{"profile", "show"},
		{"profile", "create"},
		{"profile", "edit"},
		{"profile", "delete"},
		{"shell", "a", "b"},
		{"shutdown"},
		{"snapshot", "create", "a", "b"},
		{"snapshot", "restore"},
		{"snapshot", "delete", "a", "b"},
		{"snapshot", "info"},
		{"supervise", "x"},
		{"tmux", "send", "s1"},
		{"tmux", "capture"},
		{"top", "a", "b"},
		{"unfreeze", "a", "b"},
		{"validate", "profile"},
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
