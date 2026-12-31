package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// Pool exhaustion exits its own code (6) through the wrapping the start paths
// really produce: StartWithAddressRetry joins the sentinel to the last start
// error, and the start phase wraps that as "failed to start container: %w".
func TestExitCodeFor_AddressPoolExhausted(t *testing.T) {
	startErr := errors.New(`Error: Failed to start device "eth0": No available IP could not be found`)
	err := fmt.Errorf("failed to start container: %w",
		fmt.Errorf("%w after 5 start attempts: %w", container.ErrAddressPoolExhausted, startErr))
	if got := ExitCodeFor(err); got != 6 {
		t.Errorf("ExitCodeFor(%v) = %d, want 6", err, got)
	}
}

// A started container that never got an address exits its own code (7)
// through the wraps the start paths really produce.
func TestExitCodeFor_NoIPv4Address(t *testing.T) {
	err := fmt.Errorf("failed to apply network isolation, container stopped: %w",
		fmt.Errorf("container coi-abc12345-1 got no IPv4 address from DHCP after a lease renewal and one restart: %w",
			container.ErrNoIPv4Address))
	if got := ExitCodeFor(err); got != 7 {
		t.Errorf("ExitCodeFor(%v) = %d, want 7", err, got)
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
// fail with ExitUsage: a plain cobra validator would exit 1. The walk also
// pins which commands may have no check: a runnable command with a nil Args
// silently accepts extra positional arguments (cobra defaults to
// ArbitraryArgs), so every runnable command must declare one — except the
// root, which must keep Args nil: only then does cobra's Find apply
// legacyArgs and reject any positional as "unknown command" before Run; an
// Args validator cannot replace that path (help's Run calls Find).
func TestAllCommandArgsChecksUseExitUsage(t *testing.T) {
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Run != nil || cmd.RunE != nil {
			switch {
			case cmd == rootCmd && cmd.Args != nil:
				t.Errorf("rootCmd must keep Args nil so cobra's Find rejects unknown commands")
			case cmd != rootCmd && cmd.Args == nil:
				t.Errorf("%s is runnable but has no Args check: extra positional arguments would be silently accepted", cmd.CommandPath())
			}
		}
		if cmd.Args != nil {
			// unknownSubcommandArgs sets SilenceUsage as a side effect; restore
			// it so a later test on this command still sees usage on a bad flag.
			saved := cmd.SilenceUsage
			for _, args := range [][]string{nil, make([]string, 9)} {
				err := cmd.Args(cmd, args)
				if err != nil && ExitCodeFor(err) != ExitUsage {
					t.Errorf("%s with %d args: %v, want exit code %d", cmd.CommandPath(), len(args), err, ExitUsage)
				}
			}
			cmd.SilenceUsage = saved
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
}

// An unknown flag is a usage error: it exits ExitUsage (2), not the generic 1.
func TestUnknownFlagExitsUsage(t *testing.T) {
	cases := [][]string{
		{"build", "--bogus"},
		{"list", "--bogus"},
		{"run", "--bogus"},
		{"--bogus-flag"},
		{"-x"},
		{"list", "-Z"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := executeWithProfiles(t, nil, "", args...)
			if err == nil || ExitCodeFor(err) != ExitUsage {
				t.Fatalf("coi %s = %v, want exit code %d", strings.Join(args, " "), err, ExitUsage)
			}
		})
	}
}

// A flag whose value is of the wrong type or missing is NOT an unknown flag: it
// keeps its exit code (ExitGeneric), matching the wiki's Exit Codes table. Only
// the flag's *name* being unknown is a usage error.
func TestFlagValueErrorStaysGeneric(t *testing.T) {
	cases := [][]string{
		{"--slot", "abc"},
		{"list", "--format"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := executeWithProfiles(t, nil, "", args...)
			if err == nil || ExitCodeFor(err) != ExitGeneric {
				t.Fatalf("coi %s = %v, want exit code %d", strings.Join(args, " "), err, ExitGeneric)
			}
		})
	}
}

// A flag error on a dispatch-only parent still prints the command's usage, like
// every other command.
func TestDispatchOnlyParentFlagErrorPrintsUsage(t *testing.T) {
	for _, args := range [][]string{{"container", "--bogus"}, {"update", "--bogus"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var buf bytes.Buffer
			err := executeArgsTo(t, &buf, args...)
			if err == nil || ExitCodeFor(err) != ExitUsage {
				t.Fatalf("coi %s = %v, want exit code %d", strings.Join(args, " "), err, ExitUsage)
			}
			if !strings.Contains(buf.String(), "Usage:") {
				t.Fatalf("coi %s should print usage on a bad flag; got:\n%s", strings.Join(args, " "), buf.String())
			}
		})
	}
}

// The unknown-subcommand error suppresses the usage dump (only the error line
// prints), unlike a flag error.
func TestUnknownSubcommandSuppressesUsage(t *testing.T) {
	var buf bytes.Buffer
	err := executeArgsTo(t, &buf, "container", "bogus")
	if err == nil || ExitCodeFor(err) != ExitUsage {
		t.Fatalf("coi container bogus = %v, want exit code %d", err, ExitUsage)
	}
	if strings.Contains(buf.String(), "Usage:") {
		t.Fatalf("unknown subcommand should print only the error, not usage; got:\n%s", buf.String())
	}
}

// An unknown command is a usage error: it exits ExitUsage (2), at the root and
// under a dispatch-only parent alike.
func TestUnknownCommandExitsUsage(t *testing.T) {
	cases := [][]string{
		{"bogus-command"},
		{"completion", "bogus"},
		{"container", "bogus"},
		{"file", "bogus"},
		{"hosts", "bogus"},
		{"image", "bogus"},
		{"profile", "bogus"},
		{"schema", "bogus"},
		{"snapshot", "bogus"},
		{"tmux", "bogus"},
		{"tool", "bogus"},
		{"validate", "bogus"},
		{"update", "bogus"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := executeWithProfiles(t, nil, "", args...)
			if err == nil || ExitCodeFor(err) != ExitUsage {
				t.Fatalf("coi %s = %v, want exit code %d", strings.Join(args, " "), err, ExitUsage)
			}
		})
	}
}

// Rejecting an unknown command must keep cobra's helpful output: the "Did you
// mean this?" suggestion for a near-miss, and the "Unknown help topic" line for
// `coi help <unknown>`.
func TestUnknownCommandKeepsSuggestionsAndHelpTopic(t *testing.T) {
	t.Run("root suggestion", func(t *testing.T) {
		var buf bytes.Buffer
		err := executeArgsTo(t, &buf, "lst")
		if err == nil || ExitCodeFor(err) != ExitUsage {
			t.Fatalf("coi lst = %v, want exit code %d", err, ExitUsage)
		}
		// main.go prints the returned error with the "Error:" prefix; the
		// suggestion text lives in the error message, not cobra's output.
		if !strings.Contains(err.Error(), "Did you mean this?") || !strings.Contains(err.Error(), "list") {
			t.Fatalf("coi lst error missing suggestion: %v", err)
		}
	})
	t.Run("dispatch-only parent suggestion", func(t *testing.T) {
		err := executeArgsTo(t, &bytes.Buffer{}, "container", "launc")
		if err == nil || ExitCodeFor(err) != ExitUsage {
			t.Fatalf("coi container launc = %v, want exit code %d", err, ExitUsage)
		}
		if !strings.Contains(err.Error(), "Did you mean this?") || !strings.Contains(err.Error(), "launch") {
			t.Fatalf("coi container launc error missing suggestion: %v", err)
		}
	})
	t.Run("help topic", func(t *testing.T) {
		var buf bytes.Buffer
		if err := executeArgsTo(t, &buf, "help", "bogus"); err != nil {
			t.Fatalf("coi help bogus = %v, want nil (exit 0)", err)
		}
		if !strings.Contains(buf.String(), "Unknown help topic") {
			t.Fatalf("coi help bogus output missing help-topic line:\n%s", buf.String())
		}
	})
}

// `coi update` has subcommands AND its own RunE, so it must not be marked
// dispatch-only: a bare run does real work and needs the config loaded.
func TestUpdateCommandIsNotDispatchOnly(t *testing.T) {
	if updateCmd.Annotations[dispatchOnlyAnnotation] == "true" {
		t.Fatal("coi update must not be marked dispatch-only: it does real work on a bare run and needs the config loaded")
	}
}

// Every parent that only dispatches to subcommands must be marked and reject an
// unknown subcommand with ExitUsage. Walking the finished command tree catches
// one added without being handled in init().
func TestAllDispatchOnlyParentsRejectUnknownSubcommand(t *testing.T) {
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd != rootCmd && cmd.HasSubCommands() && cmd.Run == nil && cmd.RunE == nil {
			if cmd.Annotations[dispatchOnlyAnnotation] != "true" {
				t.Errorf("%s is a dispatch-only parent but is not marked; add it to init()", cmd.CommandPath())
			}
			if err := cmd.Args(cmd, []string{"bogus"}); err == nil || ExitCodeFor(err) != ExitUsage {
				t.Errorf("%s bogus subcommand = %v, want exit code %d", cmd.CommandPath(), err, ExitUsage)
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

// Each Args check accepts the largest argument count its Use line documents
// (max; -1: any number). Rejecting one more is pinned by
// TestCommandArgsErrorsExitUsage through the real CLI.
func TestArgsChecksAcceptDocumentedMax(t *testing.T) {
	cases := []struct {
		path []string
		max  int
	}{
		{[]string{"audit"}, 1},
		{[]string{"clean"}, 0},
		{[]string{"container", "list"}, 0},
		{[]string{"health"}, 0},
		{[]string{"image", "list"}, 0},
		{[]string{"kill"}, -1},
		{[]string{"logs"}, 1},
		{[]string{"monitor"}, 1},
		{[]string{"persist"}, -1},
		{[]string{"profile", "list"}, 0},
		{[]string{"schema", "profile"}, 0},
		{[]string{"shutdown"}, -1},
		{[]string{"snapshot", "list"}, 0},
		{[]string{"tmux", "list"}, 0},
		{[]string{"tool", "spec"}, 0},
		{[]string{"trust"}, 0},
		{[]string{"untrust"}, 0},
		{[]string{"update"}, 0},
		{[]string{"update", "core"}, 0},
		{[]string{"update", "patterns"}, 0},
		{[]string{"version"}, 0},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.path, " "), func(t *testing.T) {
			cmd, _, err := rootCmd.Find(tc.path)
			if err != nil {
				t.Fatalf("Find(%v): %v", tc.path, err)
			}
			n := tc.max
			if n < 0 {
				n = 10
			}
			if err := cmd.Args(cmd, make([]string, n)); err != nil {
				t.Errorf("%s with %d args: %v, want no error", strings.Join(tc.path, " "), n, err)
			}
		})
	}
}

// A parent command run without a subcommand still prints help and exits 0; only
// an unknown subcommand is a usage error.
func TestBareDispatchOnlyParentExitsZero(t *testing.T) {
	for _, name := range []string{
		"completion", "container", "file", "hosts", "image", "profile",
		"schema", "snapshot", "tmux", "tool", "validate",
	} {
		t.Run(name, func(t *testing.T) {
			if err := executeWithProfiles(t, nil, "", name); err != nil {
				t.Fatalf("coi %s = %v, want nil (help, exit 0)", name, err)
			}
		})
	}
}

// A bare dispatch-only parent prints help even with a broken config: it does no
// work, so it must not fail on a config it never reads.
func TestBareDispatchOnlyParentIgnoresBrokenConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".coi", "config.toml"), []byte("not = = valid toml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := executeArgs(t, "container"); err != nil {
		t.Fatalf("coi container with a broken config = %v, want nil (help, exit 0)", err)
	}
}
