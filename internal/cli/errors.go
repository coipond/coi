package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/spf13/cobra"
)

// Process exit codes. Codes 1 and 2 predate this list; the named codes let the
// CLI map typed errors to a deliberate, documented status instead of collapsing
// every failure to 1.
const (
	ExitGeneric              = 1   // unclassified failure
	ExitUsage                = 2   // bad flags/arguments/format
	ExitIncusUnavailable     = 3   // incus not installed or daemon unreachable
	ExitContainerNotFound    = 4   // targeted container does not exist
	ExitConfig               = 5   // configuration could not be loaded/parsed/validated
	ExitAddressPoolExhausted = 6   // incus network had no free address for the container
	ExitNoIPv4Address        = 7   // started container never got an IPv4 address despite a DHCP renewal and one restart
	ExitMaxDuration          = 124 // coi run stopped at max_duration, as timeout(1)
	ExitExecTimeout          = 124 // coi container exec stopped at [exec] timeout, as timeout(1)
)

// ExitCodeError is returned by commands that need to exit with a specific
// non-zero code (e.g., health checks, container exec, coi run). Returning
// this through cobra instead of calling os.Exit() directly ensures that
// deferred cleanup (container deletion, firewall teardown) runs before the
// process exits.
type ExitCodeError struct {
	Code    int
	Message string
}

// Error returns Message, or "exit code N" when Message is empty.
func (e *ExitCodeError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

// usageArgs wraps a positional-argument validator so its error exits with
// ExitUsage; cobra's own validators return plain errors, which exit 1.
func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd, args); err != nil {
			return &ExitCodeError{Code: ExitUsage, Message: err.Error()}
		}
		return nil
	}
}

// unknownSubcommandArgs rejects a positional argument that does not name a
// subcommand, mirroring cobra's root message (with "Did you mean" suggestions).
// Cobra's legacyArgs only checks the root, so a parent that only dispatches to
// subcommands needs this to reject a bad subcommand.
//
// It sets SilenceUsage so only the error line prints: cobra dumps the command's
// usage for any error, and this runs before that check. A flag error fires
// earlier, in flag parsing, so it still prints usage.
func unknownSubcommandArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	var suggestions strings.Builder
	if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
		suggestions.WriteString("\n\nDid you mean this?\n")
		for _, name := range s {
			fmt.Fprintf(&suggestions, "\t%v\n", name)
		}
	}
	cmd.SilenceUsage = true
	return fmt.Errorf("unknown command %q for %q%s", args[0], cmd.CommandPath(), suggestions.String())
}

// incusCheckError reports a failed Incus existence or state check of subject.
// The check's own error is not always classified by ClassifyIncusErr (a refused
// query, a bad project), and exit 1 means "no", so an Incus failure must carry
// ErrIncusUnavailable itself or it would read as a negative answer.
func incusCheckError(subject string, err error) error {
	return fmt.Errorf("failed to check %s: %w", subject,
		container.SentinelError(container.ErrIncusUnavailable, err.Error()))
}

// ExitCodeFor maps an error to a process exit code. An explicit ExitCodeError
// wins; otherwise typed/sentinel errors map to their dedicated code; anything
// else is ExitGeneric.
func ExitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	var ece *ExitCodeError
	if errors.As(err, &ece) {
		return ece.Code
	}
	var cfgErr *config.ConfigError
	switch {
	case errors.As(err, &cfgErr):
		return ExitConfig
	case errors.Is(err, container.ErrIncusUnavailable):
		return ExitIncusUnavailable
	case errors.Is(err, container.ErrContainerNotFound):
		return ExitContainerNotFound
	case errors.Is(err, container.ErrAddressPoolExhausted):
		return ExitAddressPoolExhausted
	case errors.Is(err, container.ErrNoIPv4Address):
		return ExitNoIPv4Address
	}
	// cobra and pflag report an unknown command or an unknown flag as a plain
	// formatted error with no typed sentinel to match on, so recognise them by
	// their message prefix and treat them as usage errors.
	msg := err.Error()
	if strings.HasPrefix(msg, `unknown command "`) ||
		strings.HasPrefix(msg, "unknown flag: ") ||
		strings.HasPrefix(msg, "unknown shorthand flag: ") {
		return ExitUsage
	}
	return ExitGeneric
}
