package cli

import (
	"errors"
	"fmt"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/spf13/cobra"
)

// Process exit codes. Codes 1 and 2 predate this list; the named codes let the
// CLI map typed errors to a deliberate, documented status instead of collapsing
// every failure to 1.
const (
	ExitGeneric           = 1 // unclassified failure
	ExitUsage             = 2 // bad flags/arguments/format
	ExitIncusUnavailable  = 3 // incus not installed or daemon unreachable
	ExitContainerNotFound = 4 // targeted container does not exist
	ExitConfig            = 5 // configuration could not be loaded/parsed/validated
	// ExitMaxDuration: coi run stopped the container at [limits.runtime]
	// max_duration. 124 is timeout(1)'s code for the same end.
	ExitMaxDuration = 124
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
	}
	return ExitGeneric
}
