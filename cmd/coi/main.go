// Command coi runs AI coding tools inside isolated Incus containers; it is a
// thin entry point that executes the CLI and maps errors to exit codes.
package main

import (
	"errors"
	"fmt"
	"os"

	// Blank import: callerenv's init restores the caller's environment in
	// the incus-admin re-exec child before any other package init runs.
	_ "github.com/coipond/coi/internal/callerenv"
	"github.com/coipond/coi/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		var exitErr *cli.ExitCodeError
		if errors.As(err, &exitErr) {
			// An ExitCodeError carries its own code and (optional) user-facing
			// message; print it bare, and exit silently when there is none.
			if exitErr.Message != "" {
				fmt.Fprintln(os.Stderr, exitErr.Message)
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(cli.ExitCodeFor(err))
	}
}
