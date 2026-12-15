package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/container"
)

// checkIncusVersion fails below the minimum Incus version and prints the
// startup warning below the recommended one.
func checkIncusVersion() error {
	warning, err := container.CheckIncusVersion()
	if err != nil {
		return err
	}
	if warning != "" {
		fmt.Fprintf(os.Stderr, "%s\n", warning)
	}
	return nil
}

// checkIncus fails when Incus is not reachable or is below the minimum
// version. The `incus info` and `incus version` round trips are independent,
// so they run side by side.
func checkIncus() error {
	versionErr := make(chan error, 1)
	go func() { versionErr <- checkIncusVersion() }()
	if !container.Available() {
		return container.IncusNotAvailableError()
	}
	return <-versionErr
}
