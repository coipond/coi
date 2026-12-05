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
