package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/policyaudit"
)

// recordPolicy writes decisions to containerName's audit log; a failed write
// is a warning, never fatal.
func recordPolicy(containerName string, decisions []policyaudit.Decision) {
	if err := policyaudit.Write(containerName, decisions...); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to record policy decisions in the audit log: %v\n", err)
	}
}
