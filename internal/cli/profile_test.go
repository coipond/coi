package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// printProfileContainer prints every key HasContainerConfig counts — a
// profile that only sets delete_protection must not print an empty header.
func TestPrintProfileContainer_DeleteProtection(t *testing.T) {
	on := true
	p := &config.ProfileConfig{}
	p.Container.DeleteProtection = &on
	out := captureOutput(t, &os.Stdout, func() { printProfileContainer(p) })
	if !strings.Contains(out, "[container]") || !strings.Contains(out, "delete_protection = true") {
		t.Errorf("output lacks the key:\n%s", out)
	}
}
