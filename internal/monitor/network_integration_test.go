//go:build integration

package monitor

import (
	"os/exec"
	"testing"
)

// TestHiddenNetnsScriptReadsNamespaceNoThreadIsInAsRoot runs the holder and
// the script as root, for hosts that refuse unprivileged user namespaces.
func TestHiddenNetnsScriptReadsNamespaceNoThreadIsInAsRoot(t *testing.T) {
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skipf("sudo -n not available: %v", err)
	}
	checkHiddenNetnsScript(t, []string{"sudo", "-n"}, []string{"sudo", "-n"})
}
