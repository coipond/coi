package container

import (
	"strings"
	"testing"
)

// Secure Boot is left to Incus: coi neither sets nor verifies it.
func TestVMHardening_SecureBootNotForced(t *testing.T) {
	for _, a := range VMHardeningArgs() {
		if strings.Contains(a, "secureboot") {
			t.Errorf("init arg %q forces secureboot", a)
		}
	}
	if v := vmHardeningViolations(map[string]string{
		"security.nesting": "false", "security.guestapi": "false", "security.agent.metrics": "false",
		RawIdmapKey: VMRawIdmap(),
	}); len(v) != 0 {
		t.Errorf("violations with no secureboot key: %v", v)
	}
}
