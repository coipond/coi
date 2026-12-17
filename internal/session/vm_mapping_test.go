package session

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

// A VM never shifts and the mapping step makes no Incus call: raw.idmap is
// written at init and verified before the first start.
func TestUIDMappingFor_VMNeverShifts(t *testing.T) {
	logPath := fakeLimitsIncus(t, "vm-map-1", "")
	useShift, applied, err := UIDMappingFor(instance.VM(), "vm-map-1", []string{t.TempDir()}, false, nil)
	if err != nil || useShift || !applied {
		t.Errorf("UIDMappingFor(vm) = shift %v, applied %v, err %v; want false, true, nil", useShift, applied, err)
	}
	if ReuseUIDMappingFor(instance.VM(), "vm-map-1", []string{t.TempDir()}, false, nil) {
		t.Error("ReuseUIDMappingFor(vm) = true, want false")
	}
	if b, _ := os.ReadFile(logPath); strings.TrimSpace(string(b)) != "" {
		t.Errorf("incus was called:\n%s", b)
	}
}
