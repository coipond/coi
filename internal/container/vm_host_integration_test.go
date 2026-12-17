//go:build integration

package container

import "testing"

// On a host that can run VMs every requirement is found, and the paths are real.
func TestVMHostRequirements_Host(t *testing.T) {
	for _, r := range VMHostRequirements() {
		t.Logf("%-18s found=%q", r.Name, r.Found)
		if !r.OK() {
			t.Skipf("%s not available on this host: %s", r.Name, r.Missing)
		}
	}
	if err := VMHostPreflight(); err != nil {
		t.Errorf("preflight: %v", err)
	}
}
