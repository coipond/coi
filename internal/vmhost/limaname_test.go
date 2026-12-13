package vmhost

import "testing"

// Colima runs Lima VMs named "colima" (or "colima-<profile>"); anything else
// Lima-like is plain Lima. Health output used to say "colima" for both.
func TestLimaName(t *testing.T) {
	for _, tc := range []struct{ hostname, want string }{
		{"colima", "colima"},
		{"colima-dev", "colima"},
		{"COLIMA", "colima"},
		{"lima-coi", "lima"},
		{"lima-default", "lima"},
		{"", "lima"},
	} {
		if got := limaName(tc.hostname); got != tc.want {
			t.Errorf("limaName(%q) = %q, want %q", tc.hostname, got, tc.want)
		}
	}
}
