package cli

import "testing"

// The VM host checks read as "VM KVM", not "Vm Kvm".
func TestFormatCheckName_VMLabels(t *testing.T) {
	for name, want := range map[string]string{"vm_kvm": "VM KVM", "vm_vhost_vsock": "VM vhost-vsock", "vm_virtiofsd": "VM virtiofsd"} {
		if got := formatCheckName(name); got != want {
			t.Errorf("formatCheckName(%q) = %q, want %q", name, got, want)
		}
	}
}
