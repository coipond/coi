package container

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/coipond/coi/internal/vmhost"
)

// vmHardeningKeys is the VM key set, key -> required
// effective value. None of the LXC-only keys (security.privileged,
// security.idmap.isolated, security.syscalls.*, raw.lxc, linux.sysctl.*) is
// written to a VM: Incus ignores or rejects them there, and the hypervisor
// boundary replaces what they do.
//
//   - security.secureboot is not forced either way: it is left to Incus.
//   - security.nesting=false: on a VM this is nested virtualisation.
//   - security.guestapi=false: no /dev/incus device topology in the guest.
//   - security.agent.metrics=false: the incus-agent does not serve metrics.
var vmHardeningKeys = []struct{ key, want string }{
	{"security.nesting", "false"},
	{"security.guestapi", "false"},
	{"security.agent.metrics", "false"},
}

// VMHardeningArgs returns the `key=value` pairs realizing the VM policy, for
// `incus init -c`. Every key of vmHardeningKeys appears exactly once.
func VMHardeningArgs() []string {
	args := make([]string, 0, len(vmHardeningKeys))
	for _, k := range vmHardeningKeys {
		args = append(args, k.key+"="+k.want)
	}
	return args
}

// VMInitConfigArgs is the `incus init` argv tail of a new VM: the VM key set
// and the raw.idmap, each as `-c key=value`. The one list every create path
// (the run pipeline's launch and the session's init) appends, in place of the
// LXC-only InitConfigArgs.
func VMInitConfigArgs() []string {
	var args []string
	for _, kv := range VMHardeningArgs() {
		args = append(args, "-c", kv)
	}
	return append(args, "-c", RawIdmapKey+"="+VMRawIdmap())
}

// SecureNewVM verifies a freshly initialised VM before its first boot, in
// EVERY network mode: the VM key set and raw.idmap on the expanded config, then
// the eth0 anti-spoofing keys (set, then verified). Any failure is an error:
// the caller stops and removes the VM.
func SecureNewVM(name string) error {
	if err := VerifyVMHardening(name); err != nil {
		return err
	}
	return secureVMNIC(name)
}

// ReconcileVMHardening is the reuse counterpart for a STOPPED VM: its eth0
// keys are set when missing and verified, and the VM key set and raw.idmap are
// verified (a reused VM keeps them from init; one that lost them is refused,
// not patched). It runs in every network mode and never degrades to a warning.
// changed reports whether the NIC keys were written.
func ReconcileVMHardening(name string) (changed bool, err error) {
	if err := VerifyVMHardening(name); err != nil {
		return false, err
	}
	changed, err = ReconcileNICSecurity(name)
	if err != nil {
		return changed, fmt.Errorf("VM NIC anti-spoofing is not in effect on %s: %w", name, err)
	}
	return changed, nil
}

// VerifyVMHardening reads the EXPANDED (profile-inherited) config of a VM
// before its first boot and errors when any VM hardening key has a value other
// than the policy's: a profile that widens one is not trusted, and a key Incus
// did not take is not assumed. Same fail-closed contract as
// VerifyKernelSurfacePolicy.
func VerifyVMHardening(name string) error {
	expanded := make(map[string]string, len(vmHardeningKeys)+1)
	for _, k := range vmHardeningKeys {
		v, err := IncusOutput("config", "get", "--expanded", name, k.key)
		if err != nil {
			return fmt.Errorf("read %s from %s: %w", k.key, name, err)
		}
		expanded[k.key] = v
	}
	idmap, err := IncusOutput("config", "get", "--expanded", name, RawIdmapKey)
	if err != nil {
		return fmt.Errorf("read %s from %s: %w", RawIdmapKey, name, err)
	}
	expanded[RawIdmapKey] = idmap
	if v := vmHardeningViolations(expanded); len(v) > 0 {
		return fmt.Errorf("VM hardening policy cannot be enforced: %s in effect; remove the key(s) from the instance's Incus profile(s)",
			strings.Join(v, ", "))
	}
	return nil
}

// vmHardeningViolations is the pure core of VerifyVMHardening: given EXPANDED
// config, the keys whose effective value differs from the policy. An unset or
// unparseable value is a violation (nothing is assumed).
func vmHardeningViolations(expanded map[string]string) []string {
	var violations []string
	for _, k := range vmHardeningKeys {
		got := strings.TrimSpace(expanded[k.key])
		if incusTruthy(got) != (k.want == "true") || !isIncusBool(got) {
			violations = append(violations, fmt.Sprintf("%s=%q (want %s)", k.key, got, k.want))
		}
	}
	// raw.idmap is mandatory: without it the guest's root writes the shared
	// workspace as host root (a virtiofs share has no idmapped mount).
	if got := strings.TrimSpace(expanded[RawIdmapKey]); got != strings.TrimSpace(VMRawIdmap()) {
		violations = append(violations, fmt.Sprintf("%s=%q (want %q)", RawIdmapKey, got, VMRawIdmap()))
	}
	return violations
}

// isIncusBool reports whether s is one of Incus's boolean spellings.
func isIncusBool(s string) bool {
	switch strings.ToLower(s) {
	case "true", "1", "yes", "on", "false", "0", "no", "off":
		return true
	}
	return false
}

// RawIdmapKey is the instance key mapping host UIDs/GIDs into a guest.
const RawIdmapKey = "raw.idmap"

// VMRawIdmap is the raw.idmap value a VM gets at init, always: the host user
// maps to the code user, UID and GID on separate lines (the host gid need not
// equal the host uid). A virtiofs share has no idmapped (shift) mount, and
// without the map the guest's root writes the shared workspace as host root.
func VMRawIdmap() string { return vmRawIdmap(os.Getuid(), os.Getgid()) }

func vmRawIdmap(hostUID, hostGID int) string {
	return fmt.Sprintf("uid %d %d\ngid %d %d", hostUID, CodeUID, hostGID, CodeGID())
}

// vmHostDevices are the host devices a VM needs, with what is missing when one
// is not there. A variable so tests can point at fixtures.
var vmHostDevices = []struct{ path, hint string }{
	{"/dev/kvm", "KVM not enabled or nested virt off"},
	{"/dev/vhost-vsock", "modprobe vhost_vsock"},
}

// virtiofsdPaths are where Incus looks for virtiofsd (the daemon behind every
// directory share of a VM) besides $PATH. A variable so tests can point at
// fixtures.
var virtiofsdPaths = []string{
	"/opt/incus/bin/virtiofsd",
	"/usr/lib/incus/virtiofsd",
	"/usr/libexec/incus/virtiofsd",
	"/usr/lib/qemu/virtiofsd",
	"/usr/libexec/virtiofsd",
	"/usr/lib/virtiofsd",
	"/usr/lib/kvm/virtiofsd",
}

// VMRequirement is one thing a VM needs from the host and whether it is there.
type VMRequirement struct {
	Name    string // /dev/kvm, /dev/vhost-vsock, virtiofsd
	Found   string // the path found, "" when missing
	Missing string // what to do when it is missing
}

// statDevice reports whether the device node exists. It is deliberately not an
// open: the one that opens /dev/kvm and vhost-vsock is the Incus daemon (root),
// not coi, so a user in incus-admin who is not in the kvm group still runs VMs.
func statDevice(path string) error {
	_, err := os.Stat(path)
	return err
}

// OK reports whether the requirement is met.
func (r VMRequirement) OK() bool { return r.Found != "" }

// VMHostRequirements checks every host requirement of a VM: the two devices and
// virtiofsd. When /dev/kvm is missing on a Colima/Lima/OrbStack VM the hint says
// that nested virtualization has to be on for that VM.
func VMHostRequirements() []VMRequirement {
	var reqs []VMRequirement
	for _, d := range vmHostDevices {
		r := VMRequirement{Name: d.path, Missing: d.hint}
		if err := statDevice(d.path); err == nil {
			r.Found = d.path
		} else {
			r.Missing += " (" + err.Error() + ")"
			if d.path == "/dev/kvm" {
				if k := vmhost.Detect(); k != vmhost.KindUnknown {
					r.Missing += fmt.Sprintf("; this host is a %s VM: nested virtualization must be enabled for it (Colima/Lima/OrbStack)", k)
				}
			}
		}
		reqs = append(reqs, r)
	}
	virtiofsd := VMRequirement{Name: "virtiofsd", Missing: "install virtiofsd (Incus looks in " + strings.Join(virtiofsdPaths, ", ") + " and $PATH)"}
	for _, p := range virtiofsdPaths {
		if _, err := os.Stat(p); err == nil {
			virtiofsd.Found = p
			break
		}
	}
	if virtiofsd.Found == "" {
		if p, err := exec.LookPath("virtiofsd"); err == nil {
			virtiofsd.Found = p
		}
	}
	return append(reqs, virtiofsd)
}

// VMHostPreflight checks the host can run a VM before anything is created: each
// device must exist, else the error names it. Nothing is substituted: there is
// no fallback to a container.
func VMHostPreflight() error {
	for _, r := range VMHostRequirements() {
		if !r.OK() {
			return fmt.Errorf("vm instance: %s not available (%s)", r.Name, r.Missing)
		}
	}
	return nil
}
