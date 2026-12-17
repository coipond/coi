package health

import (
	"strings"

	"github.com/coipond/coi/internal/container"
)

// vmCheckName is the health check name of a VM host requirement
// (/dev/kvm -> vm_kvm, /dev/vhost-vsock -> vm_vhost_vsock, virtiofsd ->
// vm_virtiofsd).
func vmCheckName(requirement string) string {
	n := strings.TrimPrefix(requirement, "/dev/")
	return "vm_" + strings.NewReplacer("-", "_", "/", "_").Replace(n)
}

// CheckVMHost reports each host requirement of a VM (kvm, vhost-vsock,
// virtiofsd) as one failed-or-ok check. RunAllChecks adds them only when
// [container] backend = "vm".
func CheckVMHost() map[string]HealthCheck {
	checks := map[string]HealthCheck{}
	for _, r := range container.VMHostRequirements() {
		name := vmCheckName(r.Name)
		if r.OK() {
			checks[name] = HealthCheck{Name: name, Status: StatusOK, Message: r.Name + " available (" + r.Found + ")"}
			continue
		}
		checks[name] = HealthCheck{
			Name:    name,
			Status:  StatusFailed,
			Message: r.Name + " not available: " + r.Missing,
		}
	}
	return checks
}

// containerProbeChecks are the checks that launch a throwaway container.
var containerProbeChecks = []string{"container_connectivity", "network_restriction", "secret_masking", "host_credential_isolation"}

// vmProbeNotRun is what a container probe reports with [container] backend =
// "vm": the probe boots a container, which proves nothing about a VM session,
// so it is not run, and it is never OK. It stays in the report as a warning so
// the gap is visible.
func vmProbeNotRun(name string) HealthCheck {
	return HealthCheck{
		Name:    name,
		Status:  StatusWarning,
		Message: "Not run: backend = vm (container probe)",
	}
}
