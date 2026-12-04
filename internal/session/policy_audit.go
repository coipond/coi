package session

import (
	"fmt"

	"github.com/coipond/coi/internal/policyaudit"
)

// trustGateReason is the reason recorded for every resource the trust gate
// drops.
const trustGateReason = "untrusted project config is not approved; run 'coi trust' or set " + TrustEnvVar + "=1"

// TrustGateDecisions returns one refused decision per resource FilterTrusted
// dropped. Mounts are left out when keptMounts is true: a reused container
// keeps the mounts it was created with.
func TrustGateDecisions(mounts []MountEntry, sockets []SocketEntry, creds []CredentialEntry, ports []PortEntry, keptMounts bool) []policyaudit.Decision {
	var out []policyaudit.Decision
	add := func(title, resource, source string) {
		out = append(out, policyaudit.Decision{
			Point:    policyaudit.PointTrustGate,
			Action:   policyaudit.ActionRefused,
			Title:    title,
			Reason:   trustGateReason,
			Resource: resource,
			Source:   source,
		})
	}
	if !keptMounts {
		for _, m := range mounts {
			add("Untrusted mount dropped", fmt.Sprintf("%s -> %s", m.HostPath, m.ContainerPath), m.SourcePath)
		}
	}
	for _, s := range sockets {
		add("Untrusted socket dropped", fmt.Sprintf("%s -> %s", s.HostPath, s.ContainerPath), s.SourcePath)
	}
	for _, c := range creds {
		add("Untrusted credential dropped", fmt.Sprintf("%s -> %s", c.HostPath, c.ContainerPath), c.SourcePath)
	}
	for _, p := range ports {
		add("Untrusted port dropped", DescribeDroppedPort(p), p.SourcePath)
	}
	return out
}

// recordPolicy writes decisions to containerName's audit log; a failed write
// is logged, never fatal.
func recordPolicy(logf func(string), containerName string, decisions []policyaudit.Decision) {
	if err := policyaudit.Write(containerName, decisions...); err != nil && logf != nil {
		logf(fmt.Sprintf("Warning: failed to record policy decisions in the audit log: %v", err))
	}
}
