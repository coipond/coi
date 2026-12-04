package session

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
)

// trustGateReason is the reason recorded for every resource the trust gate
// drops.
const trustGateReason = "untrusted project config is not approved; run 'coi trust' or set " + TrustEnvVar + "=1"

// keptMountReason is the reason recorded for an untrusted mount a reused
// container keeps.
const keptMountReason = "untrusted, unapproved mount attached when the container was created; recreate it (coi kill + relaunch) to apply mount trust"

// TrustGateDecisions returns one refused decision per resource FilterTrusted
// dropped. When keptMounts is true the container is reused and keeps the
// mounts it was created with, so each dropped mount is recorded as applied.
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
	for _, m := range mounts {
		resource := fmt.Sprintf("%s -> %s", m.HostPath, m.ContainerPath)
		if !keptMounts {
			add("Untrusted mount dropped", resource, m.SourcePath)
			continue
		}
		out = append(out, policyaudit.Decision{
			Point:    policyaudit.PointTrustGate,
			Action:   policyaudit.ActionApplied,
			Title:    "Untrusted mount kept on a reused container",
			Reason:   keptMountReason,
			Resource: resource,
			Source:   m.SourcePath,
		})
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

// UntrustedConfigDecisions returns one refused decision per setting coi
// refused from untrusted config.
func UntrustedConfigDecisions(refused []config.UntrustedRefusal) []policyaudit.Decision {
	out := make([]policyaudit.Decision, 0, len(refused))
	for _, r := range refused {
		out = append(out, policyaudit.Decision{
			Point:    policyaudit.PointUntrustedConfig,
			Action:   policyaudit.ActionRefused,
			Title:    "Untrusted config setting refused",
			Reason:   r.Reason,
			Resource: r.Setting,
			Source:   r.Source,
		})
	}
	return out
}

// CommonDirDecisions returns one applied decision per git common-dir path
// SetupCommonDirProtection protected and one refused decision per sink err
// (its *ProtectWarningsError) names, each by its absolute path.
func CommonDirDecisions(commonDir string, protected []string, err error) []policyaudit.Decision {
	abs := func(rel string) string { return filepath.Join(commonDir, rel) }
	paths := make([]string, 0, len(protected))
	for _, p := range protected {
		paths = append(paths, abs(p))
	}
	var w *ProtectWarningsError
	if errors.As(err, &w) {
		refused := make([]ProtectRefusal, 0, len(w.Refused))
		for _, r := range w.Refused {
			refused = append(refused, ProtectRefusal{Path: abs(r.Path), Reason: r.Reason})
		}
		err = &ProtectWarningsError{Refused: refused}
	}
	return ProtectedPathDecisions("", paths, err)
}

// ProtectedPathDecisions returns one applied decision per protected path
// mounted read-only and one refused decision per path err (from
// SetupSecurityMounts) names. A non-empty workspacePath keeps only the paths
// that exist in it, as GetProtectedPathsForLogging does.
func ProtectedPathDecisions(workspacePath string, paths []string, err error) []policyaudit.Decision {
	var w *ProtectWarningsError
	errors.As(err, &w)
	refused := map[string]bool{}
	var out []policyaudit.Decision
	if w != nil {
		for _, r := range w.Refused {
			refused[r.Path] = true
		}
	}
	if workspacePath != "" {
		paths = GetProtectedPathsForLogging(workspacePath, paths)
	}
	for _, p := range paths {
		if refused[p] {
			continue
		}
		out = append(out, policyaudit.Decision{
			Point:    policyaudit.PointProtectedPath,
			Action:   policyaudit.ActionApplied,
			Title:    "Protected path mounted read-only",
			Reason:   "mounted read-only: the container cannot write it",
			Resource: p,
		})
	}
	if w != nil {
		for _, r := range w.Refused {
			out = append(out, policyaudit.Decision{
				Point:    policyaudit.PointProtectedPath,
				Action:   policyaudit.ActionRefused,
				Title:    "Protected path not mounted",
				Reason:   r.Reason,
				Resource: r.Path,
			})
		}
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
