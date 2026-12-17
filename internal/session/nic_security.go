package session

import (
	"fmt"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

// NICSecurityRequired reports whether mode needs the eth0 anti-spoofing keys:
// restricted and allowlist enforce egress with saddr-keyed nft rules that a
// second source IP bypasses. Open mode and no network config do not.
func NICSecurityRequired(mode config.NetworkMode) bool {
	return mode == config.NetworkModeRestricted || mode.IsAllowlist()
}

// networkMode is the mode of cfg, "" when there is no network config.
func networkMode(cfg *config.NetworkConfig) config.NetworkMode {
	if cfg == nil {
		return ""
	}
	return cfg.Mode
}

// NICSecurityError turns a failed eth0 hardening into the launch error in
// restricted/allowlist mode, and returns nil in open mode (the caller then
// warns).
func NICSecurityError(mode config.NetworkMode, err error) error {
	if !NICSecurityRequired(mode) {
		return nil
	}
	return fmt.Errorf("NIC anti-spoofing (eth0 security.ipv4_filtering, security.mac_filtering, security.port_isolation) could not be applied in %s mode: without it the container can bypass the egress rules with a second source IP; use a bridged eth0 or network mode open: %w", mode, err)
}

// EnableNICSecurity sets the eth0 anti-spoofing keys on a new container before
// its first boot. Restricted/allowlist fail closed when they cannot be set;
// open mode logs a warning.
func EnableNICSecurity(containerName string, mode config.NetworkMode, logger func(string)) error {
	if err := container.EnableNICSecurity(containerName); err != nil {
		if err := NICSecurityError(mode, err); err != nil {
			return err
		}
		logger(fmt.Sprintf("Warning: NIC security hardening not applied: %v", err))
	}
	return nil
}

// ReconcileNICSecurity sets the eth0 anti-spoofing keys on a STOPPED reused
// container in restricted/allowlist mode when they are not in effect (a
// persistent container created by an older coi lacks them), and fails closed
// when they cannot be set. Open mode is left as it is.
func ReconcileNICSecurity(containerName string, mode config.NetworkMode, logger func(string)) error {
	if !NICSecurityRequired(mode) {
		return nil
	}
	changed, err := container.ReconcileNICSecurity(containerName)
	if err != nil {
		return NICSecurityError(mode, err)
	}
	if changed {
		logger("Applied NIC anti-spoofing and port isolation to eth0 (missing on this container)")
	}
	return nil
}

// ReconcileNICSecurityFor is ReconcileNICSecurity for an instance kind. A VM is
// reconciled and verified in EVERY network mode (open included) and a failure
// is an error, never a warning: its NIC keys and VM key set are not optional.
func ReconcileNICSecurityFor(t instance.Type, containerName string, mode config.NetworkMode, logger func(string)) error {
	if t != nil && !t.UsesContainerKeys() {
		changed, err := container.ReconcileVMHardening(containerName)
		if err != nil {
			return err
		}
		if changed {
			logger("Applied NIC anti-spoofing and port isolation to eth0 (missing on this VM)")
		}
		return nil
	}
	return ReconcileNICSecurity(containerName, mode, logger)
}

// RefuseMissingNICSecurity fails a restricted/allowlist session or start that
// would use a container coi does not reconcile (a running or frozen one, or a
// stopped one named with --container) while its eth0 lacks the anti-spoofing
// keys. It is a read-only check: coi does not change a live container's NIC
// (applying port_isolation re-plugs eth0 mid-session), nor a --container one
// it does not manage. remedy tells the user what to do instead.
func RefuseMissingNICSecurity(containerName string, mode config.NetworkMode, remedy string) error {
	if !NICSecurityRequired(mode) {
		return nil
	}
	missing, err := container.MissingNICSecurityKeys(containerName)
	if err != nil {
		return fmt.Errorf("network mode %s: could not check the NIC anti-spoofing of container %s: %w", mode, containerName, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("network mode %s: container %s has no NIC anti-spoofing on eth0 (%s not set), so a second source IP bypasses the egress rules; %s",
			mode, containerName, strings.Join(missing, ", "), remedy)
	}
	return nil
}

// RefuseMissingNICSecurityFor is RefuseMissingNICSecurity for an instance
// kind. A VM is checked in EVERY network mode (open included): its VM key set,
// raw.idmap and eth0 anti-spoofing keys must be in effect, and a missing one is
// an error, never a warning. coi does not change a live instance's NIC.
func RefuseMissingNICSecurityFor(t instance.Type, containerName string, mode config.NetworkMode, remedy string) error {
	if t == nil || t.UsesContainerKeys() {
		return RefuseMissingNICSecurity(containerName, mode, remedy)
	}
	if err := container.VerifyVMHardening(containerName); err != nil {
		return fmt.Errorf("VM %s: %w; %s", containerName, err, remedy)
	}
	missing, err := container.MissingNICSecurityKeys(containerName)
	if err != nil {
		return fmt.Errorf("could not check the NIC anti-spoofing of VM %s: %w", containerName, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("VM %s has no NIC anti-spoofing on eth0 (%s not set), so a second source IP bypasses the egress rules; %s",
			containerName, strings.Join(missing, ", "), remedy)
	}
	return nil
}

// nicSecurityRemedy is the RefuseMissingNICSecurity remedy. A normal launch
// sets the keys on the next restart; an explicit --container never does.
func nicSecurityRemedy(containerName string, explicit bool) string {
	if explicit {
		return fmt.Sprintf("stop it and %s, or launch without --container", nicSecurityKeysHint(containerName))
	}
	return restartRemedy(containerName) + " so coi sets them"
}

// ContainerStartNICSecurityRemedy is the RefuseMissingNICSecurity remedy for
// `coi container start` on a container it does not reconcile (not stopped).
func ContainerStartNICSecurityRemedy(containerName string) string {
	return fmt.Sprintf("stop it (coi container stop %s) and start it again so coi sets them", containerName)
}

// configureNICSecurityRemedy is the RefuseMissingNICSecurity remedy for
// ConfigureContainer: the caller starts the container, so it sets the keys.
func configureNICSecurityRemedy(containerName string) string {
	return fmt.Sprintf("stop it and %s before it starts", nicSecurityKeysHint(containerName))
}

// nicSecurityKeysHint tells how to set the keys on a stopped container's eth0.
func nicSecurityKeysHint(containerName string) string {
	return fmt.Sprintf("set them on its eth0 (incus config device override or set %s eth0 <key>=true)", containerName)
}
