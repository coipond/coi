package session

import (
	"fmt"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/limits"
)

// EgressRate is the [limits.network] egress of cfg: its rate ("" when unset or
// nil) and whether a project config or profile set it.
func EgressRate(cfg *config.LimitsConfig) container.EgressCap {
	if cfg == nil {
		return container.EgressCap{}
	}
	return container.EgressCap{Rate: cfg.Network.Egress, FromProject: cfg.Network.EgressFromProject}
}

// ValidateEgressRate is the one check every path runs on the [limits.network]
// egress value before any Incus call: "" or "<n>kbit|Mbit|Gbit" of at least
// 64kbit. ApplyNICEgressLimit runs it too, so no caller can skip it.
func ValidateEgressRate(rate string) error {
	return limits.ValidateNetworkRate(rate)
}

// ApplyNICEgressLimit makes the instance's eth0 limits.egress equal rate (the
// [limits.network] egress value, "" = leave a cap coi did not set alone and lift
// the one it set) before the instance starts, on a new instance and on a stopped
// reused one. It is fatal in EVERY network mode
// (open included) and never retries without the key: a session that was told to
// be capped must not run uncapped.
func ApplyNICEgressLimit(containerName string, c container.EgressCap) error {
	if err := ValidateEgressRate(c.Rate); err != nil {
		return err
	}
	if err := container.SetNICEgressLimit(containerName, c); err != nil {
		if container.IsProjectEgressConflict(err) {
			return err
		}
		return fmt.Errorf("limits.network.egress %q could not be applied to %s (Incus eth0 limits.egress; needs a bridged, ovn, p2p or routed NIC): %w", c.Rate, containerName, err)
	}
	return nil
}

// CapNewInstanceEgress is ApplyNICEgressLimit for an instance coi has just
// created: it carries no cap of coi's to lift, so with no rate configured
// there is nothing to do and Incus is not asked.
func CapNewInstanceEgress(containerName string, c container.EgressCap) error {
	if c.Rate == "" {
		return nil
	}
	return ApplyNICEgressLimit(containerName, c)
}

// RefuseNICEgressLimitMismatch fails a session that would attach to a RUNNING
// (or frozen) instance whose eth0 limits.egress differs from the configured
// rate: missing, higher or lower. With no rate configured it refuses only a
// cap coi itself set (the next start lifts it); a cap the operator set on the
// instance or in a profile is accepted, as the stopped path leaves it alone.
// With a rate configured, a limits.max on eth0 is refused too (it overrides
// limits.egress), and so is a rate from a project config that is looser than a
// cap the user set in Incus, with no remedy that raises that cap.
// It is a read-only check; coi does not change a live instance's cap on
// attach. remedy tells the user what to do instead.
func RefuseNICEgressLimitMismatch(containerName string, c container.EgressCap, remedy string) error {
	rate := c.Rate
	current, err := container.NICEgressLimit(containerName)
	if err != nil {
		return fmt.Errorf("limits.network.egress: could not read the cap of %s: %w", containerName, err)
	}
	if err := container.NICEgressConflict(containerName, c); err != nil {
		if container.IsProjectEgressConflict(err) {
			return fmt.Errorf("limits.network.egress: %w", err)
		}
		return fmt.Errorf("limits.network.egress: %w; %s", err, remedy)
	}
	if current == rate {
		return nil
	}
	if rate == "" {
		owned, err := container.NICEgressLimitOwnedByCoi(containerName)
		if err != nil {
			return fmt.Errorf("limits.network.egress: could not read the cap of %s: %w", containerName, err)
		}
		if !owned {
			return nil
		}
	}
	return fmt.Errorf("limits.network.egress: %s has eth0 limits.egress %q but the configured value is %q; %s (or change it live with incus config device set/unset %s eth0 limits.egress)",
		containerName, current, rate, remedy, containerName)
}

// egressRemedy is the RefuseNICEgressLimitMismatch remedy. A normal launch
// applies the configured cap on the next restart. coi never reconciles an
// explicit --container, so its remedy is to set the cap by hand or to launch
// without --container (the same split as nicSecurityRemedy).
func egressRemedy(containerName string, explicit bool) string {
	if explicit {
		return fmt.Sprintf("stop it (coi container stop %s) and set the cap on it (incus config device override %s eth0 limits.egress=<rate>), or launch without --container", containerName, containerName)
	}
	return restartRemedy(containerName) + " so coi applies the configured cap"
}

// ContainerStartEgressRemedy is the RefuseNICEgressLimitMismatch remedy for
// `coi container start` on a container it does not reconcile (not stopped).
func ContainerStartEgressRemedy(containerName string) string {
	return fmt.Sprintf("stop it (coi container stop %s) and start it again so coi applies the configured cap", containerName)
}
