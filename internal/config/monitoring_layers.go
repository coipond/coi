package config

import "fmt"

// monitoringLayer is one [monitoring] section a profile contributes: its own,
// or one a profile it inherits contributed. A profile cannot be judged at read
// time (inheritance changes the base it lands on), so ApplyProfile judges each
// untrusted layer when it merges it.
type monitoringLayer struct {
	cfg       *MonitoringConfig
	source    string // file the section came from
	untrusted bool   // from a project profile: may only make monitoring stricter
	// fromConfig marks a copy of the config's own [monitoring] (the
	// synthesized "default" profile): it predates a workspace overlay, so a
	// re-apply after one skips it.
	fromConfig bool
}

// layers returns the [monitoring] sections the profile contributes, in merge
// order.
func (p *ProfileConfig) layers() []monitoringLayer {
	if p.monitoringLayers != nil {
		return p.monitoringLayers
	}
	if p.Monitoring == nil {
		return nil
	}
	return []monitoringLayer{{cfg: p.Monitoring, source: p.Source, untrusted: p.Source != "" && !p.Trusted}}
}

// mergeMonitoringLayers merges the profile's [monitoring] layers onto
// c.Monitoring in order. Each untrusted layer is sanitized, as a copy, against
// c.Monitoring as it is when the layer lands. skipFromConfig leaves out the
// copies of the config's own section.
func (c *Config) mergeMonitoringLayers(p *ProfileConfig, skipFromConfig bool) {
	for _, l := range p.layers() {
		if skipFromConfig && l.fromConfig {
			continue
		}
		m := *l.cfg
		if l.untrusted {
			sanitizeUntrustedMonitoring(&m, &c.Monitoring, untrustedSource{path: l.source, cfg: c})
		}
		mergeMonitoring(&c.Monitoring, &m)
	}
}

// ReapplyProfileMonitoring re-merges ONLY the [monitoring] section of the named
// profile, after a workspace-config overlay, so an explicitly requested
// profile ("hardened") keeps its monitoring against the project's own. The
// copy of the config's [monitoring] a profile inheriting "default" carries is
// left out: it predates the overlay and would erase a stricter project value.
// Like the other Reapply functions it is idempotent: the merge overrides
// fields, and a refusal is warned and recorded once.
func (c *Config) ReapplyProfileMonitoring(name string) error {
	profile, err := c.LookupProfile(name)
	if err != nil {
		return err
	}
	if profile == nil {
		return fmt.Errorf("profile '%s' not found", name)
	}
	c.mergeMonitoringLayers(profile, true)
	return nil
}
