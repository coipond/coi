package config

// monitoringLayer is the [monitoring] and [limits.runtime] sections one profile
// contributes: the applied profile, or one it inherits. A profile cannot be
// judged at read time (inheritance changes the base it lands on), so
// ApplyProfile judges each untrusted layer when it merges it.
type monitoringLayer struct {
	cfg       *MonitoringConfig // nil: the profile has no [monitoring]
	runtime   *RuntimeLimits    // nil: the profile has no [limits]
	source    string            // file the sections came from
	untrusted bool              // from a project profile: may only make them stricter
	// fromConfig marks a copy of the config's own sections (the synthesized
	// "default" profile): it predates a workspace overlay, so a re-apply
	// after one skips it.
	fromConfig bool
}

// layers returns the [monitoring] and [limits.runtime] sections the profile
// contributes, in merge order.
func (p *ProfileConfig) layers() []monitoringLayer {
	if p.monitoringLayers != nil {
		return p.monitoringLayers
	}
	if p.Monitoring == nil && p.Limits == nil {
		return nil
	}
	l := monitoringLayer{cfg: p.Monitoring, source: p.Source, untrusted: p.Source != "" && !p.Trusted}
	if p.Limits != nil {
		l.runtime = &p.Limits.Runtime
	}
	return []monitoringLayer{l}
}

// mergeMonitoringLayers merges the profile's layers onto c.Monitoring and
// c.Limits.Runtime in order. Each untrusted layer is sanitized, as a copy,
// against the config as it is when the layer lands.
//
// reapply is set for the merge after a workspace overlay. It leaves out the
// copies of the config's own sections, and every [limits.runtime] of a profile
// that inherits such a copy, so a stricter workspace value stays. It drops
// weaker values silently: ApplyProfile warned about those weaker than the
// user's config, and the rest only lost to a stricter project value.
func (c *Config) mergeMonitoringLayers(p *ProfileConfig, reapply bool) {
	for _, l := range p.layers() {
		if reapply && l.fromConfig {
			continue
		}
		src := untrustedSource{path: l.source, cfg: c, quiet: reapply}
		if l.cfg != nil {
			m := *l.cfg
			if l.untrusted {
				sanitizeUntrustedProfileMonitoring(&m, &c.Monitoring, src)
			}
			mergeMonitoring(&c.Monitoring, &m)
		}
		if l.runtime != nil && (!reapply || !p.networkFromConfig) {
			r := *l.runtime
			if l.untrusted {
				sanitizeRuntimeSection(&r, c.Limits.Runtime, src.refuseProfileSetting)
			}
			mergeLimits(&c.Limits, &LimitsConfig{Runtime: r})
		}
	}
}
