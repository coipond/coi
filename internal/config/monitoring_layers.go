package config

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
			sanitizeUntrustedProfileMonitoring(&m, &c.Monitoring, untrustedSource{path: l.source, cfg: c})
		}
		mergeMonitoring(&c.Monitoring, &m)
	}
}
