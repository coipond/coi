package config

// sanitizeUntrustedProfileMonitoring drops from m, one [monitoring] layer of a
// project profile, every value weaker than base, the section the layer is
// merged onto. A profile cannot be judged at read time: what is stricter
// depends on what each layer lands on, so ApplyProfile judges each untrusted
// layer as it merges it (mergeMonitoringLayers). The rules are those for a
// project config (sanitizeMonitoringSection). A profile is applied more than
// once (a re-apply after a workspace overlay), so each (source, setting) is
// warned and recorded once. nil m is a no-op; nil base compares against the
// zero values.
func sanitizeUntrustedProfileMonitoring(m, base *MonitoringConfig, src untrustedSource) {
	if m == nil {
		return
	}
	cur := MonitoringConfig{}
	if base != nil {
		cur = *base
	}
	sanitizeMonitoringSection(m, cur, src.refuseProfileSetting)
}

// refuseProfileSetting records and warns that a project profile's setting was
// refused, once per source and setting.
func (s untrustedSource) refuseProfileSetting(setting, why string) {
	if s.quiet {
		return
	}
	if s.refuseOnce(setting, why) {
		warnUntrustedMonitoring(setting, why, s.path)
	}
}
