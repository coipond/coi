package config

// UntrustedRefusal is a setting coi refused from an untrusted (project-scoped)
// config file or profile.
type UntrustedRefusal struct {
	Source  string // config file path
	Setting string // e.g. "network.mode=open"
	Reason  string
}

// untrustedSource is an untrusted config file being sanitized: its path and
// the loaded Config that keeps what it refuses, as markUntrusted* keep the
// source on what they tag. A nil cfg keeps nothing. quiet makes
// refuseProfileSetting neither record nor warn.
type untrustedSource struct {
	path  string
	cfg   *Config
	quiet bool
}

// refuse records that setting from the source was refused for reason.
func (s untrustedSource) refuse(setting, reason string) {
	if s.cfg != nil {
		s.cfg.untrustedRefusals = append(s.cfg.untrustedRefusals, UntrustedRefusal{Source: s.path, Setting: setting, Reason: reason})
	}
}

// UntrustedRefusals returns the settings refused from untrusted config while
// c was loaded, including profiles loaded on demand.
func (c *Config) UntrustedRefusals() []UntrustedRefusal {
	return append([]UntrustedRefusal(nil), c.untrustedRefusals...)
}

// refuseOnce records the refusal like refuse, unless the same source and
// setting is already recorded, and reports whether it recorded it. A source
// that keeps nothing (nil cfg) always reports true.
func (s untrustedSource) refuseOnce(setting, reason string) bool {
	if s.cfg == nil {
		return true
	}
	for _, r := range s.cfg.untrustedRefusals {
		if r.Source == s.path && r.Setting == setting {
			return false
		}
	}
	s.refuse(setting, reason)
	return true
}
