package config

import "sync"

// UntrustedRefusal is a setting coi refused from an untrusted (project-scoped)
// config file or profile.
type UntrustedRefusal struct {
	Source  string // config file path
	Setting string // e.g. "network.mode=open"
	Reason  string
}

// refusals collects the settings refused since the last load, so the session
// can record them in the audit log once its container is known. The sanitize
// helpers have no Config to hold them.
var (
	refusalsMu sync.Mutex
	refusals   []UntrustedRefusal
)

// noteRefusal records that setting from path was refused for reason.
func noteRefusal(path, setting, reason string) {
	refusalsMu.Lock()
	defer refusalsMu.Unlock()
	refusals = append(refusals, UntrustedRefusal{Source: path, Setting: setting, Reason: reason})
}

// resetRefusals forgets the refusals of an earlier load.
func resetRefusals() {
	refusalsMu.Lock()
	defer refusalsMu.Unlock()
	refusals = nil
}

// UntrustedRefusals returns the settings refused from untrusted config since
// the last Load, LoadOnDemand or LoadWithoutProfiles, including profiles
// loaded on demand after it.
func UntrustedRefusals() []UntrustedRefusal {
	refusalsMu.Lock()
	defer refusalsMu.Unlock()
	return append([]UntrustedRefusal(nil), refusals...)
}
