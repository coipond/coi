package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// gateNetworkDomains adds the approved allowed_domains of untrusted project
// sources to cfg's effective list and warns, once per source, about those
// that are not approved. Call it after the last config merge of a command and
// before anything reads AllowedDomains; it can be called again after another
// merge (the merge of approved entries is idempotent). A command that never
// calls it applies no pending entry. The warning is only for allowlist mode:
// in the other modes the list has no effect. It returns the unapproved
// sources, for the audit log.
func (a *App) gateNetworkDomains(cfg *config.Config) []session.UnapprovedDomains {
	unapproved := session.GateAllowedDomains(&cfg.Network)
	if !cfg.Network.Mode.IsAllowlist() {
		return unapproved
	}
	for _, p := range unapproved {
		if a.warnedDomains[p.Source] {
			continue
		}
		if a.warnedDomains == nil {
			a.warnedDomains = map[string]bool{}
		}
		a.warnedDomains[p.Source] = true
		fmt.Fprintln(os.Stderr, session.DomainsWarning(p))
	}
	return unapproved
}
