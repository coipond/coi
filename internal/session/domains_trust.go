package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/policyaudit"
)

// domainsTrustReason is the reason recorded for each unapproved allowed_domains
// list.
const domainsTrustReason = "untrusted project allowed_domains is not approved; run 'coi trust' or set " + TrustEnvVar + "=1"

// DomainsFingerprint is a stable sha256 over one source's allowed_domains:
// the sorted, deduplicated, %q-quoted entries. Adding, removing or changing an
// entry changes it; reordering does not.
func DomainsFingerprint(domains []string) string {
	seen := map[string]bool{}
	lines := make([]string, 0, len(domains))
	for _, d := range domains {
		q := fmt.Sprintf("%q", d)
		if !seen[q] {
			seen[q] = true
			lines = append(lines, q)
		}
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// UnapprovedDomains is a pending allowed_domains list the gate did not add.
// StoreErr is set when the trust store could not be read: nothing is approved
// then, and the user is told why, not just to run `coi trust`.
type UnapprovedDomains struct {
	config.PendingDomains
	StoreErr error
}

// GateAllowedDomains is the one place untrusted allowed_domains reach the
// effective list. It ADDS (union, no duplicates) the pending entries of every
// source whose list is approved in the trust store (or all, with COI_TRUST_ALL)
// to n.AllowedDomains, never replacing it, and returns the sources that stay
// unapproved. An unreadable store approves nothing, and each returned source
// carries the read error; a missing store is no error. It is idempotent, so a
// command calls it after its last config merge and before it reads
// n.AllowedDomains; a command that never calls it applies no pending entry.
func GateAllowedDomains(n *config.NetworkConfig) []UnapprovedDomains {
	n.ApplyModeNone() // none mode opens nothing, approved or not
	if len(n.PendingDomains) == 0 {
		return nil
	}
	var approved map[string]string
	var storeErr error
	if !TrustAllViaEnv() {
		var ts trustStore
		if ts, storeErr = readTrustStore(); storeErr == nil {
			approved = ts.Domains
		}
	}
	var unapproved []UnapprovedDomains
	for _, p := range n.PendingDomains {
		if TrustAllViaEnv() || (approved[p.Source] != "" && approved[p.Source] == DomainsFingerprint(p.Domains)) {
			n.AllowedDomains = config.MergeStringSliceUnique(slices.Clone(n.AllowedDomains), p.Domains)
			continue
		}
		unapproved = append(unapproved, UnapprovedDomains{PendingDomains: p, StoreErr: storeErr})
	}
	return unapproved
}

// storeReadError says the trust store could not be read, with its path and the
// reason, for the warning and the audit log.
func storeReadError(err error) string {
	path, perr := TrustStorePath()
	if perr != nil {
		path = "~/.coi/trust.toml"
	}
	return fmt.Sprintf("cannot read the trust store %s: %v; nothing is approved", path, err)
}

// DomainsWarning is the launch warning for one unapproved list.
func DomainsWarning(u UnapprovedDomains) string {
	why := fmt.Sprintf("not approved; run 'coi trust' or set %s=1", TrustEnvVar)
	if u.StoreErr != nil {
		why = storeReadError(u.StoreErr)
	}
	return fmt.Sprintf("Warning: ignoring %d allowed_domains entr%s from %s (%s)",
		len(u.Domains), pluralY(len(u.Domains)), u.Source, why)
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// DomainsDecisions returns one refused decision per unapproved list.
func DomainsDecisions(unapproved []UnapprovedDomains) []policyaudit.Decision {
	out := make([]policyaudit.Decision, 0, len(unapproved))
	for _, p := range unapproved {
		reason := domainsTrustReason
		if p.StoreErr != nil {
			reason = storeReadError(p.StoreErr)
		}
		quoted := make([]string, 0, len(p.Domains))
		for _, d := range p.Domains {
			quoted = append(quoted, fmt.Sprintf("%q", d))
		}
		out = append(out, policyaudit.Decision{
			Point:    policyaudit.PointTrustGate,
			Action:   policyaudit.ActionRefused,
			Title:    "Untrusted allowed_domains dropped",
			Reason:   reason,
			Resource: strings.Join(quoted, ", "),
			Source:   p.Source,
		})
	}
	return out
}

// CheckPendingDomains returns an error naming the first source whose entries
// the allowlist cannot take, so `coi trust` saves nothing for a list that
// would fail the launch.
func CheckPendingDomains(pending []config.PendingDomains) error {
	for _, p := range pending {
		if _, err := network.NewAllowPolicy(p.Domains); err != nil {
			return fmt.Errorf("%s: %w", p.Source, err)
		}
	}
	return nil
}

// TrustDomains records the approval of every pending list at its current
// fingerprint and returns the sources. It does not touch the mount/socket
// table.
func TrustDomains(pending []config.PendingDomains) ([]string, error) {
	if len(pending) == 0 {
		return nil, nil
	}
	ts, err := readTrustStore()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(pending))
	for _, p := range pending {
		ts.Domains[p.Source] = DomainsFingerprint(p.Domains)
		out = append(out, p.Source)
	}
	sort.Strings(out)
	if err := writeTrustStore(ts); err != nil {
		return nil, err
	}
	return out, nil
}

// ListTrustedDomains returns the allowed_domains approvals (source path ->
// fingerprint).
func ListTrustedDomains() (map[string]string, error) {
	ts, err := readTrustStore()
	if err != nil {
		return nil, err
	}
	return ts.Domains, nil
}
