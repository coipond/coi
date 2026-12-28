// Package policyaudit records coi's policy decisions (trust gate, untrusted
// config refusals, protected paths, network policy, secret masks set again) in
// the container's host-side audit log, one record per decision: the day file
// ~/.coi/audit/<container>.<YYYY-MM-DD>.jsonl of the write. Records use the
// monitor's threat-event shape with level "info", category "policy" and
// evidence.policy, so `coi audit` and existing jq filters read them
// alongside threat events.
//
// Record mirrors monitor.ThreatEvent, and Write mirrors monitor.AuditLog,
// instead of using them: monitor imports network, which records its policy
// here, so this package cannot import monitor. monitor.Evidence carries
// Evidence as its Policy field, and a test checks that a record survives a
// round trip through monitor.ThreatEvent.
//
// Unlike monitor.AuditLog, Write does not fsync: it runs 3 to 4 times on
// every session start, and each fsync blocks the start for milliseconds. The
// write is best effort (WriteOrWarn only warns on failure), and `coi audit`
// reads the record from the page cache at once; only a host crash right
// after the start can lose it.
package policyaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/config"
	"github.com/google/uuid"
)

// Point names the place in coi that made a decision.
type Point string

// Decision points.
const (
	PointTrustGate       Point = "trust_gate"
	PointUntrustedConfig Point = "untrusted_config"
	PointProtectedPath   Point = "protected_path"
	PointNetworkPolicy   Point = "network_policy"
	PointSecretMask      Point = "secret_mask"
)

// Level and Category of every policy record: a decision is no threat. Level
// is monitor.ThreatLevelInfo.
const (
	Level    = "info"
	Category = "policy"
)

// Action is the outcome of a decision, written as the record's action.
type Action string

// Decision outcomes.
const (
	ActionApplied Action = "applied"
	ActionRefused Action = "refused"
)

// Decision is one policy decision.
type Decision struct {
	Point    Point
	Action   Action
	Title    string
	Reason   string
	Resource string
	Source   string
	Network  *Network
}

// Network describes the network policy applied at session start: the
// effective blocks, not the raw config values.
type Network struct {
	Mode                    config.NetworkMode `json:"mode"`
	AllowedDomains          []string           `json:"allowed_domains,omitempty"`
	AllowedPorts            []int              `json:"allowed_ports,omitempty"`
	AllowLocalNetworkAccess bool               `json:"allow_local_network_access"`
	AllowHostAccess         bool               `json:"allow_host_access"`
	BlockPrivateNetworks    bool               `json:"block_private_networks"`
	BlockMetadataEndpoint   bool               `json:"block_metadata_endpoint"`
}

// Evidence is the record's evidence.policy object.
type Evidence struct {
	Point    Point    `json:"point"`
	Resource string   `json:"resource,omitempty"`
	Source   string   `json:"source,omitempty"`
	Network  *Network `json:"network,omitempty"`
}

// Record is the on-disk shape of a decision: the monitor's threat-event
// fields with evidence.policy.
type Record struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Level       string    `json:"level"`
	Category    string    `json:"category"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Evidence    struct {
		Policy Evidence `json:"policy"`
	} `json:"evidence"`
	Action Action `json:"action"`
}

// auditDir is the directory of the host-side audit logs. Tests point it at a
// temp dir.
var auditDir = func() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi", "audit"), nil
}

// newRecord builds the audit record of d.
func newRecord(d Decision, now time.Time) Record {
	r := Record{
		ID:          uuid.New().String(),
		Timestamp:   now.UTC(),
		Level:       Level,
		Category:    Category,
		Title:       d.Title,
		Description: d.Reason,
		Action:      d.Action,
	}
	r.Evidence.Policy = Evidence{Point: d.Point, Resource: d.Resource, Source: d.Source, Network: d.Network}
	return r
}

// WriteOrWarn is Write for setup paths, where a failed write must not stop
// the session: it passes the error to warn instead.
func WriteOrWarn(warn func(string), containerName string, decisions ...Decision) {
	if err := Write(containerName, decisions...); err != nil && warn != nil {
		warn(fmt.Sprintf("Warning: failed to record policy decisions in the audit log: %v", err))
	}
}

// Write appends one record per decision to containerName's audit log, with
// no fsync (see the package doc). An empty container name or no decisions
// is a no-op.
func Write(containerName string, decisions ...Decision) error {
	if containerName == "" || len(decisions) == 0 {
		return nil
	}
	dir, err := auditDir()
	if err != nil {
		return fmt.Errorf("audit log directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create audit log directory: %w", err)
	}
	now := time.Now()
	f, err := os.OpenFile(auditfile.DayPath(filepath.Join(dir, containerName+".jsonl"), now), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open audit log: %w", err)
	}
	var buf []byte
	for _, d := range decisions {
		data, err := json.Marshal(newRecord(d, now))
		if err != nil {
			f.Close()
			return fmt.Errorf("failed to marshal policy decision: %w", err)
		}
		buf = append(append(buf, data...), '\n')
	}
	if _, err := f.Write(buf); err != nil {
		f.Close()
		return fmt.Errorf("failed to write policy decisions: %w", err)
	}
	return f.Close()
}
