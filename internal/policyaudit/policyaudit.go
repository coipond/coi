// Package policyaudit records coi's policy decisions (trust gate, untrusted
// config refusals, protected paths, network policy) in the container's
// host-side audit log, ~/.coi/audit/<container>.jsonl, one record per
// decision. Records use the monitor's threat-event shape with level "info",
// category "policy" and evidence.policy, so `coi audit` and existing jq
// filters read them alongside threat events.
package policyaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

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
)

// Level and Category of every policy record: a decision is no threat.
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
	Mode                    string   `json:"mode"`
	AllowedDomains          []string `json:"allowed_domains,omitempty"`
	AllowedPorts            []int    `json:"allowed_ports,omitempty"`
	AllowLocalNetworkAccess bool     `json:"allow_local_network_access"`
	AllowHostAccess         bool     `json:"allow_host_access"`
	BlockPrivateNetworks    bool     `json:"block_private_networks"`
	BlockMetadataEndpoint   bool     `json:"block_metadata_endpoint"`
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

// Write appends one record per decision to containerName's audit log. An
// empty container name or no decisions is a no-op.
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
	f, err := os.OpenFile(filepath.Join(dir, containerName+".jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open audit log: %w", err)
	}
	var buf []byte
	now := time.Now()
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
