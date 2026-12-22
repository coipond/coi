package policyaudit_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/auditfile"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/policyaudit"
)

// A policy record is a monitor.ThreatEvent: it unmarshals into one and
// marshals back to the same JSON, every field kept.
func TestRecord_RoundTripsThroughThreatEvent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	err := policyaudit.Write("coi-test-1",
		policyaudit.Decision{Point: policyaudit.PointTrustGate, Action: policyaudit.ActionRefused, Title: "Untrusted mount dropped", Reason: "not trusted", Resource: "/a -> /b", Source: "/w/.coi/config.toml"},
		policyaudit.Decision{
			Point: policyaudit.PointNetworkPolicy, Action: policyaudit.ActionApplied, Title: "Network policy applied", Reason: "allowlist", Resource: "allowlist",
			Network: &policyaudit.Network{Mode: "allowlist", AllowedDomains: []string{"github.com"}, AllowedPorts: []int{443}, BlockPrivateNetworks: true, BlockMetadataEndpoint: true},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := auditfile.Files(filepath.Join(home, ".coi", "audit", "coi-test-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("expected one audit file (today's day file), got %v", paths)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev monitor.ThreatEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if string(monitor.ThreatLevelInfo) != policyaudit.Level || ev.Level != monitor.ThreatLevelInfo || ev.Evidence.Policy == nil {
			t.Errorf("threat event = %+v", ev)
		}
		back, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		var want, got map[string]any
		if err := json.Unmarshal([]byte(line), &want); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(back, &got); err != nil {
			t.Fatal(err)
		}
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(got)
		if string(wantJSON) != string(gotJSON) {
			t.Errorf("round trip changed the record:\n got %s\nwant %s", gotJSON, wantJSON)
		}
	}
}
