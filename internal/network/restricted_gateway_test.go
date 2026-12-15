package network

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// Restricted rules are never built without the gateway: ApplyRestricted with
// an empty gateway is an error before any nft call, not a rule set that
// silently lacks the gateway accept.
func TestApplyRestricted_EmptyGatewayRefused(t *testing.T) {
	logPath := fakeBridgeNft(t, "none", "")
	err := NewNftManager("10.0.0.2", "").ApplyRestricted(&config.NetworkConfig{Mode: config.NetworkModeRestricted})
	if err == nil || !strings.Contains(err.Error(), "restricted mode requires a gateway IP") {
		t.Fatalf("err = %v, want the gateway refusal", err)
	}
	if calls := readCallsIfAny(logPath); calls != "" {
		t.Errorf("nft was called without a gateway:\n%s", calls)
	}
	f := NewNftManager("10.0.0.2", "")
	f.beginBatch(nil)
	defer f.abortBatch()
	if err := f.addRestrictedRules(&config.NetworkConfig{}, nil, nil); err == nil {
		t.Error("addRestrictedRules must refuse an empty gateway, not skip its rule")
	}
}

// readCallsIfAny is the fake's call log, "" when nothing was logged.
func readCallsIfAny(logPath string) string {
	b, _ := os.ReadFile(logPath)
	return string(b)
}
