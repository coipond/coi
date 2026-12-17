package health

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/logger"
)

// A warning line from the connectivity entry point becomes the probe's
// firewall warning, and the returned cleanup still runs.
func TestApplyProbeFirewall_WarningAndCleanup(t *testing.T) {
	orig := ensureOpenConnectivity
	t.Cleanup(func() { ensureOpenConnectivity = orig })
	var cleaned bool
	ensureOpenConnectivity = func(_ string, log *logger.SessionLogger) func() {
		log.Errorf("Warning: could not add open mode rules: boom")
		return func() { cleaned = true }
	}

	cleanup, warn := applyProbeFirewall("probe")
	if warn == nil {
		t.Fatal("want a firewall warning")
	}
	if warn.Name != "container_connectivity" || warn.Status != StatusWarning {
		t.Errorf("got %+v", *warn)
	}
	if !strings.HasPrefix(warn.Message, "Failed to apply firewall rules: ") || !strings.Contains(warn.Message, "boom") {
		t.Errorf("message = %q", warn.Message)
	}
	cleanup()
	if !cleaned {
		t.Error("cleanup must run even when a warning was raised")
	}
}

// No warning lines: the probe proceeds without a warning.
func TestApplyProbeFirewall_Clean(t *testing.T) {
	orig := ensureOpenConnectivity
	t.Cleanup(func() { ensureOpenConnectivity = orig })
	ensureOpenConnectivity = func(string, *logger.SessionLogger) func() { return func() {} }

	cleanup, warn := applyProbeFirewall("probe")
	if warn != nil {
		t.Errorf("warn = %+v, want none", *warn)
	}
	cleanup()
}
