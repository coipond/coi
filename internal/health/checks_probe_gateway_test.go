package health

import (
	"errors"
	"strings"
	"testing"
)

// The restriction probe cannot read its container's gateway: it fails, with
// the reason, instead of applying the restricted rules without the gateway.
func TestNetworkRestriction_GatewayUnreadableFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   string
		err  error
		want string
	}{
		{"read error", "", errors.New("no init pid"), "no init pid"},
		{"no default route", "", nil, "no default route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hc, failed := probeGatewayFailure(tc.ip, tc.err)
			if !failed || hc.Status != StatusFailed || !strings.Contains(hc.Message, "gateway") || !strings.Contains(hc.Message, tc.want) {
				t.Errorf("got %+v, %v; want a FAILED check naming %q", hc, failed, tc.want)
			}
		})
	}
	if _, failed := probeGatewayFailure("10.0.0.1", nil); failed {
		t.Error("a read gateway must not fail the probe")
	}
}
