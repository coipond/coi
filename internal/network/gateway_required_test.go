package network

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// Restricted mode cannot detect the gateway: setup fails with a clear error
// and builds no rule (an empty gateway would drop the gateway accept from
// the restricted rule set).
func TestSetupRestricted_GatewayDetectionFails(t *testing.T) {
	const c = "coi-gw-missing-1"
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	scripts := map[string]string{
		"incus": `#!/bin/sh
echo "incus $*" >> ` + logPath + `
case "$*" in
  *"network show nogw"*) echo 'Error: Network not found' >&2; exit 1 ;;
esac
exit 0
`,
		"sudo": `#!/bin/sh
echo "sudo $*" >> ` + logPath + `
shift
case "$*" in
  "nft -f -") cat >> ` + logPath + ` ;;
  "nft list tables") ;;
  "nft "*list*) echo "Error: No such file or directory" >&2; exit 1 ;;
esac
exit 0
`,
		"nft": "#!/bin/sh\nexit 0\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil { //nolint:gosec // test fake must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+"/usr/bin:/bin")
	prev := SudoEnabled()
	SetSudoAllowed(true)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	instanceNetCache.Store(c, instanceNet{ip: "10.0.0.2", veth: "lo", network: "nogw", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })

	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeRestricted}, logger.NewDiscard())
	err := m.setupRestricted(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "failed to determine gateway IP (required for restricted mode)") ||
		!strings.Contains(err.Error(), "Network not found") {
		t.Fatalf("err = %v, want the gateway detection failure", err)
	}
	b, _ := os.ReadFile(logPath)
	if calls := string(b); strings.Contains(calls, "add rule") || strings.Contains(calls, "nft -f -") || strings.Contains(calls, " exec ") {
		t.Errorf("rules were built (or the container touched) without a gateway; calls:\n%s", calls)
	}
}
