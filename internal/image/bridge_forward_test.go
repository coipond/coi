package image

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/logger"
)

// The build container's launch must ensure the default bridge's FORWARD rules
// before the start: on a host whose FORWARD policy is DROP the container
// would never get an IP. The rules themselves are specified in
// internal/network; this pins the launch call site and that its report
// reaches the build log.
func TestLaunchBuildContainer_EnsuresBridgeTrustedZone(t *testing.T) {
	origBridge := ensureBridgeInTrustedZone
	origOpen := ensureOpenConnectivity
	t.Cleanup(func() {
		ensureBridgeInTrustedZone = origBridge
		ensureOpenConnectivity = origOpen
	})
	ensureBridgeInTrustedZone = func(log func(string)) {
		log("bridge trusted-zone ensured")
	}
	ensureOpenConnectivity = func(string, *logger.SessionLogger) (func(), bool) { return func() {}, true }
	fakeIncusCases(t, `*"launch"*) exit 0 ;;`)

	var logged []string
	b := NewBuilder(BuildOptions{BaseImage: "coi-base", Logger: func(m string) { logged = append(logged, m) }})
	if err := b.launchBuildContainer(); err != nil {
		t.Fatalf("launchBuildContainer: %v", err)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "bridge trusted-zone ensured") {
		t.Errorf("launch did not ensure the bridge trusted zone through the build log; logged %q", logged)
	}
}
