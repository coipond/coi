package image

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// The build container's launch must ensure the default bridge's FORWARD rules
// before the container starts: on a host whose FORWARD policy is DROP the
// container would never get an IP. The rules themselves are specified in
// internal/network; this pins the launch call site, that its report reaches
// the build log, and that it runs before the start.
func TestLaunchBuildContainer_EnsuresBridgeTrustedZone(t *testing.T) {
	origBridge := ensureBridgeInTrustedZone
	origNet := newBuildNetwork
	t.Cleanup(func() {
		ensureBridgeInTrustedZone = origBridge
		newBuildNetwork = origNet
	})
	newBuildNetwork = func(*config.NetworkConfig, string, *logger.SessionLogger) buildNetwork {
		return &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	}
	logPath := fakeIncusCases(t, "")
	var startedBeforeEnsure bool
	ensureBridgeInTrustedZone = func(log func(string)) {
		log("bridge trusted-zone ensured")
		calls, _ := os.ReadFile(logPath)
		startedBeforeEnsure = startedBeforeEnsure || strings.Contains(string(calls), "start "+BuildContainer)
	}

	var logged []string
	b := NewBuilder(BuildOptions{BaseImage: "coi-base", Logger: func(m string) { logged = append(logged, m) }})
	if err := b.launchBuildContainer(); err != nil {
		t.Fatalf("launchBuildContainer: %v", err)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "bridge trusted-zone ensured") {
		t.Errorf("launch did not ensure the bridge trusted zone through the build log; logged %q", logged)
	}
	if startedBeforeEnsure {
		t.Error("the bridge ensure must run before the container starts")
	}
}
