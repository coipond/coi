package image

import (
	"testing"

	"github.com/coipond/coi/internal/logger"
)

// The build container must get its open-mode rules at launch: on a host whose
// FORWARD policy is DROP (a Docker host) a build that skips them never gets
// traffic and waitForNetwork gives up after three minutes. The rules
// themselves are specified in internal/network; this pins the launch call site
// and that the cleanup is kept for the end of the build.
func TestLaunchBuildContainer_AppliesOpenConnectivity(t *testing.T) {
	orig := ensureOpenConnectivity
	t.Cleanup(func() { ensureOpenConnectivity = orig })
	var opened string
	ensureOpenConnectivity = func(name string, _ *logger.SessionLogger) (func(), bool) {
		opened = name
		return func() {}, true
	}
	fakeIncusCases(t, `*"launch"*) exit 0 ;;`)

	b := NewBuilder(BuildOptions{BaseImage: "coi-base", Logger: func(string) {}})
	if err := b.launchBuildContainer(); err != nil {
		t.Fatalf("launchBuildContainer: %v", err)
	}
	if opened != b.mgr.ContainerName {
		t.Errorf("open-mode rules applied for %q, want %q", opened, b.mgr.ContainerName)
	}
	if b.networkCleanup == nil {
		t.Error("the cleanup must be kept: the rules would outlive the build")
	}
}
