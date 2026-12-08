package cli

import (
	"os"
	"strings"
	"testing"
)

// `coi audit --follow` pushes its agent as root, never as the host user
// running coi. The push fails here, so no stream starts.
func TestRunAuditFollow_PushesAgentAsRoot(t *testing.T) {
	logPath := fakeIncusCases(t, "c1", "", "RUNNING", `  *"file push"*) exit 1 ;;
`)
	err := runAuditFollow(t.Context(), "c1")
	if err == nil || !strings.Contains(err.Error(), "push agent into container") {
		t.Fatalf("want the push error, got %v", err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "file push --uid 0 --gid 0 --mode 0700 ") ||
		!strings.Contains(string(calls), " c1/tmp/coi-audit-collector.sh") {
		t.Errorf("want a root-owned 0700 agent push, got:\n%s", calls)
	}
}
