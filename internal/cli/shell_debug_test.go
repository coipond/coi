package cli

import (
	"testing"

	"github.com/coipond/coi/internal/session"
)

// A `coi shell --debug` session ran bash, not the tool: its exit pulls no
// tool session data.
func TestShellCleanupOptions_DebugShellSavesNoSessionData(t *testing.T) {
	a, _, _ := newResumeTestApp(t, "")
	s := &shellState{result: &session.SetupResult{}}
	for _, debug := range []bool{false, true} {
		old := debugShell
		debugShell = debug
		got := a.shellCleanupOptions(s).SaveSession
		debugShell = old
		if got == debug {
			t.Errorf("debug=%v: SaveSession = %v, want %v", debug, got, !debug)
		}
	}
}
