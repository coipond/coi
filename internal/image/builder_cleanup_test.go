package image

import "testing"

// cleanup runs the network cleanup captured at launch, exactly once.
func TestBuilderCleanup_RunsNetworkCleanup(t *testing.T) {
	fakeIncus(t, "v1")
	b := NewBuilder(BuildOptions{Logger: func(string) {}})
	runs := 0
	b.networkCleanup = func() { runs++ }

	b.cleanup()

	if runs != 1 {
		t.Errorf("networkCleanup ran %d times, want 1", runs)
	}
}
