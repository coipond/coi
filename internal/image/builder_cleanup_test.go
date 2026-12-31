package image

import "testing"

// cleanup tears the build network down exactly once, after the container is
// gone, and releases the signal watcher.
func TestBuilderCleanup_RunsNetworkTeardown(t *testing.T) {
	fakeIncus(t, "v1")
	b := NewBuilder(BuildOptions{Logger: func(string) {}})
	fake := &fakeBuildNetwork{}
	b.net = fake

	b.cleanup()

	if len(fake.calls) != 1 || fake.calls[0] != "teardown" {
		t.Errorf("cleanup calls = %v, want [teardown]", fake.calls)
	}
}
