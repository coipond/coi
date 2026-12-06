package container

import "testing"

// ChownPaths changes the owner of every path in one exec; "--" keeps a path
// from being read as an option.
func TestChownPaths_OneExec(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := NewManager("c1").ChownPaths([]string{"/a", "/b c"}, 1000, 1000); err != nil {
		t.Fatalf("ChownPaths() error = %v", err)
	}
	want := "--project " + IncusProject + " exec c1 -- chown -R 1000:1000 -- /a /b c"
	if logged := calls(t, log); len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
}
