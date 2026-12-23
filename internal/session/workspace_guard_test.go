package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A workspace that contains ~/.coi (the home itself or an ancestor) is
// refused; the project directories under home, and ~/.coi's siblings, are not
// (#1351).
func TestCheckWorkspaceOutsideCoiDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	for _, d := range []string{filepath.Join(home, ".coi"), filepath.Join(home, "proj"), filepath.Join(home, ".coi-other")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	tests := []struct {
		workspace string
		refused   bool
	}{
		{home, true},
		{home + "/", true},
		{filepath.Join(root, "home"), true},
		{"/", true},
		{link, true},
		{filepath.Join(home, ".coi"), true},
		{filepath.Join(home, "proj"), false},
		{filepath.Join(home, ".coi-other"), false},
		{filepath.Join(link, "proj"), false},
		{filepath.Join(root, "elsewhere"), false},
	}
	for _, tt := range tests {
		err := CheckWorkspaceOutsideCoiDir(tt.workspace)
		if (err != nil) != tt.refused {
			t.Errorf("CheckWorkspaceOutsideCoiDir(%q) = %v, want refused = %v", tt.workspace, err, tt.refused)
		}
		if err != nil && !strings.Contains(err.Error(), "--workspace") {
			t.Errorf("error %q does not say how to proceed", err)
		}
	}
}

// ~/.coi need not exist yet: a first run from the home directory is refused
// before coi creates it.
func TestCheckWorkspaceOutsideCoiDir_NoCoiDirYet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := CheckWorkspaceOutsideCoiDir(home); err == nil {
		t.Error("the home directory was accepted before ~/.coi exists")
	}
}
