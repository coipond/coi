package session

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

func TestGetSessionsDir_OnePerTool(t *testing.T) {
	seen := map[string]string{}
	for _, name := range tool.ListSupported() {
		tl, err := tool.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		dir := GetSessionsDir("/home/u/.coi", tl)
		if prev, dup := seen[dir]; dup {
			t.Errorf("tools %s and %s share sessions dir %s", prev, name, dir)
		}
		seen[dir] = name
		if filepath.Dir(dir) != "/home/u/.coi" {
			t.Errorf("%s: sessions dir %s is not directly under the base dir", name, dir)
		}
	}
}

// Sessions of a declared tool are found when another tool is configured;
// an invalid definition is left out.
func TestAllSessionsDirs_IncludesDeclaredTools(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for name, def := range map[string]string{"aider": `binary = "aider"`, "broken": `binary = "x; id"`} {
		dir := filepath.Join(home, ".coi", "tools", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tool.DefinitionFileName), []byte(def), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dirs := AllSessionsDirs("/base", tool.NewClaude())
	if dirs[0] != "/base/sessions-claude" || dirs[len(dirs)-1] != "/base/sessions-aider" ||
		len(dirs) != len(tool.ListSupported())+1 {
		t.Errorf("AllSessionsDirs = %v, want sessions-claude first and sessions-aider last, no sessions-broken", dirs)
	}
}
