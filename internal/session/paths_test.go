package session

import (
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
