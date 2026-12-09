package session

import (
	"path/filepath"
	"slices"

	"github.com/coipond/coi/internal/tool"
)

// GetSessionsDir returns the sessions directory path for a given tool.
// For example: ~/.coi/sessions-claude, ~/.coi/sessions-aider, etc.
func GetSessionsDir(baseDir string, t tool.Tool) string {
	return filepath.Join(baseDir, t.SessionsDirName())
}

// AllSessionsDirs returns the sessions dir of every supported tool and every
// tool declared in ~/.coi/tools, without duplicates: the configured tool's
// first, so its save wins over a stale one of another tool for the same
// container name, then the built-ins by name, then the declared tools by name.
func AllSessionsDirs(baseDir string, configured tool.Tool) []string {
	tools := allSessionsTools(configured)
	dirs := make([]string, 0, len(tools))
	for _, t := range tools {
		dirs = append(dirs, GetSessionsDir(baseDir, t))
	}
	return dirs
}

// allSessionsTools returns the tools of AllSessionsDirs, one per sessions dir,
// in the same order.
func allSessionsTools(configured tool.Tool) []tool.Tool {
	tools := []tool.Tool{configured}
	for _, name := range append(tool.ListSupported(), tool.ListDeclared()...) {
		t, err := tool.Get(name)
		if err != nil {
			continue
		}
		if !slices.ContainsFunc(tools, func(seen tool.Tool) bool { return seen.SessionsDirName() == t.SessionsDirName() }) {
			tools = append(tools, t)
		}
	}
	return tools
}
