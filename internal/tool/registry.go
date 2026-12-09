package tool

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
)

// registry maps tool names to their factory functions
var registry = map[string]func() Tool{
	"claude":    NewClaude,
	"opencode":  NewOpencode,
	"opencode2": NewOpencode2,
	"pi":        NewPi,
	"codex":     NewCodex,
	"omp":       NewOmp,
	"goose":     NewGoose,
}

// Get returns a tool by name: a built-in, else one declared in
// ~/.coi/tools/<name>/tool.toml. A built-in name always resolves to the
// built-in, so a definition cannot replace it. An invalid definition returns
// a *config.ConfigError.
func Get(name string) (Tool, error) {
	if factory, ok := registry[name]; ok {
		return factory(), nil
	}
	def, err := loadDeclared(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("unknown tool: %s (supported: %s, or one declared in ~/.coi/tools/<name>/%s)",
			name, strings.Join(ListSupported(), ", "), DefinitionFileName)
	}
	if err != nil {
		return nil, err
	}
	return NewDeclared(def), nil
}

// IsBuiltin reports whether name is a tool compiled into coi, as opposed to
// one declared in ~/.coi/tools.
func IsBuiltin(name string) bool {
	_, ok := registry[name]
	return ok
}

// DeclaredTools returns the valid tools declared in ~/.coi/tools that do not
// clash with a built-in, sorted by name. Invalid definitions are left out;
// Get reports their error.
func DeclaredTools() []Tool {
	dir, err := toolsDir()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var tools []Tool
	for _, e := range entries {
		// No IsDir check: a symlinked tool dir (dotfile managers) reports
		// false, and loadDeclared follows the link.
		if IsBuiltin(e.Name()) {
			continue
		}
		if def, err := loadDeclared(e.Name()); err == nil {
			tools = append(tools, NewDeclared(def))
		}
	}
	return tools
}

// GetDefault returns the default tool (Claude)
func GetDefault() Tool {
	return NewClaude()
}

// DefaultBuildAgents returns the agents installed into the image when no
// explicit selection is made — it must stay in sync with build.sh's
// ${COI_AGENTS:-...} default (enforced by TestBuildScriptDispatchMatchesRegistry).
// OpenCode v2 (opencode2) is the default; codex (issue #698), omp, goose and
// OpenCode v1 (opencode) are supported but opt-in only, so they are not in
// this set.
func DefaultBuildAgents() []string {
	return []string{"claude", "opencode2", "pi"}
}

// ListSupported returns a sorted list of supported tool names
func ListSupported() []string {
	tools := make([]string, 0, len(registry))
	for name := range registry {
		tools = append(tools, name)
	}
	sort.Strings(tools)
	return tools
}
