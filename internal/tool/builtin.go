package tool

import (
	"embed"
	"fmt"
	"path"
	"path/filepath"
	"sync"

	"github.com/coipond/coi/internal/tool/credentials"
)

// builtinFS holds the definitions of the built-in tools, one
// builtin/<name>/tool.toml each, in the format of ~/.coi/tools.
//
//go:embed builtin/*/tool.toml
var builtinFS embed.FS

// builtinDefinition is a built-in tool's tool.toml: a Definition whose
// config_dir and its files come from a credential bundle, so profile
// [[credentials]] bundle = "<tool>" copies the same files.
type builtinDefinition struct {
	Definition
	Bundle string `toml:"bundle"` // credentials catalog entry for the config files
}

// builtins returns each built-in tool name mapped to its decoded definition.
// It decodes on first use, not at process start: most coi commands never
// look at a tool.
var builtins = sync.OnceValue(loadBuiltins)

// loadBuiltins decodes every embedded built-in definition. It panics on an
// invalid file or an unknown bundle: a broken embedded file is a programming
// error, not a runtime condition.
func loadBuiltins() map[string]*Definition {
	entries, err := builtinFS.ReadDir("builtin")
	if err != nil {
		panic(fmt.Sprintf("tool: embedded builtin dir: %v", err))
	}
	defs := make(map[string]*Definition, len(entries))
	for _, e := range entries {
		p := path.Join("builtin", e.Name(), DefinitionFileName)
		data, err := builtinFS.ReadFile(p)
		if err != nil {
			panic(fmt.Sprintf("tool: embedded builtin %s: %v", e.Name(), err))
		}
		def, err := decodeBuiltin(e.Name(), p, data)
		if err != nil {
			panic(fmt.Sprintf("tool: embedded builtin %s: %v", e.Name(), err))
		}
		defs[e.Name()] = def
	}
	return defs
}

// decodeBuiltin decodes the built-in definition data read from p and fills
// config_dir, config_files, sandbox_settings_file, always_setup_config,
// auto_context_file and sqlite_wal_files from its bundle, which must be set.
func decodeBuiltin(name, p string, data []byte) (*Definition, error) {
	b := builtinDefinition{Definition: Definition{Name: name}}
	if err := decodeDefinition(p, data, &b); err != nil {
		return nil, err
	}
	bundle, ok := credentials.Lookup(b.Bundle)
	if !ok {
		return nil, fmt.Errorf("unknown credential bundle %q", b.Bundle)
	}
	d := &b.Definition
	if d.ConfigDir != "" || len(d.ConfigFiles) > 0 || d.SandboxSettingsFile != "" || d.AlwaysSetupConfig ||
		d.AutoContextFile != "" || len(d.SQLiteWALFiles) > 0 {
		return nil, fmt.Errorf("config_dir and its files come from bundle %q", b.Bundle)
	}
	d.ConfigDir = bundle.ConfigDir
	d.ConfigFiles = bundle.Files
	d.SandboxSettingsFile = bundle.SandboxSettingsFile
	d.AlwaysSetupConfig = bundle.AlwaysSetup
	d.SQLiteWALFiles = bundle.SQLiteWALFiles
	if bundle.AutoContextFile != "" {
		// The bundle's path is home-relative, a definition's is in config_dir.
		rel, err := filepath.Rel(bundle.ConfigDir, bundle.AutoContextFile)
		if err != nil {
			return nil, err
		}
		d.AutoContextFile = rel
	}
	return d, nil
}

// mustBuiltin returns the definition of the built-in tool name. It panics
// when there is none: a built-in asking for a missing definition is a typo
// in this package.
func mustBuiltin(name string) *Definition {
	d, ok := builtins()[name]
	if !ok {
		panic(fmt.Sprintf("tool: no embedded definition for built-in %q", name))
	}
	return d
}
