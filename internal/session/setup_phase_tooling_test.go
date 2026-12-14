package session

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// `coi shell --debug` launches bash, not the tool: the tool's settings, CLI
// config and credentials are not set up. Each phase touches the container
// without --debug, so a dropped skip shows up as a container call.
func TestDebugShell_SkipsToolSetupPhases(t *testing.T) {
	cred := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(cred, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	phases := map[string]func(st *setupState) func(context.Context) (Teardown, error){
		"claude-settings":   func(st *setupState) func(context.Context) (Teardown, error) { return st.phaseClaudeSettings },
		"setup-cli-config":  func(st *setupState) func(context.Context) (Teardown, error) { return st.phaseSetupCLIConfig },
		"setup-credentials": func(st *setupState) func(context.Context) (Teardown, error) { return st.phaseSetupCredentials },
	}
	for name, phase := range phases {
		for _, debug := range []bool{false, true} {
			m := &memoryManager{}
			st := &setupState{
				// A fresh-memory reuse clears the tool's memory; credentials
				// are seeded into new containers only.
				skipLaunch: name == "setup-cli-config",
				restarted:  true,
				result:     &SetupResult{ContainerName: "coi-abc-1", Manager: m, HomeDir: "/home/code"},
			}
			st.opts.Tool = mustTool(t, "claude")
			st.opts.FreshToolMemory = true
			st.opts.Persistent = true
			st.opts.CredentialConfig = &CredentialConfig{Entries: []CredentialEntry{{HostPath: cred, ContainerPath: "/home/code/.cred"}}}
			st.opts.DebugShell = debug
			st.opts.Logger = func(string) {}

			if _, err := phase(st)(t.Context()); err != nil {
				t.Fatalf("%s (debug=%v): %v", name, debug, err)
			}
			if touched := len(m.log) > 0; touched == debug {
				t.Errorf("%s (debug=%v): container calls %q", name, debug, m.log)
			}
		}
	}
}
