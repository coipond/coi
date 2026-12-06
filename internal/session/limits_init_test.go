package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// The instance limits ride on `incus init`, not a later `config set`.
func TestCreateAndStartContainer_LimitsAtInit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := "#!/bin/sh\nshift 2\necho \"$*\" >> " + logPath + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	result := &SetupResult{ContainerName: "c1"}
	opts := &SetupOptions{Logger: func(string) {}, LimitsConfig: &config.GetDefaultConfig().Limits}
	if err := createAndStartContainer(result, opts, "img", "c1"); err == nil {
		t.Fatal("want the failed init to fail the create")
	}
	b, _ := os.ReadFile(logPath)
	want := " -c limits.cpu.allowance=50% -c limits.memory=80% -c limits.memory.enforce=soft" +
		" -c limits.memory.swap=true -c limits.processes=10000\n"
	if !strings.HasPrefix(string(b), "init img c1 ") || !strings.HasSuffix(string(b), want) {
		t.Errorf("calls = %q, want one init ending in %q", b, want)
	}
}

// Invalid limits fail before the container is created.
func TestCreateAndStartContainer_InvalidLimitsCreateNothing(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	lc := &config.LimitsConfig{}
	lc.Memory.Limit = "lots"
	opts := &SetupOptions{Logger: func(string) {}, LimitsConfig: lc}
	if err := createAndStartContainer(&SetupResult{ContainerName: "c2"}, opts, "img", "c2"); err == nil {
		t.Fatal("want invalid limits to fail the create")
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Errorf("calls = %q, want none", b)
	}
}
