package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `coi container mount` refuses a source that contains ~/.coi or lies in it
// before it reaches Incus, whatever the device name; the setting from the
// user config or an explicit --profile allows it, a project's one does not.
func TestContainerMount_RefusesCoiDirSource(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	home := os.Getenv("HOME")
	logPath := fakeIncusCases(t, "coi-abc12345-7", "", "STOPPED", "")

	for _, src := range []string{
		filepath.Join(home, ".coi"),
		filepath.Join(home, ".coi", "config.toml"),
		filepath.Join(home, ".coi", "tool-data", "mine"),
	} {
		err := executeArgs(t, "container", "mount", "coi-abc12345-7", "data", src, "/mnt/x")
		if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
			t.Fatalf("source %s: err = %v, want the coi-dir refusal", src, err)
		}
		if ExitCodeFor(err) != ExitConfig {
			t.Errorf("source %s: exit code = %d, want ExitConfig", src, ExitCodeFor(err))
		}
	}
	// A device name of the tool-data shape claims no exemption here.
	if err := executeArgs(t, "container", "mount", "coi-abc12345-7", "tool-data-x",
		filepath.Join(home, ".coi"), "/mnt/x"); err == nil {
		t.Error("device name tool-data-x was allowed, want refusal")
	}
	// A relative source resolving into ~/.coi is refused too.
	t.Chdir(filepath.Join(home, ".coi"))
	if err := executeArgs(t, "container", "mount", "coi-abc12345-7", "data", "sub", "/mnt/x"); err == nil {
		t.Error("relative source below ~/.coi was allowed, want refusal")
	}
	t.Chdir(t.TempDir())

	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "device add") {
		t.Errorf("want no device add; calls:\n%s", b)
	}
}

// The check reads the source the mount will use: --readonly does not skip it,
// a source whose ".." the kernel resolves into ~/.coi is refused even though
// its text names only the project, and so is a link into ~/.coi written with a
// relative target.
func TestContainerMount_RefusesReadonlyAndDotDotSource(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	home := os.Getenv("HOME")
	logPath := fakeIncusCases(t, "coi-abc12345-7", "", "STOPPED", "")
	proj := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".coi", "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(proj, "link")
	if err := os.Symlink(filepath.Join(home, ".coi", "sessions"), link); err != nil {
		t.Fatal(err)
	}
	relTarget, err := filepath.Rel(proj, filepath.Join(home, ".coi", "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	relLink := filepath.Join(proj, "rellink")
	if err := os.Symlink(relTarget, relLink); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"--readonly", "coi-abc12345-7", "data", filepath.Join(home, ".coi"), "/mnt/x"},
		{"coi-abc12345-7", "data", link + "/..", "/mnt/x"},
		{"coi-abc12345-7", "data", link + "/../sessions", "/mnt/x"},
		{"coi-abc12345-7", "data", relLink, "/mnt/x"},
	} {
		err := executeArgs(t, append([]string{"container", "mount"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
			t.Errorf("args %v: err = %v, want the coi-dir refusal", args, err)
		}
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "device add") {
		t.Errorf("want no device add; calls:\n%s", b)
	}
}

// The setting read from the user config or an explicit --profile allows the
// mount; a project's .coi/config.toml cannot grant it.
func TestContainerMount_AllowCoiDirMountsSources(t *testing.T) {
	allow := "[security]\nallow_coi_dir_mounts = true\n"

	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n"+allow)
	home := os.Getenv("HOME")
	logPath := fakeIncusCases(t, "coi-abc12345-7", "", "STOPPED", "")
	if err := executeArgs(t, "container", "mount", "coi-abc12345-7", "data",
		filepath.Join(home, ".coi"), "/mnt/x"); err != nil {
		t.Fatalf("from the user config: err = %v, want the mount to proceed", err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "device add coi-abc12345-7") {
		t.Errorf("want the device add; calls:\n%s", b)
	}

	setupProfilesHome(t, map[string]string{"relaxed": allow}, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	home = os.Getenv("HOME")
	logPath = fakeIncusCases(t, "coi-abc12345-7", "", "STOPPED", "")
	if err := executeArgs(t, "--profile", "relaxed", "container", "mount", "coi-abc12345-7", "data",
		filepath.Join(home, ".coi"), "/mnt/x"); err != nil {
		t.Fatalf("from --profile: err = %v, want the mount to proceed", err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "device add coi-abc12345-7") {
		t.Errorf("want the device add; calls:\n%s", b)
	}

	// A project config in the CWD sets the key: it is stripped as untrusted,
	// so the mount stays refused.
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\n")
	home = os.Getenv("HOME")
	cwd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cwd, ".coi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, ".coi", "config.toml"), []byte(allow), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	fakeIncusCases(t, "coi-abc12345-7", "", "STOPPED", "")
	err := executeArgs(t, "container", "mount", "coi-abc12345-7", "data",
		filepath.Join(home, ".coi"), "/mnt/x")
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("from a project config: err = %v, want the coi-dir refusal", err)
	}
}
