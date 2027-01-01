package config

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// writeCoiMountConfig writes trustTestMountConfig to dir/.coi/config.toml.
func writeCoiMountConfig(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, ".coi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// captureStderr returns everything fn wrote to stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = stderr
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// loadCapturing runs one of the Load functions and returns its config and
// everything it wrote to stderr.
func loadCapturing(t *testing.T, load func() (*Config, error)) (*Config, string) {
	t.Helper()
	var cfg *Config
	var err error
	out := captureStderr(t, func() { cfg, err = load() })
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	return cfg, out
}

// fakeCurrentUID makes the current user look like uid+1, so the files the test
// created belong to another user. It returns the real uid.
func fakeCurrentUID(t *testing.T) int {
	t.Helper()
	uid := os.Getuid()
	old := currentUID
	currentUID = func() int { return uid + 1 }
	t.Cleanup(func() { currentUID = old })
	return uid
}

// fakeFileOwner replaces the file owner lookup for the duration of the test.
func fakeFileOwner(t *testing.T, fn func(os.FileInfo) (int, bool)) {
	t.Helper()
	old := fileOwnerUID
	fileOwnerUID = fn
	t.Cleanup(func() { fileOwnerUID = old })
}

func TestLoadUserConfigOnceWhenCwdIsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	writeCoiMountConfig(t, home)
	t.Chdir(home)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of ~/.coi/config.toml", cfg.Mounts.Default)
	}
}

func TestLoadUserConfigOnceWhenCOIConfigNamesIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := writeCoiMountConfig(t, home)
	t.Setenv("COI_CONFIG", path)
	t.Chdir(t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of ~/.coi/config.toml", cfg.Mounts.Default)
	}
}

func TestLoadRelativeCOIConfigNamingProjectConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	profileDir := filepath.Join(ws, ".coi", "profiles", "p")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"), []byte("[container]\nimage = \"p-image\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", filepath.Join(".coi", "config.toml"))

	for name, load := range map[string]func() (*Config, error){
		"Load":                Load,
		"LoadOnDemand":        LoadOnDemand,
		"LoadWithoutProfiles": LoadWithoutProfiles,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load()
			if err != nil {
				t.Fatalf("%s() failed: %v", name, err)
			}
			if len(cfg.Mounts.Default) != 1 {
				t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
			}
		})
	}
}

func TestGetConfigPathsCOIConfigAbsoluteAndUnique(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	t.Chdir(ws)
	userConfig := filepath.Join(home, ".coi", "config.toml")
	projectConfig := filepath.Join(ws, ".coi", "config.toml")

	tests := []struct {
		name      string
		coiConfig string
		want      []string
	}{
		{"relative", "other.toml", []string{userConfig, projectConfig, filepath.Join(ws, "other.toml")}},
		{"user config", filepath.Join(home, ".coi", "..", ".coi", "config.toml"), []string{projectConfig, userConfig}},
		{"relative project config", "./.coi/config.toml", []string{userConfig, projectConfig}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COI_CONFIG", tt.coiConfig)
			got := GetConfigPaths()
			if !slices.Equal(got, tt.want) {
				t.Fatalf("GetConfigPaths() = %v, want %v", got, tt.want)
			}
			if !isTrustedConfigPath(got[len(got)-1]) {
				t.Errorf("COI_CONFIG path %s is not trusted", got[len(got)-1])
			}
		})
	}
}

func TestLoadRelativeCOIConfigTrustsItsProfiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	profileDir := filepath.Join(ws, ".coi", "profiles", "p")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"), []byte("forward_env = [\"TOKEN\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", filepath.Join(".coi", "config.toml"))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	p := cfg.GetProfile("p")
	if p == nil || len(p.ForwardEnv) != 1 {
		t.Errorf("profile p = %+v, want forward_env kept (COI_CONFIG dir is trusted)", p)
	}
}

func TestGetProfileParentDirsCOIConfigAbsoluteAndUnique(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	userDir := filepath.Join(home, ".coi")
	projectDir := filepath.Join(ws, ".coi")

	tests := []struct {
		name      string
		cwd       string
		coiConfig string
		want      []string
	}{
		{"cwd is home", home, "", []string{userDir}},
		{"user config", ws, filepath.Join(home, ".coi", "config.toml"), []string{projectDir, userDir}},
		{"relative project config", ws, "./.coi/config.toml", []string{userDir, projectDir}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(tt.cwd)
			t.Setenv("COI_CONFIG", tt.coiConfig)
			got := GetProfileParentDirs()
			if !slices.Equal(got, tt.want) {
				t.Errorf("GetProfileParentDirs() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Without $HOME the user config is in the per-user runtime directory, never in
// the shared /tmp/.coi, and is left out when that directory is unusable.
func TestGetConfigPathsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	t.Chdir(ws)
	projectConfig := filepath.Join(ws, ".coi", "config.toml")

	t.Run("private runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		want := []string{filepath.Join(xdg, "coi", "config.toml"), projectConfig}
		if got := GetConfigPaths(); !slices.Equal(got, want) {
			t.Errorf("GetConfigPaths() = %v, want %v", got, want)
		}
	})
	t.Run("unusable runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		mkdirMode(t, filepath.Join(xdg, "coi"), 0o777)
		want := []string{projectConfig}
		if got := GetConfigPaths(); !slices.Equal(got, want) {
			t.Errorf("GetConfigPaths() = %v, want %v", got, want)
		}
	})
}

// Without $HOME the user profiles are in the per-user runtime directory, and
// are left out when that directory is unusable.
func TestGetProfileParentDirsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	t.Chdir(ws)
	projectDir := filepath.Join(ws, ".coi")

	t.Run("private runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		want := []string{filepath.Join(xdg, "coi"), projectDir}
		if got := GetProfileParentDirs(); !slices.Equal(got, want) {
			t.Errorf("GetProfileParentDirs() = %v, want %v", got, want)
		}
	})
	t.Run("unusable runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		mkdirMode(t, filepath.Join(xdg, "coi"), 0o777)
		want := []string{projectDir}
		if got := GetProfileParentDirs(); !slices.Equal(got, want) {
			t.Errorf("GetProfileParentDirs() = %v, want %v", got, want)
		}
	})
}

// Without $HOME, Load reads the user config from the user's own runtime
// directory and never one in a /tmp/coi-<uid> another user created; it says
// why on stderr.
func TestLoadUserConfigWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	tmp := setTmpBaseDir(t)
	runtimeDir := filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid()))
	mkdirMode(t, runtimeDir, 0o700)
	if err := os.WriteFile(filepath.Join(runtimeDir, "config.toml"), []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	load := func() (*Config, string) {
		t.Helper()
		return loadCapturing(t, Load)
	}

	cfg, out := load()
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of the user config", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}

	uid := fakeCurrentUID(t)
	if err := os.Rename(runtimeDir, filepath.Join(tmp, "coi-"+strconv.Itoa(uid+1))); err != nil {
		t.Fatal(err)
	}
	cfg, out = load()
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's directory", cfg.Mounts.Default)
	}
	if want := "WARNING: user config and profiles not loaded: runtime directory "; !strings.Contains(out, want) ||
		!strings.Contains(out, "not to the current user") || strings.Count(out, want) != 1 {
		t.Errorf("stderr = %q, want one %q line with the reason", out, want)
	}
}

// A project .coi owned by the current user loads.
func TestLoadProjectConfigOwnedByCurrentUser(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A project .coi owned by root loads: a root-owned shared project config is a
// deliberate setup.
func TestLoadProjectConfigOwnedByRoot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	fakeCurrentUID(t)
	fakeFileOwner(t, func(os.FileInfo) (int, bool) { return 0, true })

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A project .coi owned by another user is skipped: neither its config nor its
// profiles load, and one warning names the path and the owner.
func TestLoadProjectConfigOwnedByOtherUserSkipped(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	profileDir := filepath.Join(ws, ".coi", "profiles", "p")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"), []byte("[container]\nimage = \"p-image\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	uid := fakeCurrentUID(t)

	for name, load := range map[string]func() (*Config, error){
		"Load":                Load,
		"LoadOnDemand":        LoadOnDemand,
		"LoadWithoutProfiles": LoadWithoutProfiles,
	} {
		t.Run(name, func(t *testing.T) {
			// Each variant is a separate command run, and the warning
			// is once per run: clear the cache between them.
			foreignWarned.Range(func(k, _ any) bool {
				foreignWarned.Delete(k)
				return true
			})
			cfg, out := loadCapturing(t, load)
			if len(cfg.Mounts.Default) != 0 {
				t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
			}
			if _, ok := cfg.Profiles["p"]; ok {
				t.Error("profile p loaded from another user's .coi")
			}
			want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
			if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
				t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
			}
		})
	}
}

// A .coi that is a regular file owned by another user is skipped too: Load
// succeeds with the warning instead of failing on the unreadable path.
func TestLoadProjectCoiFileOwnedByOtherUserSkipped(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".coi"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	uid := fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// A project .coi that is a symlink into another user's directory is skipped:
// the target's owner counts too.
func TestLoadProjectCoiSymlinkToOtherUsersDirSkipped(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "config.toml"), []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ws, ".coi")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	uid := os.Getuid()
	fakeFileOwner(t, func(info os.FileInfo) (int, bool) {
		if info.Mode()&os.ModeSymlink != 0 {
			return uid, true
		}
		return uid + 1, true
	})

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid+1)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid+1)
	}
}

// GetConfigPaths leaves out a foreign project .coi and prints nothing:
// internal/health calls it without warning the user.
func TestGetConfigPathsSkipsForeignProjectDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	fakeCurrentUID(t)

	want := []string{filepath.Join(home, ".coi", "config.toml")}
	out := captureStderr(t, func() {
		if got := GetConfigPaths(); !slices.Equal(got, want) {
			t.Errorf("GetConfigPaths() = %v, want %v", got, want)
		}
	})
	if out != "" {
		t.Errorf("stderr = %q, want silence", out)
	}
}

// GetProfileParentDirs leaves out a foreign project .coi and prints nothing.
func TestGetProfileParentDirsSkipsForeignProjectDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	fakeCurrentUID(t)

	want := []string{filepath.Join(home, ".coi")}
	out := captureStderr(t, func() {
		if got := GetProfileParentDirs(); !slices.Equal(got, want) {
			t.Errorf("GetProfileParentDirs() = %v, want %v", got, want)
		}
	})
	if out != "" {
		t.Errorf("stderr = %q, want silence", out)
	}
}

// A project .coi whose owner cannot be resolved is not treated as foreign:
// only a known owner other than the current user or root skips it.
func TestLoadProjectConfigUnknownOwnerLoaded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	fakeFileOwner(t, func(os.FileInfo) (int, bool) { return 0, false })

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// $COI_CONFIG naming a file inside a foreign project .coi still loads it:
// the user pointed coi at that file.
func TestLoadCOIConfigInsideForeignProjectDirStillLoaded(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	path := writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", path)
	fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of $COI_CONFIG", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A cwd reached through a symlink and $COI_CONFIG naming the file by its
// real path name one directory: the file loads and the skip prints no
// warning. os.Getwd prefers the shell's PWD, which keeps the symlink
// spelling, so the two paths differ.
func TestLoadCOIConfigInsideForeignProjectDirSymlinkedCwdNoWarning(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	target := t.TempDir()
	path := writeCoiMountConfig(t, target)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	t.Setenv("COI_CONFIG", path)
	fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of $COI_CONFIG", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning: $COI_CONFIG named the file", out)
	}
}

// A symlinked cwd does not change the other contract: $COI_CONFIG naming a
// file in another directory still leaves the foreign .coi skipped with one
// warning naming the cwd's spelling of its path.
func TestLoadCOIConfigOutsideForeignProjectDirSymlinkedCwdStillWarns(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(t.TempDir(), "my.toml")
	if err := os.WriteFile(named, []byte("# user config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	t.Setenv("COI_CONFIG", named)
	uid := fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(link, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// Without $COI_CONFIG the skip of a foreign .coi is always reported, even
// when the cwd is that .coi itself: the empty $COI_CONFIG must not match
// the directory through the working directory.
func TestLoadCOIConfigUnsetFromForeignProjectDirStillWarns(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(filepath.Join(ws, ".coi"))
	t.Setenv("COI_CONFIG", "")
	uid := fakeCurrentUID(t)

	var cfg *Config
	var overlayErr error
	out := captureStderr(t, func() {
		var err error
		cfg, err = Load()
		if err != nil {
			t.Fatalf("Load() failed: %v", err)
		}
		overlayErr = cfg.OverlayProjectConfig(ws)
	})
	if overlayErr != nil {
		t.Errorf("OverlayProjectConfig() failed: %v", overlayErr)
	}
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// A project .coi symlink owned by another user is skipped even when its
// target belongs to the current user: the entry's owner counts too.
func TestLoadProjectCoiSymlinkOwnedByOtherUserSkipped(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "config.toml"), []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ws, ".coi")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	uid := os.Getuid()
	fakeFileOwner(t, func(info os.FileInfo) (int, bool) {
		if info.Mode()&os.ModeSymlink != 0 {
			return uid + 1, true
		}
		return uid, true
	})

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none behind a symlink another user owns", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid+1)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid+1)
	}
}

// The warning names the owner as "<name> (uid N)" when a name resolves.
func TestLoadProjectConfigWarningNamesTheOwner(t *testing.T) {
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no nobody user: %v", err)
	}
	uid, err := strconv.Atoi(nobody.Uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	fakeFileOwner(t, func(os.FileInfo) (int, bool) { return uid, true })

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "it belongs to nobody (uid " + nobody.Uid + ")"
	if !strings.Contains(out, want) {
		t.Errorf("stderr = %q, want %q", out, want)
	}
}

// $COI_CONFIG naming a file inside a foreign project .coi keeps the existing
// $COI_CONFIG contract: the named file and the profiles next to it load as
// trusted. The foreign config.toml stays skipped and no warning prints.
func TestLoadCOIConfigOtherFileSkipsForeignProjectConfig(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	coiDir := filepath.Join(ws, ".coi")
	if err := os.MkdirAll(filepath.Join(coiDir, "profiles", "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "config.toml"), []byte("[container]\nimage = \"foreign-image\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coiDir, "profiles", "p", "config.toml"), []byte("forward_env = [\"TOKEN\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(coiDir, "other.toml")
	if err := os.WriteFile(named, []byte("# named by COI_CONFIG\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", named)
	fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if cfg.Container.Image == "foreign-image" {
		t.Error("the foreign config.toml loaded although $COI_CONFIG named another file")
	}
	p := cfg.GetProfile("p")
	if p == nil || len(p.ForwardEnv) != 1 {
		t.Errorf("profile p = %+v, want it loaded as trusted next to $COI_CONFIG", p)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// IsForeignProjectDir reports the owner check for callers outside the
// package: false for the current user's .coi, true for another user's.
func TestIsForeignProjectDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	coiDir := filepath.Join(t.TempDir(), ".coi")
	if err := os.MkdirAll(coiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if IsForeignProjectDir(coiDir) {
		t.Error("the current user's .coi reported foreign")
	}
	fakeCurrentUID(t)
	if !IsForeignProjectDir(coiDir) {
		t.Error("another user's .coi not reported foreign")
	}
}

// $COI_CONFIG outside the foreign .coi does not suppress the warning: the
// skip is still reported once.
func TestLoadCOIConfigOutsideForeignProjectDirStillWarns(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	named := filepath.Join(t.TempDir(), "my.toml")
	if err := os.WriteFile(named, []byte("# user config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", named)
	uid := fakeCurrentUID(t)

	cfg, out := loadCapturing(t, Load)
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// A workspace .coi owned by another user is skipped by OverlayProjectConfig:
// its config does not load, and one warning names the path and the owner.
func TestOverlayProjectConfigOwnedByOtherUserSkipped(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(t.TempDir())
	uid := fakeCurrentUID(t)

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// A workspace .coi owned by the current user loads.
func TestOverlayProjectConfigOwnedByCurrentUser(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(t.TempDir())

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A workspace .coi owned by root loads: a root-owned shared project config is
// a deliberate setup.
func TestOverlayProjectConfigOwnedByRoot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(t.TempDir())
	fakeFileOwner(t, func(os.FileInfo) (int, bool) { return 0, true })

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A workspace .coi whose owner cannot be resolved is not treated as foreign.
func TestOverlayProjectConfigUnknownOwnerLoaded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(t.TempDir())
	fakeFileOwner(t, func(os.FileInfo) (int, bool) { return 0, false })

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}

// A workspace .coi that is a symlink into another user's directory is
// skipped: the target's owner counts too.
func TestOverlayProjectConfigSymlinkToOtherUsersDirSkipped(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "config.toml"), []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(ws, ".coi")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	uid := os.Getuid()
	fakeFileOwner(t, func(info os.FileInfo) (int, bool) {
		if info.Mode()&os.ModeSymlink != 0 {
			return uid, true
		}
		return uid + 1, true
	})

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid+1)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid+1)
	}
}

// When the alias workspace is the cwd, Load already warned for its foreign
// .coi: the overlay skips it without a second warning.
func TestOverlayProjectConfigForeignCwdWarnsOnce(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	t.Chdir(ws)
	uid := fakeCurrentUID(t)

	var cfg *Config
	var overlayErr error
	out := captureStderr(t, func() {
		var err error
		cfg, err = Load()
		if err != nil {
			t.Fatalf("Load() failed: %v", err)
		}
		overlayErr = cfg.OverlayProjectConfig(ws)
	})
	if overlayErr != nil {
		t.Errorf("OverlayProjectConfig() failed: %v", overlayErr)
	}
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	want := "WARNING: project config " + filepath.Join(ws, ".coi") + " not loaded: it belongs to "
	if strings.Count(out, want) != 1 || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want one %q line naming uid %d", out, want, uid)
	}
}

// The alias workspace can be the cwd spelled through a symlink: Load warned
// for the cwd's .coi, so the overlay skips it without a second warning.
func TestOverlayProjectConfigForeignCwdViaSymlinkWarnsOnce(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	uid := fakeCurrentUID(t)

	var cfg *Config
	var overlayErr error
	out := captureStderr(t, func() {
		var err error
		cfg, err = Load()
		if err != nil {
			t.Fatalf("Load() failed: %v", err)
		}
		overlayErr = cfg.OverlayProjectConfig(ws)
	})
	if overlayErr != nil {
		t.Errorf("OverlayProjectConfig() failed: %v", overlayErr)
	}
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	if n := strings.Count(out, "WARNING: project config"); n != 1 {
		t.Errorf("stderr = %q, want exactly one warning, got %d", out, n)
	}
	want := "WARNING: project config " + filepath.Join(link, ".coi") + " not loaded: it belongs to "
	if !strings.Contains(out, want) || !strings.Contains(out, "uid "+strconv.Itoa(uid)) {
		t.Errorf("stderr = %q, want %q naming uid %d", out, want, uid)
	}
}

// $COI_CONFIG naming a file inside a foreign workspace .coi keeps the
// existing contract: the overlay skips the .coi and prints no warning.
func TestOverlayProjectConfigCOIConfigInsideForeignDirSilent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the test's own files are root-owned, a trusted owner")
	}
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	path := writeCoiMountConfig(t, ws)
	t.Chdir(t.TempDir())
	t.Setenv("COI_CONFIG", path)
	fakeCurrentUID(t)

	cfg := GetDefaultConfig()
	out := captureStderr(t, func() {
		if err := cfg.OverlayProjectConfig(ws); err != nil {
			t.Errorf("OverlayProjectConfig() failed: %v", err)
		}
	})
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's .coi", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}
}
