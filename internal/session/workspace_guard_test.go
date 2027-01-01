package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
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

// A mount source that contains coi's own directory (~/.coi) or lies in it is
// refused in both directions, through symlinks and for sources that do not
// exist yet: also one that reaches it through a link or a "..", and an entry
// inside it that is itself a symlink pointing elsewhere. Siblings and sources
// that are outside it in every spelling are allowed.
func TestCheckMountSource(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	outside := filepath.Join(root, "outside")
	coi := filepath.Join(home, ".coi")
	for _, d := range []string{
		coi,
		filepath.Join(home, "proj"),
		filepath.Join(home, ".coi-x"),
		filepath.Join(home, ".cargo"),
		outside,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "notdir"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	coiLink := filepath.Join(root, "coilink")
	if err := os.Symlink(coi, coiLink); err != nil {
		t.Fatal(err)
	}
	intoLink := filepath.Join(home, "intolink")
	if err := os.Symlink(coi, intoLink); err != nil {
		t.Fatal(err)
	}
	outLink := filepath.Join(coi, "out")
	if err := os.Symlink(outside, outLink); err != nil {
		t.Fatal(err)
	}
	// A link in a project that points into ~/.coi: the kernel applies the ".."
	// of proj/link/.. after following it, so the mount lands on ~/.coi even
	// though the text says proj.
	intoSessions := filepath.Join(home, "proj", "link")
	if err := os.Symlink(filepath.Join(coi, "sessions"), intoSessions); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(coi, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	tests := []struct {
		source string
		reason string // "" = allowed; otherwise the reason the error must name
	}{
		{"/", "contains"},
		{filepath.Join(root, "home"), "contains"},
		{home, "contains"},
		{home + "/", "contains"},
		{link, "contains"},
		{coi, "contains"},
		{coiLink, "contains"},
		{filepath.Join(coi, "config.toml"), "lies in"},
		{filepath.Join(coi, "new", "deeper"), "lies in"},
		{intoLink, "contains"},
		{filepath.Join(intoLink, "new"), "lies in"},
		// An entry inside ~/.coi that is itself a symlink (the usual dotfiles
		// ~/.coi/profiles) still lies in it, wherever it points.
		{outLink, "lies in"},
		{filepath.Join(outLink, "x"), "lies in"},
		// A source that reaches ~/.coi through a link, ".." applied the way
		// the kernel applies it.
		{intoSessions, "lies in"},
		{intoSessions + "/..", "contains"},
		{intoSessions + "/../sessions", "lies in"},
		{intoSessions + "/new", "lies in"},
		{filepath.Join(home, ".coi-x"), ""},
		{filepath.Join(home, "proj"), ""},
		{filepath.Join(home, ".cargo"), ""},
		{filepath.Join(root, "elsewhere"), ""},
		// below a plain file: the mount itself fails on it
		{filepath.Join(home, "notdir", "x"), ""},
	}
	for _, tt := range tests {
		err := CheckMountSource(tt.source)
		switch {
		case tt.reason == "" && err != nil:
			t.Errorf("CheckMountSource(%q) = %v, want allowed", tt.source, err)
		case tt.reason != "" && err == nil:
			t.Errorf("CheckMountSource(%q) was allowed, want refusal (%s)", tt.source, tt.reason)
		case tt.reason != "":
			if !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("CheckMountSource(%q) error %q does not say %q", tt.source, err, tt.reason)
			}
			if !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
				t.Errorf("CheckMountSource(%q) error %q does not name the setting", tt.source, err)
			}
			if !strings.Contains(err.Error(), filepath.Clean(tt.source)) {
				t.Errorf("CheckMountSource(%q) error %q does not name the source", tt.source, err)
			}
		}
	}
	// The refusal names where the mount reaches when that is not the path the
	// caller wrote: the text of proj/link/.. says only proj.
	if err := CheckMountSource(intoSessions + "/.."); err == nil ||
		!strings.Contains(err.Error(), "reaches "+coi) {
		t.Errorf("CheckMountSource(proj/link/..) = %v, want the error to name %s", err, coi)
	}
	// The same source given relative to the current directory keeps its ".."
	// for the walk instead of being cleaned away.
	t.Chdir(filepath.Join(home, "proj"))
	if err := CheckMountSource("link/.."); err == nil {
		t.Error(`CheckMountSource("link/..") from the project was allowed, want refusal`)
	}
}

// A home reached through a symlink and a ~/.coi that is itself a symlink do not
// hide each other: the home is refused in both spellings, and so is an entry of
// it that is a symlink pointing outside (the usual dotfiles ~/.coi/profiles).
// The dotfiles directory by its real path stays allowed.
func TestCheckMountSource_SymlinkedHomeAndCoiDir(t *testing.T) {
	root := t.TempDir()
	realHome := filepath.Join(root, "real", "u")
	homes := filepath.Join(root, "homes")
	elsewhere := filepath.Join(root, "elsewhere", "coi")
	dot := filepath.Join(root, "dot", "profiles")
	for _, d := range []string{realHome, elsewhere, dot, filepath.Join(root, "real", "proj")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real"), homes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(realHome, ".coi")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, filepath.Join(realHome, ".coi", "profiles")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(homes, "u"))

	for _, src := range []string{
		filepath.Join(homes, "u"),
		realHome,
		filepath.Join(homes, "u", ".coi", "profiles"),
		filepath.Join(homes, "u", ".coi", "profiles", "p"),
		elsewhere,
		filepath.Join(elsewhere, "profiles"),
	} {
		if err := CheckMountSource(src); err == nil {
			t.Errorf("CheckMountSource(%q) was allowed, want refusal", src)
		}
	}
	for _, src := range []string{dot, filepath.Join(realHome, "proj"), filepath.Join(homes, "u", "proj")} {
		if err := CheckMountSource(src); err != nil {
			t.Errorf("CheckMountSource(%q) = %v, want allowed", src, err)
		}
	}
}

// A link in a project that points at ~/.coi, or at a symlinked entry of it, is
// refused: the mount enters ~/.coi on its way even when it ends outside it. A
// link target may be written relative to its link. The bound counts links, not
// components: a cycle returns, and a long path still reaches its end.
func TestCheckMountSource_LinkIntoCoiDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	coi := filepath.Join(home, ".coi")
	proj := filepath.Join(root, "proj")
	dot := filepath.Join(root, "dot", "profiles")
	for _, d := range []string{coi, proj, dot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(coi, filepath.Join(proj, "coi")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, filepath.Join(coi, "profiles")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(coi, "profiles"), filepath.Join(proj, "prof")); err != nil {
		t.Fatal(err)
	}
	relToCoi, err := filepath.Rel(proj, coi)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relToCoi, filepath.Join(proj, "rel")); err != nil {
		t.Fatal(err)
	}
	relToDot, err := filepath.Rel(coi, dot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relToDot, filepath.Join(coi, "relout")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(proj, "h")); err != nil {
		t.Fatal(err)
	}
	relDotFromProj, err := filepath.Rel(proj, dot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relDotFromProj, filepath.Join(proj, "reldot")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b", filepath.Join(proj, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(proj, "b")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	for _, src := range []string{
		filepath.Join(proj, "coi", "profiles"),
		filepath.Join(proj, "prof"),
		filepath.Join(proj, "prof", "p"),
		filepath.Join(proj, "rel"),
		filepath.Join(proj, "rel", "new"),
		filepath.Join(proj, "coi", "relout"),
		filepath.Join(proj, "h", ".coi", "profiles"),
		proj + strings.Repeat("/.", 300) + "/coi",
	} {
		if err := CheckMountSource(src); err == nil {
			t.Errorf("CheckMountSource(%q) was allowed, want refusal", src)
		}
	}
	for _, src := range []string{dot, proj, filepath.Join(proj, "reldot"), filepath.Join(proj, "a")} {
		if err := CheckMountSource(src); err != nil {
			t.Errorf("CheckMountSource(%q) = %v, want allowed", src, err)
		}
	}
}

// A home reached through a symlink does not hide ~/.coi: an entry of the real
// ~/.coi is refused through the symlinked spelling of the home, also when that
// entry is itself a symlink pointing outside. The dotfiles directory by its
// real path stays allowed.
func TestCheckMountSource_SymlinkedHome(t *testing.T) {
	root := t.TempDir()
	realHome := filepath.Join(root, "real", "u")
	homes := filepath.Join(root, "homes")
	dot := filepath.Join(root, "dot")
	for _, d := range []string{filepath.Join(realHome, ".coi"), dot, filepath.Join(realHome, "proj")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real"), homes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, filepath.Join(realHome, ".coi", "profiles")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(homes, "u"))

	for _, src := range []string{
		filepath.Join(homes, "u", ".coi", "profiles"),
		filepath.Join(homes, "u", ".coi", "profiles", "p"),
	} {
		if err := CheckMountSource(src); err == nil {
			t.Errorf("CheckMountSource(%q) was allowed, want refusal", src)
		}
	}
	for _, src := range []string{dot, filepath.Join(homes, "u", "proj")} {
		if err := CheckMountSource(src); err != nil {
			t.Errorf("CheckMountSource(%q) = %v, want allowed", src, err)
		}
	}
}

// A directory coi cannot read hides what it holds, and Incus resolves the
// source as root: a source below such a directory is refused, naming it.
func TestCheckMountSource_UnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 000 does not hide a directory")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	locked := filepath.Join(home, "proj", "locked")
	for _, d := range []string{filepath.Join(home, ".coi"), filepath.Join(home, "proj")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".coi"), filepath.Join(locked, "c")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	t.Setenv("HOME", home)

	// /proc/1/root is a link only root can read: the refusal names the
	// directory it sits in, the place coi cannot see through.
	for _, tc := range []struct{ src, blocked string }{
		{filepath.Join(locked, "c"), locked},
		{filepath.Join(locked, "new"), locked},
		{"/proc/1/root", "/proc/1"},
	} {
		err := CheckMountSource(tc.src)
		if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
			t.Errorf("CheckMountSource(%q) = %v, want a refusal naming the setting", tc.src, err)
		}
		if err != nil && !strings.Contains(err.Error(), "passes through "+tc.blocked+",") {
			t.Errorf("CheckMountSource(%q) error %q does not name %s as unreadable", tc.src, err, tc.blocked)
		}
	}
}

// ~/.coi itself being a symlink is caught at both ends: the target, a child of
// it, and the target's parent are all refused.
func TestCheckMountSource_CoiDirIsSymlink(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	target := filepath.Join(root, "real-coi")
	for _, d := range []string{home, target} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, filepath.Join(home, ".coi")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	for _, src := range []string{
		filepath.Join(home, ".coi"),
		target,
		filepath.Join(target, "config.toml"),
		root,
	} {
		if err := CheckMountSource(src); err == nil {
			t.Errorf("CheckMountSource(%q) was allowed, want refusal", src)
		}
	}
	if err := CheckMountSource(filepath.Join(home, "proj")); err != nil {
		t.Errorf("CheckMountSource(home/proj) = %v, want allowed", err)
	}
}

// ~/.coi need not exist yet: a mount of the home directory is refused before
// coi creates it.
func TestCheckMountSource_NoCoiDirYet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := CheckMountSource(home); err == nil {
		t.Error("the home directory was accepted before ~/.coi exists")
	}
	if err := CheckMountSource(filepath.Join(home, "proj")); err != nil {
		t.Errorf("CheckMountSource(home/proj) = %v, want allowed", err)
	}
}

// With no per-user directory to determine there is nothing to protect: the
// check passes.
func TestCheckMountSource_NoUserDir(t *testing.T) {
	t.Setenv("HOME", "")
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", blocker)
	if err := CheckMountSource("/"); err != nil {
		t.Errorf("CheckMountSource(/) = %v, want nil when there is no per-user directory", err)
	}
}

// A kept mount below a directory coi cannot read cannot be checked: the
// launch refuses it, naming the directory and the setting.
func TestCheckMountSources_UnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 000 does not hide a directory")
	}
	home := t.TempDir()
	ws := filepath.Join(home, "proj")
	locked := filepath.Join(home, "locked")
	for _, d := range []string{filepath.Join(home, ".coi"), ws, locked} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	t.Setenv("HOME", home)

	mc := &MountConfig{Mounts: []MountEntry{
		{HostPath: filepath.Join(locked, "x"), ContainerPath: "/mnt/x", DeviceName: "mount-0"},
	}}
	err := CheckMountSources(TrustedForwarding{Mounts: mc}, ws)
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Errorf("kept mount below an unreadable directory = %v, want refusal naming the setting", err)
	}
	if err != nil && !strings.Contains(err.Error(), "passes through "+locked+",") {
		t.Errorf("error %q does not name %s as unreadable", err, locked)
	}
}

// CheckMountSources checks the mounts the trust gate keeps: trusted mounts
// always, untrusted ones only once approved; coi's own tool-data mounts are
// exempt by their device names.
func TestCheckMountSources_Origins(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	coi := filepath.Join(home, ".coi")
	ws := filepath.Join(home, "proj")
	for _, d := range []string{coi, ws} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)

	// A trusted mount (user config, $COI_CONFIG, trusted profile).
	trusted := &MountConfig{Mounts: []MountEntry{
		{HostPath: filepath.Join(coi, "config.toml"), ContainerPath: "/mnt/c", DeviceName: "mount-0"},
	}}
	err := CheckMountSources(TrustedForwarding{Mounts: trusted}, ws)
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("trusted mount = %v, want refusal naming the setting", err)
	}
	if !strings.Contains(err.Error(), trusted.Mounts[0].HostPath+" -> /mnt/c") {
		t.Errorf("error %q does not name the mount", err)
	}
	// A container already created with such a mount keeps it after the config
	// is fixed, so the error says how to get rid of it.
	if !strings.Contains(err.Error(), "coi kill the container, then relaunch it") {
		t.Errorf("error %q does not tell the user to recreate the container", err)
	}

	ro := &MountConfig{Mounts: []MountEntry{
		{
			HostPath:      filepath.Join(coi, "config.toml"),
			ContainerPath: "/mnt/c",
			DeviceName:    "mount-0",
			Readonly:      true,
		},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: ro}, ws); err == nil {
		t.Error("read-only mount of ~/.coi was allowed, want refusal")
	}
	// The check does not stop at the first harmless mount.
	mixed := &MountConfig{Mounts: []MountEntry{
		{HostPath: ws, ContainerPath: "/workspace", DeviceName: "mount-0"},
		{HostPath: filepath.Join(coi, "logs"), ContainerPath: "/mnt/l", DeviceName: "mount-1"},
	}}
	err = CheckMountSources(TrustedForwarding{Mounts: mixed}, ws)
	if err == nil || !strings.Contains(err.Error(), filepath.Join(coi, "logs")) {
		t.Errorf("refused mount after an allowed one = %v, want the refusal", err)
	}

	// coi's own tool-data mounts live under ~/.coi/tool-data by design.
	td := WithToolDataMounts(nil, coi, tool.NewOpencode(), ws)
	if err := CheckMountSources(TrustedForwarding{Mounts: td}, ws); err != nil {
		t.Errorf("tool-data mounts = %v, want allowed", err)
	}
	// A user entry pointing into tool-data gets a mount-N device name and is
	// refused: the exemption cannot be claimed from config.
	userTD := &MountConfig{Mounts: []MountEntry{
		{HostPath: filepath.Join(coi, "tool-data", "mine"), ContainerPath: "/mnt/m", DeviceName: "mount-1"},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: userTD}, ws); err == nil {
		t.Error("user mount inside ~/.coi/tool-data was allowed, want refusal")
	}

	// An unapproved project mount is dropped by the trust gate, so it is not
	// checked: the session starts with today's warning.
	src := filepath.Join(ws, ".coi", "config.toml")
	proj := &MountConfig{Mounts: []MountEntry{
		{
			HostPath:      filepath.Join(coi, "config.toml"),
			ContainerPath: "/mnt/c",
			DeviceName:    "mount-0",
			Untrusted:     true,
			SourcePath:    src,
		},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: proj}, ws); err != nil {
		t.Errorf("unapproved project mount = %v, want the gate to drop it unchecked", err)
	}

	// The same mount after `coi trust` is checked, and the error names the
	// config file it came from.
	if _, err := TrustSources(proj, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	err = CheckMountSources(TrustedForwarding{Mounts: proj}, ws)
	if err == nil {
		t.Fatal("approved project mount was allowed, want refusal")
	}
	if !strings.Contains(err.Error(), src) {
		t.Errorf("error %q does not name the source config", err)
	}

	// COI_TRUST_ALL approves every project entry, so the mount is kept and
	// checked.
	t.Setenv("COI_TRUST_ALL", "1")
	if err := CheckMountSources(TrustedForwarding{Mounts: proj}, ws); err == nil {
		t.Error("COI_TRUST_ALL=1: project mount was allowed, want refusal")
	}
}
