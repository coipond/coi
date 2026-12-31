package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// CheckWorkspaceOutsideCoiDir refuses a workspace that contains coi's own
// per-user directory (~/.coi): the home directory itself, or any ancestor of
// it such as /home or /. A session mounts the workspace into the container and
// sets the immutable flag on protected paths inside it, ~/.coi included; coi
// then cannot write its launch locks or the record it needs to undo the flags,
// and every later coi command fails with "operation not permitted" until the
// flags are removed by hand (#1351). Mounting it would also hand the agent
// coi's sessions, logs and config. Both paths are compared with symlinks
// resolved, so a symlinked home is caught too.
func CheckWorkspaceOutsideCoiDir(absWorkspace string) error {
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	ws := resolvePath(absWorkspace)
	// Resolve the parent: ~/.coi may not exist yet, and a symlinked home
	// must still compare equal to the resolved workspace.
	dir := filepath.Join(resolvePath(filepath.Dir(coiDir)), filepath.Base(coiDir))
	if !isWithinWorkspace(ws, dir) {
		return nil
	}
	return fmt.Errorf("refusing to use %s as the workspace: it contains coi's own directory %s, "+
		"which a session would expose to the container and lock with the immutable flag, "+
		"breaking every later coi command. Run coi from a project directory, or pass --workspace <project dir>",
		absWorkspace, coiDir)
}

// mountCoiDirRemedy is the way out of a refused mount source, shared by both
// mount checks.
const mountCoiDirRemedy = "Mount a narrower directory, or set " +
	"[security] allow_coi_dir_mounts = true in ~/.coi/config.toml (or $COI_CONFIG) to allow it"

// CheckMountSource refuses a mount source that contains coi's own directory
// (~/.coi) or lies in it: such a mount hands the container coi's config,
// sessions and logs, and a writable one lets the agent rewrite trusted config
// that the next session applies. Read-only sources are refused too — they
// expose the contents either way. The caller skips the check when
// [security] allow_coi_dir_mounts is on. The source is checked as the mount
// will use it, which for this command is the string handed to Incus.
func CheckMountSource(source string) error {
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return nil // the mount itself fails on the unresolvable path
	}
	reason, via := coiDirOverlap(coiDir, source, abs)
	if reason != "" {
		shown := abs
		if via != abs {
			// The text of the source says nothing about where the mount lands.
			shown = fmt.Sprintf("%s (resolves to %s)", abs, via)
		}
		return &config.ConfigError{Err: fmt.Errorf(
			"refusing to mount %s: it %s coi's own directory %s. %s",
			shown, reason, coiDir, mountCoiDirRemedy)}
	}
	return nil
}

// CheckMountSources refuses every mount of a launch plan whose source
// contains coi's own directory or lies in it (see CheckMountSource), except
// the tool-data mounts coi generates itself: those live under
// ~/.coi/tool-data by design, and a user entry cannot get their device names.
// Only the mounts the trust gate keeps are checked — a dropped untrusted
// mount never reaches the container — and the approval fingerprint
// FilterTrusted matches covers all four forwarding kinds together, so all of
// them must be passed. The caller skips the check when
// [security] allow_coi_dir_mounts is on.
func CheckMountSources(f TrustedForwarding, workspace string) error {
	kept, _, _, _, _, _, _, _ := FilterTrusted(f.Mounts, f.Sockets, f.Credentials, f.Ports, workspace)
	if kept == nil {
		return nil
	}
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	for _, m := range kept.Mounts {
		if strings.HasPrefix(m.DeviceName, toolDataDevicePrefix) {
			continue
		}
		// The parser already made HostPath absolute and clean, so the raw and
		// the lexical spellings of a config mount are one and the same.
		reason, _ := coiDirOverlap(coiDir, m.HostPath, m.HostPath)
		if reason == "" {
			continue
		}
		from := ""
		if m.SourcePath != "" {
			from = fmt.Sprintf(" (from %s)", m.SourcePath)
		}
		return &config.ConfigError{Err: fmt.Errorf(
			"mount %s -> %s%s: it %s coi's own directory %s. %s. "+
				"A container created with this mount keeps it until it is recreated: coi kill the container, then relaunch it",
			m.HostPath, m.ContainerPath, from, reason, coiDir, mountCoiDirRemedy)}
	}
	return nil
}

// coiDirOverlap reports how a mount source overlaps coi's own directory:
// "contains" when the source is or holds it, "lies in" when it sits inside it,
// and "" when the two are unrelated (a sibling such as ~/.coi-x). It also
// returns the spelling that overlapped, so a caller can name where the mount
// lands when that is not the path it was given.
//
// Every spelling a mount can land on is compared against both spellings of the
// protected directory (lexical, so a symlinked home compares equal, and fully
// resolved, so a ~/.coi that is itself a symlink is caught at both ends):
//   - the source as written: an entry inside ~/.coi that is itself a symlink —
//     the usual dotfiles ~/.coi/profiles — still lies in it, wherever it
//     points;
//   - the source resolved the way the kernel resolves a mount path, where
//     ".." applies after the links in front of it are followed, so
//     proj/link/.. with link -> ~/.coi/sessions lands on ~/.coi, and a link
//     that reaches ~/.coi from outside is followed.
func coiDirOverlap(coiDir, rawSource, absSource string) (string, string) {
	sources := []string{
		absSource,
		realPathRaw(absRaw(rawSource)),
	}
	dirs := []string{
		filepath.Join(resolvePath(filepath.Dir(coiDir)), filepath.Base(coiDir)),
		realPath(coiDir),
	}
	for _, src := range sources {
		for _, dir := range dirs {
			if isWithinWorkspace(src, dir) {
				return "contains", src
			}
			if isWithinWorkspace(dir, src) {
				return "lies in", src
			}
		}
	}
	return "", ""
}

// absRaw makes a path absolute without cleaning it, so a ".." survives for
// realPathRaw to apply the way the kernel would.
func absRaw(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	wd, err := os.Getwd()
	if err != nil {
		return filepath.Clean(p)
	}
	return wd + string(filepath.Separator) + p
}

// resolvePath is path cleaned, with symlinks resolved when it exists.
func resolvePath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}
