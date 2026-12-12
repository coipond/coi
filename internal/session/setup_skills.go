package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// skillInstall is one [tool] skills folder and where it lands in the
// container.
type skillInstall struct {
	src, dest string
}

// planSkills maps each [tool] skills folder to <home>/<skills dir>/<folder
// name> and returns the skills dir. A folder that is not an absolute path to
// a directory, or whose name another listed folder already takes, is skipped
// with a warning. It returns "" when t has no skills dir.
func planSkills(homeDir string, t tool.Tool, skills []string, logger func(string)) (string, []skillInstall) {
	sd, ok := t.(tool.ToolWithSkillsDir)
	if !ok || sd.SkillsDir() == "" {
		logger(fmt.Sprintf("Warning: [tool] skills ignored: %s has no skills directory", t.Name()))
		return "", nil
	}
	base := filepath.Join(homeDir, sd.SkillsDir())
	taken := map[string]string{}
	var plan []skillInstall
	for _, s := range skills {
		if !filepath.IsAbs(s) {
			logger(fmt.Sprintf("Warning: Skipping skill %s: not an absolute path", s))
			continue
		}
		src := filepath.Clean(s)
		name := filepath.Base(src)
		if name == string(filepath.Separator) {
			logger(fmt.Sprintf("Warning: Skipping skill %s: not a skill folder", s))
			continue
		}
		if info, err := os.Stat(src); err != nil || !info.IsDir() {
			logger(fmt.Sprintf("Warning: Skipping skill %s: not a directory", s))
			continue
		}
		if prev, dup := taken[name]; dup {
			logger(fmt.Sprintf("Warning: Skipping skill %s: %s already installs a skill named %s", s, prev, name))
			continue
		}
		taken[name] = src
		plan = append(plan, skillInstall{src: src, dest: filepath.Join(base, name)})
	}
	return base, plan
}

// mountInfoPath is the container mount table the skills install checks
// before it writes. Tests point it at a fixture.
var mountInfoPath = "/proc/self/mountinfo"

// skillsMountMarker is what skillsMountCheckCmd prints on stderr, and what
// installSkills looks for in a failed push to warn instead of reporting a
// broken install.
const skillsMountMarker = "coi:skills-mounted"

// skillsMountCheckCmd is a shell test that exits 1 with skillsMountMarker
// on stderr when a mount sits at base, below home on the way to it, or
// under it: rm or tar there would delete or rewrite the host's own files
// through the mount (#1232). Field 5 of mountinfo is the mount point; the
// kernel escapes spaces in it, so a prefix match needs no other splitting.
func skillsMountCheckCmd(base, home string) string {
	return "awk -v b=" + container.ShellQuote(base) + " -v h=" + container.ShellQuote(home) +
		` '$5 && ($5==b || index($5,b"/")==1 || (index(b,$5"/")==1 && index($5,h"/")==1)) {print $5; exit 1}' ` +
		container.ShellQuote(mountInfoPath) +
		" || { echo " + skillsMountMarker + " >&2; exit 1; }"
}

// installSkills copies each [tool] skills folder into t's skills dir, owned
// by the session user, with its files read-only. Its directories stay
// writable: a saved session pulls the config dir to the host, where a
// read-only directory could not be deleted. A copy already there is replaced,
// so the container holds the host's current version, without files the host
// has removed. The whole list travels in one exec: the mount check, the
// removals and the base-dir creation ride with the tar, so the start-up cost
// does not grow with the list. Failures only warn: a missing skill must not
// stop the session.
func installSkills(mgr container.ContainerManager, homeDir string, t tool.Tool, skills []string, logger func(string)) {
	if len(skills) == 0 || t == nil {
		return
	}
	base, plan := planSkills(homeDir, t, skills, logger)
	if len(plan) == 0 {
		return
	}
	dirs := make([]container.PushedDir, 0, len(plan))
	dests := make([]string, 0, len(plan))
	for _, p := range plan {
		dirs = append(dirs, container.PushedDir{Local: p.src, Name: filepath.Base(p.src)})
		dests = append(dests, container.ShellQuote(p.dest))
	}
	// A failed removal does not stop the script: the push shows whatever
	// could not be replaced.
	prepare := skillsMountCheckCmd(base, homeDir) +
		"; rm -rf -- " + strings.Join(dests, " ") + " 2>/dev/null; " + homeMkdirCmd(base, homeDir)
	owner := homeFileOwner(homeDir)
	if err := mgr.PushDirectoriesWithOwner(dirs, base, prepare, owner, owner); err != nil {
		if strings.Contains(err.Error(), skillsMountMarker) {
			logger(fmt.Sprintf("Warning: [tool] skills skipped: a mount overlaps %s", base))
			return
		}
		logger(fmt.Sprintf("Warning: Failed to install skills: %v", err))
		return
	}
	for _, p := range plan {
		logger(fmt.Sprintf("Installing skill %s -> %s", p.src, p.dest))
	}
}
