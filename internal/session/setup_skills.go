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

// installSkills copies each [tool] skills folder into t's skills dir, owned
// by the session user, with its files read-only. Its directories stay
// writable: a saved session pulls the config dir to the host, where a
// read-only directory could not be deleted. A copy already there is replaced,
// so the container holds the host's current version, without files the host
// has removed. Failures only warn: a missing skill must not stop the session.
func installSkills(mgr container.ContainerManager, homeDir string, t tool.Tool, skills []string, logger func(string)) {
	if len(skills) == 0 || t == nil {
		return
	}
	base, plan := planSkills(homeDir, t, skills, logger)
	if len(plan) == 0 {
		return
	}
	ops := seedDirOps([]string{base}, nil, homeDir)
	for _, p := range plan {
		// A failed removal (e.g. a read-only mount there) shows in the push.
		ops = append(ops, guestCmd("rm -rf -- "+shellEscape(p.dest)+" 2>/dev/null || true"))
	}
	if err := runGuestOps(mgr, ops, container.ExecCommandOptions{}); err != nil {
		logger(fmt.Sprintf("Warning: Failed to create %s: %v", base, err))
		return
	}
	var installed []string
	for _, p := range plan {
		logger(fmt.Sprintf("Installing skill %s -> %s", p.src, p.dest))
		if err := pushSkippingMounts(mgr, p.src, p.dest, homeDir, nil); err != nil {
			logger(fmt.Sprintf("Warning: Failed to install skill %s: %v", p.src, err))
			continue
		}
		installed = append(installed, shellEscape(p.dest))
	}
	if len(installed) == 0 {
		return
	}
	if err := runGuestOps(mgr, []guestOp{guestCmd("find " + strings.Join(installed, " ") + " -type f -exec chmod a-w {} +")}, container.ExecCommandOptions{}); err != nil {
		logger(fmt.Sprintf("Warning: Failed to make skills read-only: %v", err))
	}
}
