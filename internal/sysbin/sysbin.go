// Package sysbin finds system administration binaries such as nft, iptables
// and ufw. They live in sbin directories, which are not on an ordinary user's
// PATH on every distribution: Debian, for one, leaves /usr/sbin and /sbin out
// of a regular user's PATH (#1370). sudo still finds them through its own
// secure_path, so coi must not conclude a tool is missing just because the
// caller's PATH lacks it.
package sysbin

import (
	"os"
	"os/exec"
	"path/filepath"
)

// sbinDirs are searched, in order, after PATH. A variable so tests can point
// it at a temporary directory.
var sbinDirs = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}

// LookPath finds name on PATH and, failing that, in the standard sbin
// directories. On failure it returns exec.LookPath's error.
func LookPath(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err == nil {
		return p, nil
	}
	if filepath.Base(name) != name {
		return "", err // a path, not a bare name: PATH rules only
	}
	for _, dir := range sbinDirs {
		candidate := filepath.Join(dir, name)
		if isExecutable(candidate) {
			return candidate, nil
		}
	}
	return "", err
}

// Installed reports whether LookPath finds name.
func Installed(name string) bool {
	_, err := LookPath(name)
	return err == nil
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}
