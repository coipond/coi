package session

import (
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/tool"
)

// sealedProbeExec runs the sealed-credentials probe argv on the host and
// captures stdout. A package var so tests stand in for sqlite3.
var sealedProbeExec = func(argv []string) (string, error) {
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	return string(out), err
}

// warnSealedCredentials probes the host store coi just copied for entries
// sealed with a host-only key (omp's encrypted agent.db) and logs the tool's
// warning when it finds any. The probe reads the host file as a host
// subprocess: an `incus exec` per omp setup would add a full Incus round trip
// to every session setup, and a host sqlite3 leaves its -shm beside the store
// owned by the same user omp runs as. Any probe failure is silent — no
// sqlite3 on the host, a store predating the salt column, a corrupt file —
// the session starts regardless.
func warnSealedCredentials(t tool.Tool, homeDir string, copied []CredentialEntry, logger func(string)) {
	sp, ok := t.(tool.ToolWithSealedCredentials)
	if !ok {
		return
	}
	db, query := sp.SealedCredentialsProbe()
	if db == "" || query == "" {
		return
	}
	containerDB := filepath.Join(homeDir, t.ConfigDirName(), db)
	var hostDB string
	for _, c := range copied {
		if c.ContainerPath == containerDB {
			hostDB = c.HostPath
			break
		}
	}
	if hostDB == "" {
		return
	}
	out, err := sealedProbeExec([]string{"sqlite3", "-readonly", hostDB, query})
	if err == nil && strings.TrimSpace(out) == "1" {
		logger(sp.SealedCredentialsWarning())
	}
}
