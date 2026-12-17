package session

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// sealedStoreMarker is printed by sealedCredentialsOp when the copied
// store holds sealed rows.
const sealedStoreMarker = "coi:sealed-credentials"

// sealedCredentialsOp probes the store the session just copied for entries
// sealed with a host-only key (omp's encrypted agent.db) and prints
// sealedStoreMarker when it finds any. It rides the batched
// context-files exec: a probe of its own would add an Incus round trip to
// every omp setup. It runs as the session user: a root sqlite3 would leave a
// root-owned agent.db-shm that breaks omp. -init /dev/null keeps a stray
// .sqliterc from changing the bare `1` output. Any probe failure prints
// nothing — no sqlite3 in a custom image, a store predating the salt column,
// a corrupt file — the session starts regardless.
func sealedCredentialsOp(t tool.Tool, homeDir string, copied []CredentialEntry) (guestOp, bool) {
	sp, ok := t.(tool.ToolWithSealedCredentials)
	if !ok {
		return guestOp{}, false
	}
	db, query := sp.SealedCredentialsProbe()
	if db == "" || query == "" {
		return guestOp{}, false
	}
	containerDB := filepath.Join(homeDir, t.ConfigDirName(), db)
	seeded := false
	for _, c := range copied {
		if c.ContainerPath == containerDB {
			seeded = true
			break
		}
	}
	if !seeded {
		return guestOp{}, false
	}
	probe := "sqlite3 -readonly -init /dev/null " + container.ShellQuote(containerDB) + " " + container.ShellQuote(query)
	if homeFileOwner(homeDir) != 0 {
		probe = "runuser -u " + container.ShellQuote(container.CodeUser) + " -- " + probe
	}
	return guestCmd(fmt.Sprintf("{ [ \"$(%s)\" = 1 ] && echo %s; } 2>/dev/null || true", probe, sealedStoreMarker)), true
}

// reportSealedCredentials logs the tool's warning when a batched exec's
// output carries the sealed-credentials marker.
func reportSealedCredentials(out string, t tool.Tool, logger func(string)) {
	sp, ok := t.(tool.ToolWithSealedCredentials)
	if ok && strings.Contains(out, sealedStoreMarker) {
		logger(sp.SealedCredentialsWarning())
	}
}
