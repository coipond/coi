package session

import (
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// riskKind is the kind of an exfiltration risk leg.
type riskKind string

const (
	riskToolFiles   riskKind = "tool_files"  // the tool's config and login files
	riskCredentials riskKind = "credentials" // [[credentials]] files
	riskMounts      riskKind = "mounts"      // host disks besides the workspace
	riskSockets     riskKind = "sockets"     // forwarded host sockets
	riskHostEnv     riskKind = "host_env"    // forward_env and env_commands names
	riskEgress      riskKind = "egress"      // the mode that lets public egress out
)

// riskLabels is the text report's name for each riskKind.
var riskLabels = map[riskKind]string{
	riskToolFiles:   "tool config",
	riskCredentials: "credentials",
	riskMounts:      "mounts",
	riskSockets:     "sockets",
	riskHostEnv:     "host env",
	riskEgress:      "public egress",
}

// exfiltrationLeg is a leg present in the session and the grants behind it:
// the host paths of copied files, the container paths of mounts (a storage
// volume has no host path) and of forwarded sockets, env names, or the
// network mode.
type exfiltrationLeg struct {
	Kind  riskKind `json:"kind"`
	Items []string `json:"items"`
}

// exfiltrationRisk returns the private data legs and the egress leg when the
// session has both, nil otherwise. The third leg, untrusted content, is not a
// grant: any page, issue or dependency the agent reads can carry it, so it is
// taken as present. Allowlist mode filters egress, so it has no egress leg.
func (g *Grants) exfiltrationRisk() []exfiltrationLeg {
	mode := config.NetworkMode(g.Network.effective().Mode)
	if !mode.IsOpen() && mode != config.NetworkModeRestricted {
		return nil
	}
	var legs []exfiltrationLeg
	add := func(kind riskKind, items []string) {
		if len(items) > 0 {
			legs = append(legs, exfiltrationLeg{Kind: kind, Items: items})
		}
	}
	add(riskToolFiles, hostPaths(g.ToolFiles))
	add(riskCredentials, hostPaths(g.Credentials))
	var mounts []string
	for _, m := range g.Mounts {
		mounts = append(mounts, m.ContainerPath)
	}
	add(riskMounts, mounts)
	var sockets []string
	for _, s := range g.Sockets {
		sockets = append(sockets, s.ContainerPath)
	}
	add(riskSockets, sockets)
	var env []string
	for _, src := range g.envSources() {
		if src.kind == envFromHost || src.kind == envMinted {
			env = append(env, src.names...)
		}
	}
	add(riskHostEnv, env)
	if len(legs) == 0 {
		return nil
	}
	return append(legs, exfiltrationLeg{Kind: riskEgress, Items: []string{string(mode)}})
}

// hostPaths lists the host paths of copied files.
func hostPaths(files []CredentialGrant) []string {
	var paths []string
	for _, c := range files {
		paths = append(paths, c.HostPath)
	}
	return paths
}

// riskLines is the text report's Risk row: the legs, file legs by base name,
// then how to remove one.
func riskLines(legs []exfiltrationLeg) []string {
	parts := make([]string, 0, len(legs))
	for _, l := range legs {
		items := l.Items
		if l.Kind == riskToolFiles || l.Kind == riskCredentials {
			items = make([]string, len(l.Items))
			for i, p := range l.Items {
				items[i] = filepath.Base(p)
			}
		}
		parts = append(parts, riskLabels[l.Kind]+" ("+strings.Join(items, ", ")+")")
	}
	return []string{
		"exfiltration: " + strings.Join(parts, " + "),
		`content the agent reads can steer it to send these out; remove a leg: [network] mode = "allowlist", or grant less`,
	}
}
