package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
)

// TrustEnvVar is the environment variable that, when set to a truthy value (1/true/yes), bypasses the
// untrusted-resource gate, project allowed_domains included. Intended for CI/automation where the operator already
// controls the config and prompting is impractical. It is safe because only the
// invoking shell can set it — a cloned repo's config cannot.
const TrustEnvVar = "COI_TRUST_ALL"

// trustStore is the on-disk format: a map from an untrusted config file's
// absolute path to a single fingerprint covering ALL host-affecting resources it
// declares that need approval — its escaping mounts AND its forwarded sockets.
// `coi trust` approves a source for everything it declares; changing any gated
// mount or socket re-arms the prompt.
type trustStore struct {
	Approvals map[string]string `toml:"approvals"`
	// Domains is a separate table: a source's approved allowed_domains
	// fingerprint. It is not part of the mount/socket fingerprint above, so
	// approvals made before it existed stay valid.
	Domains map[string]string `toml:"domains"`
}

// TrustAllViaEnv reports whether the COI_TRUST_ALL opt-out is set.
func TrustAllViaEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(TrustEnvVar))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// TrustStorePath returns the trust store location (~/.coi/trust.toml). The store
// lives in the trusted user scope; inside a container .coi is a read-only mount,
// so an agent cannot forge entries.
func TrustStorePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi", "trust.toml"), nil
}

// readTrustStore reads the whole store; a missing file is an empty store.
func readTrustStore() (trustStore, error) {
	path, err := TrustStorePath()
	if err != nil {
		return trustStore{}, err
	}
	var ts trustStore
	if _, err := toml.DecodeFile(path, &ts); err != nil && !os.IsNotExist(err) {
		return trustStore{}, err
	}
	if ts.Approvals == nil {
		ts.Approvals = map[string]string{}
	}
	if ts.Domains == nil {
		ts.Domains = map[string]string{}
	}
	return ts, nil
}

// writeTrustStore saves both tables.
func writeTrustStore(ts trustStore) error {
	path, err := TrustStorePath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// Write to a temp file in the same dir then rename, so a crash mid-write
	// can't truncate/corrupt the live store (which would silently drop all
	// approvals on the next launch).
	tmp, err := os.CreateTemp(dir, ".trust-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds
	// os.CreateTemp already creates the file 0600 on Unix, which is what we want.
	if err := toml.NewEncoder(tmp).Encode(ts); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func loadTrustStore() (map[string]string, error) {
	ts, err := readTrustStore()
	if err != nil {
		return nil, err
	}
	return ts.Approvals, nil
}

// saveTrustStore saves the mount/socket approvals and keeps the domain table
// as it is on disk.
func saveTrustStore(m map[string]string) error {
	ts, err := readTrustStore()
	if err != nil {
		return err
	}
	ts.Approvals = m
	return writeTrustStore(ts)
}

// isWithinWorkspace reports whether hostPath is the workspace dir or nested in
// it. Both arguments should be absolute.
func isWithinWorkspace(workspace, hostPath string) bool {
	workspace = filepath.Clean(workspace)
	hostPath = filepath.Clean(hostPath)
	if hostPath == workspace {
		return true
	}
	rel, err := filepath.Rel(workspace, hostPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// realPath resolves symlinks in p as far as it can: it resolves the longest
// existing prefix with filepath.EvalSymlinks and re-appends the non-existent
// remainder, following a dangling symlink via Readlink. This makes the
// workspace-escape check robust against an in-workspace symlink that points
// outside — a purely lexical check would miss it, but Incus follows the link at
// mount time. Best-effort and bounded against symlink cycles; falls back to the
// cleaned lexical path if nothing resolves.
func realPath(p string) string {
	if p == "" {
		return ""
	}
	return resolveExistingPrefix(filepath.Clean(p))
}

// realPathRaw is realPath for a path whose ".." must be applied the way the
// kernel applies them: after the symlinks in front of them are followed.
// filepath.Clean removes ".." as text, before any link is read, so it turns
// proj/link/.. (link -> ~/.coi/sessions) into proj while the kernel lands on
// ~/.coi.
func realPathRaw(p string) string {
	if p == "" {
		return ""
	}
	return resolveExistingPrefix(p)
}

// resolveExistingPrefix resolves symlinks in the already-prepared path cur as
// far as it exists and re-appends the remainder as written.
func resolveExistingPrefix(cur string) string {
	var rest []string
	rejoin := func(base string) string {
		full := base
		for i := len(rest) - 1; i >= 0; i-- {
			full = filepath.Join(full, rest[i])
		}
		return full
	}
	for i := 0; i < 256; i++ { // bound: defend against symlink cycles
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return rejoin(resolved)
		}
		// cur doesn't fully resolve. If it is itself a (possibly dangling)
		// symlink, follow its target and retry.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if target, rerr := os.Readlink(cur); rerr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				cur = filepath.Clean(target)
				continue
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur { // reached root without resolving — lexical fallback
			return rejoin(cur)
		}
		rest = append(rest, filepath.Base(cur))
		cur = parent
	}
	return rejoin(cur)
}

// hostEscapesWorkspace reports whether hostPath resolves outside the workspace,
// resolving symlinks on both so an in-workspace symlink to an outside directory
// cannot pass as contained.
func hostEscapesWorkspace(workspace, hostPath string) bool {
	return !isWithinWorkspace(realPath(workspace), realPath(hostPath))
}

// escapingUntrustedMounts returns the untrusted mounts whose host path resolves
// outside the workspace — the gated set.
func escapingUntrustedMounts(mounts []MountEntry, workspace string) []MountEntry {
	var out []MountEntry
	for _, m := range mounts {
		if m.Untrusted && m.HostPath != "" && hostEscapesWorkspace(workspace, m.HostPath) {
			out = append(out, m)
		}
	}
	return out
}

// untrustedSockets returns the untrusted forwarded sockets — the gated set. A
// forwarded host socket exposes a host capability with no "within workspace"
// notion, so ALL untrusted sockets need approval (not just escaping ones).
func untrustedSockets(sockets []SocketEntry) []SocketEntry {
	var out []SocketEntry
	for _, s := range sockets {
		if s.Untrusted && s.HostPath != "" {
			out = append(out, s)
		}
	}
	return out
}

// untrustedCredentials returns the untrusted credential entries, the gated
// set. Like a forwarded socket, a credential entry has no "within workspace"
// notion, so ALL untrusted entries need approval — ad-hoc ones and entries
// expanded from a named catalog bundle alike: a project config chooses which
// tool's bundle to pull, so a bundle reference is gated like any other entry
// a project declares.
func untrustedCredentials(creds []CredentialEntry) []CredentialEntry {
	var out []CredentialEntry
	for _, c := range creds {
		if c.Untrusted && c.HostPath != "" {
			out = append(out, c)
		}
	}
	return out
}

// untrustedPorts returns the untrusted published-port entries — the gated
// set. A host port listener exposes a host capability (and can squat
// well-known localhost ports another host process would connect to), so ALL
// untrusted entries need approval, like forwarded sockets.
func untrustedPorts(ports []PortEntry) []PortEntry {
	var out []PortEntry
	for _, p := range ports {
		if p.Untrusted && p.ContainerPort != 0 {
			out = append(out, p)
		}
	}
	return out
}

// sourceFingerprint returns a stable sha256 over the gated mounts, sockets,
// credential, and published-port entries a single source declares
// (order-independent).
// Adding/removing/changing any gated resource changes the hash and re-arms
// the trust prompt; unrelated config edits do not. Lines are type-prefixed
// and %q-quoted so distinct sets cannot collide via embedded separators. A
// bundle entry is keyed by its bundle name too, so renaming a bundle or
// adding another re-arms approval even when the expanded files would match.
func sourceFingerprint(mounts []MountEntry, sockets []SocketEntry, creds []CredentialEntry, ports []PortEntry, pool int) string {
	lines := make([]string, 0, len(mounts)+len(sockets)+len(creds))
	for _, m := range mounts {
		// Shift is a three-state override (nil=inherit / true / false) and
		// changes the effective writability of an approved mount, so it must
		// re-arm trust like readonly does (#604).
		lines = append(lines, fmt.Sprintf("mount:%q|%q|%t|shift=%s", m.HostPath, m.ContainerPath, m.Readonly, shiftFingerprint(m.Shift)))
	}
	for _, s := range sockets {
		lines = append(lines, fmt.Sprintf("socket:%q|%q|%q", s.HostPath, s.ContainerPath, s.EnvVar))
	}
	for _, c := range creds {
		if c.BundleName != "" {
			lines = append(lines, fmt.Sprintf("credential-bundle:%q|%q|%q|%q", c.BundleName, c.HostPath, c.ContainerPath, c.Mode))
			continue
		}
		lines = append(lines, fmt.Sprintf("credential:%q|%q|%q", c.HostPath, c.ContainerPath, c.Mode))
	}
	for _, p := range ports {
		lines = append(lines, fmt.Sprintf("port:%q|%d|%d|%q", p.Name, p.ContainerPort, p.HostPort, p.Listen))
	}
	if pool > 0 {
		lines = append(lines, fmt.Sprintf("port-pool:%d", pool))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// shiftFingerprint renders a mount's three-state *bool shift override as a
// stable, collision-free token for the trust fingerprint: unset, true, and
// false must all hash differently so any change re-arms the trust prompt.
func shiftFingerprint(shift *bool) string {
	if shift == nil {
		return "unset"
	}
	if *shift {
		return "true"
	}
	return "false"
}

// sameSourceFile reports whether two trust-store keys name one project's
// config file. The project directory is compared as a directory (config.
// SameDir: a symlinked cwd, an alias path, or a bind mount of one project is
// one directory) and the path below its .coi dir as text, so one approval
// covers every spelling of one project's config. A repo that symlinks its
// .coi — or a single config file — into another project is a different
// project: resolving the file itself would let it inherit that project's
// approvals, so the file is never resolved here, only the project directory.
// Paths with no .coi component (not project configs) fall back to resolving.
func sameSourceFile(a, b string) bool {
	if a == b {
		return true
	}
	pa, sa, okA := splitProjectConfig(a)
	pb, sb, okB := splitProjectConfig(b)
	if !okA || !okB {
		return realPath(a) == realPath(b)
	}
	return sa == sb && config.SameDir(pa, pb)
}

// splitProjectConfig splits a config source path into the project directory
// and the path below the project's .coi dir. A profile config lives at
// <project>/.coi/profiles/<name>/config.toml — the only file the loader
// reads from a profile dir — and belongs to the project owning the .coi dir
// even when the profile dir is itself named .coi, so that shape is split
// before the last-.coi rule: there the "project" would become the profiles
// dir, which a repo can replace with a symlink into an approved project.
// The shape is matched only at the end of the path, so a workspace nested
// below a profiles dir stays its own project. ok is false when the path has
// no .coi component (or nothing below it).
func splitProjectConfig(p string) (proj, sub string, ok bool) {
	sep := string(filepath.Separator)
	segs := strings.Split(filepath.Clean(p), sep)
	if i := len(segs) - 4; i >= 1 && segs[i] == ".coi" && segs[i+1] == "profiles" && segs[i+3] == "config.toml" {
		return joinProject(segs[:i], sep), strings.Join(segs[i+1:], sep), true
	}
	for i := len(segs) - 1; i > 0; i-- {
		if segs[i] != ".coi" {
			continue
		}
		sub = strings.Join(segs[i+1:], sep)
		if sub == "" {
			return "", "", false
		}
		return joinProject(segs[:i], sep), sub, true
	}
	return "", "", false
}

// joinProject re-joins split path segments into a project directory, mapping
// the empty prefix of an absolute path to the root.
func joinProject(segs []string, sep string) string {
	if proj := strings.Join(segs, sep); proj != "" {
		return proj
	}
	return sep
}

// putApproval records src's fingerprint, first dropping any entry stored
// under another spelling of the same file: the latest approval is the only
// one that counts, so a stale fingerprint under one spelling cannot outlive a
// newer approval under another.
func putApproval(store map[string]string, src, fp string) {
	for k := range store {
		if k != src && sameSourceFile(k, src) {
			delete(store, k)
		}
	}
	store[src] = fp
}

// storeApproves reports whether store records fp for src or for another
// spelling of the same config file. The exact key answers first: only a
// miss pays for resolving the stored keys.
func storeApproves(store map[string]string, src, fp string) bool {
	if fp == "" {
		return false
	}
	if store[src] == fp {
		return true
	}
	for k, v := range store {
		if v == fp && sameSourceFile(k, src) {
			return true
		}
	}
	return false
}

// trustedSources computes, per source path, whether the source's gated
// mounts, sockets, and credential entries are all approved (combined
// fingerprint matches the store).
func trustedSources(mc *MountConfig, sc *SocketConfig, cc *CredentialConfig, pc *PortConfig, workspace string, store map[string]string) map[string]bool {
	mountsBySrc := map[string][]MountEntry{}
	if mc != nil {
		for _, m := range escapingUntrustedMounts(mc.Mounts, workspace) {
			mountsBySrc[m.SourcePath] = append(mountsBySrc[m.SourcePath], m)
		}
	}
	socketsBySrc := map[string][]SocketEntry{}
	if sc != nil {
		for _, s := range untrustedSockets(sc.Sockets) {
			socketsBySrc[s.SourcePath] = append(socketsBySrc[s.SourcePath], s)
		}
	}
	credsBySrc := map[string][]CredentialEntry{}
	if cc != nil {
		for _, c := range untrustedCredentials(cc.Entries) {
			credsBySrc[c.SourcePath] = append(credsBySrc[c.SourcePath], c)
		}
	}
	portsBySrc := map[string][]PortEntry{}
	poolBySrc := map[string]int{}
	if pc != nil {
		for _, p := range untrustedPorts(pc.Ports) {
			portsBySrc[p.SourcePath] = append(portsBySrc[p.SourcePath], p)
		}
		if pc.Pool > 0 && pc.PoolUntrusted {
			poolBySrc[pc.PoolSourcePath] = pc.Pool
		}
	}
	srcs := map[string]bool{}
	for src := range mountsBySrc {
		srcs[src] = true
	}
	for src := range socketsBySrc {
		srcs[src] = true
	}
	for src := range credsBySrc {
		srcs[src] = true
	}
	for src := range portsBySrc {
		srcs[src] = true
	}
	for src := range poolBySrc {
		srcs[src] = true
	}
	out := map[string]bool{}
	for src := range srcs {
		fp := sourceFingerprint(mountsBySrc[src], socketsBySrc[src], credsBySrc[src], portsBySrc[src], poolBySrc[src])
		out[src] = storeApproves(store, src, fp)
	}
	return out
}

// FilterTrusted removes untrusted mounts that escape the workspace, untrusted
// forwarded sockets, and untrusted credential entries, unless their
// source's combined fingerprint is recorded as trusted (or COI_TRUST_ALL is
// set). Returns filtered configs plus the dropped resources (so the caller
// can warn). Trusted-scope and in-workspace mounts are never gated; a
// credential entry from a trusted scope is never gated, but one from an
// untrusted project config is gated whether it is ad-hoc or a catalog bundle.
func FilterTrusted(mc *MountConfig, sc *SocketConfig, cc *CredentialConfig, pc *PortConfig, workspace string) (*MountConfig, []MountEntry, *SocketConfig, []SocketEntry, *CredentialConfig, []CredentialEntry, *PortConfig, []PortEntry) {
	if TrustAllViaEnv() {
		return mc, nil, sc, nil, cc, nil, pc, nil
	}
	// Cheap exit when there's nothing gated, before loading the store.
	var escMounts []MountEntry
	if mc != nil {
		escMounts = escapingUntrustedMounts(mc.Mounts, workspace)
	}
	var untSockets []SocketEntry
	if sc != nil {
		untSockets = untrustedSockets(sc.Sockets)
	}
	var untCreds []CredentialEntry
	if cc != nil {
		untCreds = untrustedCredentials(cc.Entries)
	}
	var untPorts []PortEntry
	untPool := false
	if pc != nil {
		untPorts = untrustedPorts(pc.Ports)
		untPool = pc.Pool > 0 && pc.PoolUntrusted
	}
	if len(escMounts) == 0 && len(untSockets) == 0 && len(untCreds) == 0 && len(untPorts) == 0 && !untPool {
		return mc, nil, sc, nil, cc, nil, pc, nil
	}

	store, _ := loadTrustStore() // missing/unreadable store → nothing trusted
	trusted := trustedSources(mc, sc, cc, pc, workspace, store)

	keptMC := mc
	var droppedMounts []MountEntry
	if mc != nil {
		keptMC = &MountConfig{Mounts: make([]MountEntry, 0, len(mc.Mounts))}
		for _, m := range mc.Mounts {
			if m.Untrusted && m.HostPath != "" && hostEscapesWorkspace(workspace, m.HostPath) && !trusted[m.SourcePath] {
				droppedMounts = append(droppedMounts, m)
				continue
			}
			keptMC.Mounts = append(keptMC.Mounts, m)
		}
	}

	keptSC := sc
	var droppedSockets []SocketEntry
	if sc != nil {
		keptSC = &SocketConfig{Sockets: make([]SocketEntry, 0, len(sc.Sockets))}
		for _, s := range sc.Sockets {
			if s.Untrusted && s.HostPath != "" && !trusted[s.SourcePath] {
				droppedSockets = append(droppedSockets, s)
				continue
			}
			keptSC.Sockets = append(keptSC.Sockets, s)
		}
	}

	keptCC := cc
	var droppedCreds []CredentialEntry
	if cc != nil {
		keptCC = &CredentialConfig{Entries: make([]CredentialEntry, 0, len(cc.Entries))}
		for _, c := range cc.Entries {
			if c.Untrusted && c.HostPath != "" && !trusted[c.SourcePath] {
				droppedCreds = append(droppedCreds, c)
				continue
			}
			keptCC.Entries = append(keptCC.Entries, c)
		}
	}

	keptPC := pc
	var droppedPorts []PortEntry
	if pc != nil {
		keptPC = &PortConfig{
			Pool:                pc.Pool,
			PoolUntrusted:       pc.PoolUntrusted,
			PoolSourcePath:      pc.PoolSourcePath,
			PoolTrustedFallback: pc.PoolTrustedFallback,
			Ports:               make([]PortEntry, 0, len(pc.Ports)),
		}
		for _, p := range pc.Ports {
			if p.Untrusted && p.ContainerPort != 0 && !trusted[p.SourcePath] {
				droppedPorts = append(droppedPorts, p)
				continue
			}
			keptPC.Ports = append(keptPC.Ports, p)
		}
		if pc.Pool > 0 && pc.PoolUntrusted && !trusted[pc.PoolSourcePath] {
			// Report the dropped pool as a synthetic entry so callers can
			// warn uniformly; ContainerPort 0 marks it as the pool (see
			// DescribeDroppedPort for how it is rendered).
			droppedPorts = append(droppedPorts, PortEntry{
				Name:       fmt.Sprintf("pool of %d ports", pc.Pool),
				SourcePath: pc.PoolSourcePath,
				Untrusted:  true,
			})
			// An untrusted overlay must not disable the user's own pool: fall
			// back to the last trusted value it overwrote (0 if none).
			keptPC.Pool = pc.PoolTrustedFallback
			keptPC.PoolUntrusted = false
			keptPC.PoolSourcePath = ""
		}
	}

	return keptMC, droppedMounts, keptSC, droppedSockets, keptCC, droppedCreds, keptPC, droppedPorts
}

// TrustSources records trust for every source that declares gated mounts,
// sockets, and/or credential entries in mc/sc/cc, pinning the current
// combined fingerprint. Returns the set of source paths that were trusted.
func TrustSources(mc *MountConfig, sc *SocketConfig, cc *CredentialConfig, pc *PortConfig, workspace string) ([]string, error) {
	mountsBySrc := map[string][]MountEntry{}
	if mc != nil {
		for _, m := range escapingUntrustedMounts(mc.Mounts, workspace) {
			mountsBySrc[m.SourcePath] = append(mountsBySrc[m.SourcePath], m)
		}
	}
	socketsBySrc := map[string][]SocketEntry{}
	if sc != nil {
		for _, s := range untrustedSockets(sc.Sockets) {
			socketsBySrc[s.SourcePath] = append(socketsBySrc[s.SourcePath], s)
		}
	}
	credsBySrc := map[string][]CredentialEntry{}
	if cc != nil {
		for _, c := range untrustedCredentials(cc.Entries) {
			credsBySrc[c.SourcePath] = append(credsBySrc[c.SourcePath], c)
		}
	}
	portsBySrc := map[string][]PortEntry{}
	poolBySrc := map[string]int{}
	if pc != nil {
		for _, p := range untrustedPorts(pc.Ports) {
			portsBySrc[p.SourcePath] = append(portsBySrc[p.SourcePath], p)
		}
		if pc.Pool > 0 && pc.PoolUntrusted {
			poolBySrc[pc.PoolSourcePath] = pc.Pool
		}
	}
	srcs := map[string]bool{}
	for src := range mountsBySrc {
		srcs[src] = true
	}
	for src := range socketsBySrc {
		srcs[src] = true
	}
	for src := range credsBySrc {
		srcs[src] = true
	}
	for src := range portsBySrc {
		srcs[src] = true
	}
	for src := range poolBySrc {
		srcs[src] = true
	}
	if len(srcs) == 0 {
		return nil, nil
	}
	store, err := loadTrustStore()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(srcs))
	for src := range srcs {
		putApproval(store, src, sourceFingerprint(mountsBySrc[src], socketsBySrc[src], credsBySrc[src], portsBySrc[src], poolBySrc[src]))
		out = append(out, src)
	}
	sort.Strings(out)
	if err := saveTrustStore(store); err != nil {
		return nil, err
	}
	return out, nil
}

// UntrustSources removes trust entries for the given source paths, the
// mount/socket approval and the allowed_domains approval of each, and for any
// other spelling of the same config file. Returns the number of store entries
// removed.
func UntrustSources(sources []string) (int, error) {
	ts, err := readTrustStore()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range sources {
		for k := range ts.Approvals {
			if sameSourceFile(k, s) {
				delete(ts.Approvals, k)
				n++
			}
		}
		for k := range ts.Domains {
			if sameSourceFile(k, s) {
				delete(ts.Domains, k)
				n++
			}
		}
	}
	if n > 0 {
		if err := writeTrustStore(ts); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// ListTrusted returns the current trust store (source path -> fingerprint).
func ListTrusted() (map[string]string, error) {
	return loadTrustStore()
}

// UntrustedSourcePaths returns the distinct source config paths of untrusted
// mounts, sockets, and credential entries, the keys under which trust
// is recorded. `coi untrust` uses this to revoke by the exact stored key
// (resolved at load) rather than reconstructing it, which would diverge on
// symlinked/alias/non-default paths.
func UntrustedSourcePaths(mc *MountConfig, sc *SocketConfig, cc *CredentialConfig, pc *PortConfig) []string {
	seen := map[string]bool{}
	var out []string
	add := func(src string) {
		if src != "" && !seen[src] {
			seen[src] = true
			out = append(out, src)
		}
	}
	if mc != nil {
		for _, m := range mc.Mounts {
			if m.Untrusted {
				add(m.SourcePath)
			}
		}
	}
	if sc != nil {
		for _, s := range sc.Sockets {
			if s.Untrusted {
				add(s.SourcePath)
			}
		}
	}
	if cc != nil {
		for _, c := range cc.Entries {
			if c.Untrusted {
				add(c.SourcePath)
			}
		}
	}
	if pc != nil {
		for _, p := range pc.Ports {
			if p.Untrusted {
				add(p.SourcePath)
			}
		}
		if pc.PoolUntrusted {
			add(pc.PoolSourcePath)
		}
	}
	sort.Strings(out)
	return out
}

// TrustedForwarding holds the mounts, forwarded sockets, credential entries
// and port publications a launch applies, before or after GateTrusted.
type TrustedForwarding struct {
	Mounts      *MountConfig
	Sockets     *SocketConfig
	Credentials *CredentialConfig
	Ports       *PortConfig
}

// GateTrusted is the trust gate of every launch path: it drops the untrusted
// entries of f (see FilterTrusted), warns about each one through logFn, and
// records the drops, the settings refused from untrusted config and the
// unapproved allowed_domains lists (GateAllowedDomains) in containerName's
// policy audit log. keptMounts says the container is reused:
// its creation-time mount devices stay attached, so dropped mounts get one
// recreate warning and are recorded as applied.
func GateTrusted(f TrustedForwarding, workspace, containerName string, refusals []config.UntrustedRefusal, unapproved []UnapprovedDomains, keptMounts bool, logFn func(string)) TrustedForwarding {
	gatedMC, droppedM, gatedSC, droppedS, gatedCC, droppedC, gatedPC, droppedP := FilterTrusted(f.Mounts, f.Sockets, f.Credentials, f.Ports, workspace)
	if keptMounts && len(droppedM) > 0 {
		logFn(fmt.Sprintf(
			"Warning: %d untrusted mount(s) remain attached from when this container was created; recreate it (coi kill + relaunch) to apply mount-trust changes",
			len(droppedM),
		))
	} else {
		for _, m := range droppedM {
			logFn(fmt.Sprintf(
				"Warning: ignoring untrusted mount from %s: %s -> %s (resolves outside the workspace; run 'coi trust' or set %s=1)",
				m.SourcePath, m.HostPath, m.ContainerPath, TrustEnvVar,
			))
		}
	}
	for _, s := range droppedS {
		logFn(fmt.Sprintf(
			"Warning: ignoring untrusted socket from %s: %s -> %s (run 'coi trust' or set %s=1)",
			s.SourcePath, s.HostPath, s.ContainerPath, TrustEnvVar,
		))
	}
	seenBundle := map[[2]string]bool{}
	for _, c := range droppedC {
		if c.BundleName != "" {
			// A bundle expands to several files: warn once per bundle and
			// source, not once per file.
			key := [2]string{c.SourcePath, c.BundleName}
			if seenBundle[key] {
				continue
			}
			seenBundle[key] = true
			logFn(fmt.Sprintf(
				"Warning: ignoring untrusted credential bundle %q from %s (run 'coi trust' or set %s=1)",
				c.BundleName, c.SourcePath, TrustEnvVar,
			))
			continue
		}
		logFn(fmt.Sprintf(
			"Warning: ignoring untrusted credential entry from %s: %s -> %s (run 'coi trust' or set %s=1)",
			c.SourcePath, c.HostPath, c.ContainerPath, TrustEnvVar,
		))
	}
	for _, p := range droppedP {
		logFn(fmt.Sprintf(
			"Warning: ignoring untrusted %s from %s (a repo declaring host listeners can squat localhost ports; run 'coi trust' or set %s=1)",
			DescribeDroppedPort(p), p.SourcePath, TrustEnvVar,
		))
	}
	decisions := append(UntrustedConfigDecisions(refusals), TrustGateDecisions(droppedM, droppedS, droppedC, droppedP, keptMounts)...)
	decisions = append(decisions, DomainsDecisions(unapproved)...)
	policyaudit.WriteOrWarn(logFn, containerName, decisions...)
	return TrustedForwarding{Mounts: gatedMC, Sockets: gatedSC, Credentials: gatedCC, Ports: gatedPC}
}
