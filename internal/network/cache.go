package network

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// IPCache stores resolved domain IPs with timestamp
type IPCache struct {
	Domains    map[string][]string `json:"domains"`
	TTLs       map[string]uint32   `json:"ttls,omitempty"`
	LastUpdate time.Time           `json:"last_update"`
}

// CacheManager handles persistent IP cache storage
type CacheManager struct {
	cacheDir string
	// dirErr is why the cache directory cannot be used; every operation
	// returns it.
	dirErr error
}

// NewCacheManager creates a new cache manager
func NewCacheManager(baseDir string) *CacheManager {
	return &CacheManager{
		cacheDir: filepath.Join(baseDir, ".coi", "network-cache"),
	}
}

// defaultCacheManager is the cache manager under the user's home directory, or
// under the per-user runtime directory when it is unknown, as NewManager uses
// it.
func defaultCacheManager() *CacheManager {
	if homeDir, err := os.UserHomeDir(); err == nil {
		return NewCacheManager(homeDir)
	}
	dir, err := userRuntimeDir()
	if err != nil {
		return &CacheManager{dirErr: err}
	}
	return &CacheManager{cacheDir: filepath.Join(dir, "network-cache")}
}

// tmpBaseDir holds the per-user runtime directory without $XDG_RUNTIME_DIR.
var tmpBaseDir = "/tmp"

// currentUID is the uid the runtime directory must belong to.
var currentUID = os.Getuid

// userRuntimeDir returns coi's per-user runtime directory, $XDG_RUNTIME_DIR/coi
// or else /tmp/coi-<uid>, created with mode 0700. It refuses an existing one
// that is not a directory, belongs to another user or is group or world
// writable.
func userRuntimeDir() (string, error) {
	dir := filepath.Join(tmpBaseDir, "coi-"+strconv.Itoa(currentUID()))
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(xdg) {
		dir = filepath.Join(xdg, "coi")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) { //nolint:gosec // G703: $XDG_RUNTIME_DIR or /tmp + fixed suffix, checked below
		return "", fmt.Errorf("failed to create runtime directory: %w", err)
	}
	info, err := os.Lstat(dir) //nolint:gosec // G703: same path as above
	if err != nil {
		return "", fmt.Errorf("failed to check runtime directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("runtime directory %s is not a directory; remove it or set $HOME", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != currentUID() {
		return "", fmt.Errorf("runtime directory %s belongs to uid %d, not to the current user (uid %d); remove it or set $HOME",
			dir, st.Uid, currentUID())
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return "", fmt.Errorf("runtime directory %s is group or world writable (mode %04o); run chmod 700 on it or set $HOME",
			dir, perm)
	}
	return dir, nil
}

// Load reads the IP cache for a container
func (c *CacheManager) Load(containerName string) (*IPCache, error) {
	if c.dirErr != nil {
		return nil, c.dirErr
	}
	cachePath := filepath.Join(c.cacheDir, fmt.Sprintf("%s.json", containerName))

	data, err := os.ReadFile(cachePath)
	if err != nil {
		if os.IsNotExist(err) {
			// Return empty cache if file doesn't exist
			return &IPCache{
				Domains:    make(map[string][]string),
				TTLs:       make(map[string]uint32),
				LastUpdate: time.Time{},
			}, nil
		}
		return nil, fmt.Errorf("failed to read cache file: %w", err)
	}

	var cache IPCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, fmt.Errorf("failed to parse cache file: %w", err)
	}

	// Initialize maps if nil (backwards-compatible with old cache files)
	if cache.Domains == nil {
		cache.Domains = make(map[string][]string)
	}
	if cache.TTLs == nil {
		cache.TTLs = make(map[string]uint32)
	}

	return &cache, nil
}

// Save writes the IP cache for a container
func (c *CacheManager) Save(containerName string, cache *IPCache) error {
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal cache: %w", err)
	}
	return c.writeFile(fmt.Sprintf("%s.json", containerName), data)
}

// writeFile writes data to name in the cache directory (mode 0644), creating
// the directory. Temp file + rename: the refresher rewrites the IP cache while a
// launch of the same container may be reading it, and a monitor reads the host
// ports record while `coi hosts add` rewrites it; a plain WriteFile (truncate,
// then write) lets that reader see a torn file.
func (c *CacheManager) writeFile(name string, data []byte) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	if err := os.MkdirAll(c.cacheDir, 0o755); err != nil {
		return fmt.Errorf("failed to create cache directory: %w", err)
	}
	tmp, err := os.CreateTemp(c.cacheDir, ".cache-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create cache temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to write cache file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to chmod cache file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close cache file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(c.cacheDir, name)); err != nil {
		return fmt.Errorf("failed to write cache file: %w", err)
	}
	return nil
}

// hostPortsFile names a container's runtime host ports record: the
// `coi hosts add --ports` entries, so the monitors in the session's own coi
// process see those runtime permits. ClearRuntimeHostPorts removes it at every
// session setup, with the firewall it describes.
func hostPortsFile(containerName string) string {
	return containerName + ".host-ports.json"
}

// LoadHostPorts reads a container's runtime host ports record (nil when there
// is none).
func (c *CacheManager) LoadHostPorts(containerName string) ([]config.HostEntry, error) {
	if c.dirErr != nil {
		return nil, c.dirErr
	}
	data, err := os.ReadFile(filepath.Join(c.cacheDir, hostPortsFile(containerName)))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read host ports record: %w", err)
	}
	var entries []config.HostEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse host ports record: %w", err)
	}
	return entries, nil
}

// SaveHostPorts writes a container's runtime host ports record.
func (c *CacheManager) SaveHostPorts(containerName string, entries []config.HostEntry) error {
	data, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("failed to marshal host ports record: %w", err)
	}
	return c.writeFile(hostPortsFile(containerName), data)
}

// DeleteHostPorts removes a container's runtime host ports record.
func (c *CacheManager) DeleteHostPorts(containerName string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	if err := os.Remove(filepath.Join(c.cacheDir, hostPortsFile(containerName))); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete host ports record: %w", err)
	}
	return nil
}

// A container's user-hosts state is one of three things, recorded in the
// network cache dir next to the `--ports` record: the managed /etc/hosts
// block may hold entries (dirty marker), is known empty (clean marker), or
// is unknown (neither record — a container created before the records
// existed). The two markers are mutually exclusive; ApplyUserHosts keeps them
// current (writing entries marks dirty, clearing or emptying the block marks
// clean) and container creation records clean (see the init below). A setup
// with no configured entries consults them instead of exec'ing into the
// container: dirty or unknown clears, clean is a no-op. ClearRuntimeHostPorts
// must NOT touch these records: it runs at setup start, before the reconcile
// that reads them.
func hostsDirtyFile(containerName string) string {
	return containerName + ".hosts-dirty"
}

// hostsCleanFile names the clean record (see the state-record note above).
func hostsCleanFile(containerName string) string {
	return containerName + ".hosts-clean"
}

// DeleteHostsState removes the container's user-hosts state records, putting
// the block back to unknown state (see hostsDirtyFile): the next entry-free
// setup clears once and re-records. Callers use it when the container's
// filesystem was replaced from the host side (snapshot restore), so the
// records cannot be trusted.
func (c *CacheManager) DeleteHostsState(containerName string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	for _, f := range []string{hostsDirtyFile(containerName), hostsCleanFile(containerName)} {
		if err := os.Remove(filepath.Join(c.cacheDir, f)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to delete user-hosts state: %w", err)
		}
	}
	return nil
}

// MarkHostsDirty records that the block may hold entries (see hostsDirtyFile).
func (c *CacheManager) MarkHostsDirty(containerName string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	_ = os.Remove(filepath.Join(c.cacheDir, hostsCleanFile(containerName)))
	return c.writeFile(hostsDirtyFile(containerName), []byte("1\n"))
}

// MarkHostsClean records that the block is empty (see hostsDirtyFile).
func (c *CacheManager) MarkHostsClean(containerName string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	_ = os.Remove(filepath.Join(c.cacheDir, hostsDirtyFile(containerName)))
	return c.writeFile(hostsCleanFile(containerName), []byte("1\n"))
}

// HasHostsDirty reports whether the dirty marker exists.
func (c *CacheManager) HasHostsDirty(containerName string) (bool, error) {
	return c.hasStateFile(hostsDirtyFile(containerName))
}

// HasHostsClean reports whether the clean marker exists.
func (c *CacheManager) HasHostsClean(containerName string) (bool, error) {
	return c.hasStateFile(hostsCleanFile(containerName))
}

// hasStateFile reports whether a user-hosts state record exists.
func (c *CacheManager) hasStateFile(name string) (bool, error) {
	if c.dirErr != nil {
		return false, c.dirErr
	}
	if _, err := os.Stat(filepath.Join(c.cacheDir, name)); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("failed to read user-hosts state: %w", err)
	}
	return true, nil
}

// init wires the host-side state records into container creation.
func init() {
	// A fresh container has no user-hosts block: record it clean so its first
	// entry-free setup skips the clear (see hostsDirtyFile). Containers
	// launched from an image that may carry a block are left unknown, so
	// their first setup clears once (see MarkImageWithHosts). Best-effort: a
	// failed write only costs one later clear.
	container.OnContainerCreated = func(containerName, imageAlias string) {
		cache := defaultCacheManager()
		if tainted, err := cache.HasImageWithHosts(imageAlias); err == nil && tainted {
			return
		}
		_ = cache.MarkHostsClean(containerName)
	}
}

// imagesWithHostsFile lists image aliases published while the source
// container's user-hosts block may have held entries (see hostsDirtyFile):
// a container launched from one of those images starts with an unknown block
// state, so the first entry-free setup clears it once.
const imagesWithHostsFile = "images-with-hosts"

// MarkImageWithHosts records that the image published under alias may carry
// a user-hosts block (see imagesWithHostsFile).
func (c *CacheManager) MarkImageWithHosts(alias string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	has, err := c.HasImageWithHosts(alias)
	if err != nil || has {
		return err
	}
	var data []byte
	if b, err := os.ReadFile(filepath.Join(c.cacheDir, imagesWithHostsFile)); err == nil {
		data = b
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to read image list: %w", err)
	}
	data = append(data, alias+"\n"...)
	return c.writeFile(imagesWithHostsFile, data)
}

// HasImageWithHosts reports whether alias is recorded as possibly carrying a
// user-hosts block (see MarkImageWithHosts).
func (c *CacheManager) HasImageWithHosts(alias string) (bool, error) {
	if c.dirErr != nil {
		return false, c.dirErr
	}
	data, err := os.ReadFile(filepath.Join(c.cacheDir, imagesWithHostsFile))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to read image list: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == alias {
			return true, nil
		}
	}
	return false, nil
}

// DeleteImageWithHosts removes alias from the list (see MarkImageWithHosts):
// a publish or build that proves the image clean removes an earlier mark, so
// containers launched from a reused alias keep being recorded clean.
func (c *CacheManager) DeleteImageWithHosts(alias string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	data, err := os.ReadFile(filepath.Join(c.cacheDir, imagesWithHostsFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read image list: %w", err)
	}
	var out []byte
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		if line == alias {
			found = true
			continue
		}
		out = append(out, line+"\n"...)
	}
	if !found {
		return nil
	}
	return c.writeFile(imagesWithHostsFile, out)
}

// Delete removes the cache file for a container
func (c *CacheManager) Delete(containerName string) error {
	if c.dirErr != nil {
		return c.dirErr
	}
	cachePath := filepath.Join(c.cacheDir, fmt.Sprintf("%s.json", containerName))

	if err := os.Remove(cachePath); err != nil {
		if os.IsNotExist(err) {
			return nil // Already deleted
		}
		return fmt.Errorf("failed to delete cache file: %w", err)
	}

	return nil
}
