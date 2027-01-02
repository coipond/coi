// Package container wraps the incus CLI: running incus commands, managing
// container lifecycle, files, devices, storage and hardening, and checking
// the installed Incus version.
package container

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/timing"
	"gopkg.in/yaml.v3"
)

// Manager provides a clean interface for Incus container operations
type Manager struct {
	ContainerName string
	// InitConfig holds "key=value" pairs the Launch methods set at init.
	InitConfig []string
	// PreBootArgs holds extra `incus init` flags (PreBootInitArgs) the
	// LaunchWithPolicy and LaunchWithPreStartPolicy methods try at creation.
	// When Incus refuses them, the container is created without them.
	PreBootArgs []string
	// PreBootApplied reports whether the last creation took PreBootArgs. It
	// is set before preStart runs, so preStart sets the same keys separately
	// only when it is false.
	PreBootApplied bool
	// InitSucceeded reports whether the last Launch's `incus init` created the
	// container. It is false when init failed (e.g. the name already existed),
	// so a caller deletes only an instance this call made — never a pre-existing
	// or a concurrently-created one, running or not. An ephemeral launch that
	// recreates its container describes only the last creation.
	InitSucceeded bool
	// PreStartDone reports whether the last Launch's creation cleared its
	// checks and preStart hook: a later failure is then the container's own
	// start, not a refused setup. Like InitSucceeded it describes the LAST
	// creation — an ephemeral recreate resets it.
	PreStartDone bool
	// StartRetry, when set, runs a launched container's start (with its own
	// fallbacks) through it — e.g. an address-pool retry. nil = one start.
	StartRetry func(containerName string, start func(string) error) error
}

// initOptions is what the Launch methods set at init.
func (m *Manager) initOptions() initOptions {
	return initOptions{config: m.InitConfig, preBoot: m.PreBootArgs, preBootApplied: &m.PreBootApplied, initSucceeded: &m.InitSucceeded, preStartDone: &m.PreStartDone, startRetry: m.StartRetry}
}

// ExitError represents a command that ran but exited with non-zero status
type ExitError struct {
	ExitCode int
	Err      error
	Stderr   string // captured stderr from the incus subprocess, if any
}

// Error returns "exit status N", followed by the captured stderr when present.
func (e *ExitError) Error() string {
	if e.Stderr != "" {
		return fmt.Sprintf("exit status %d: %s", e.ExitCode, e.Stderr)
	}
	return fmt.Sprintf("exit status %d", e.ExitCode)
}

// Unwrap returns the underlying error.
func (e *ExitError) Unwrap() error { return e.Err }

// NewManager creates a new container manager
func NewManager(containerName string) *Manager {
	return &Manager{
		ContainerName: containerName,
	}
}

// Launch creates a new container from an image on the given storage pool.
// An empty pool falls back to Incus's default pool. Applies the default
// hardening policy (Docker on); use LaunchWithPolicy to honor config.
func (m *Manager) Launch(image string, ephemeral bool, pool string) error {
	return m.LaunchWithPolicy(image, ephemeral, pool, DefaultHardeningPolicy())
}

// LaunchWithPolicy is Launch with an explicit kernel-surface policy applied
// before first boot, so callers with config in scope (e.g. `coi container
// launch`) can honor [container] docker / [security] reduce_kernel_surface.
func (m *Manager) LaunchWithPolicy(image string, ephemeral bool, pool string, policy HardeningPolicy) error {
	return launchContainer(image, m.ContainerName, pool, ephemeral, nil, policy, m.initOptions())
}

// LaunchWithPreStart launches the container, running preStart after init/config
// but before start (for start-time-only settings like raw.idmap; see #530).
// Applies the default hardening policy; use LaunchWithPreStartPolicy to honor config.
func (m *Manager) LaunchWithPreStart(image string, ephemeral bool, pool string, preStart func() error) error {
	return LaunchContainerWithPreStart(image, m.ContainerName, pool, ephemeral, preStart)
}

// LaunchWithPreStartPolicy is LaunchWithPreStart with an explicit kernel-surface
// policy applied once before first boot (used by the run pipeline so a hardened
// config is honored without a second reconcile pass).
func (m *Manager) LaunchWithPreStartPolicy(image string, ephemeral bool, pool string, preStart func() error, policy HardeningPolicy) error {
	return launchContainer(image, m.ContainerName, pool, ephemeral, preStart, policy, m.initOptions())
}

// Stop stops the container
func (m *Manager) Stop(force bool) error {
	if force {
		return StopContainer(m.ContainerName)
	}
	return incusExecClassified(stopArgs(context.Background(), m.ContainerName, false)...)
}

// Delete deletes the container
func (m *Manager) Delete(force bool) error {
	if force {
		return DeleteContainer(m.ContainerName)
	}
	return incusExecClassified("delete", m.ContainerName)
}

// Running checks if the container is running
func (m *Manager) Running() (bool, error) {
	return ContainerRunning(m.ContainerName)
}

// Stopped checks if the container is stopped or gone (see ContainerStopped)
func (m *Manager) Stopped() (bool, error) {
	return ContainerStopped(m.ContainerName)
}

// StartLogErrors returns the first ERROR lines of the container's last start
// log, at most maxLines (see StartLogErrors).
func (m *Manager) StartLogErrors(maxLines int) []string {
	return StartLogErrors(m.ContainerName, maxLines)
}

// Exists checks if container exists (running or stopped).
func (m *Manager) Exists() (bool, error) {
	_, listed, err := ListedStatus(m.ContainerName)
	return listed, err
}

// Start starts a stopped container
func (m *Manager) Start() error {
	return IncusExec("start", m.ContainerName)
}

// MountDisk adds a disk device to the container
func (m *Manager) MountDisk(name, source, path string, shift, readonly bool) error {
	args := []string{
		"config", "device", "add", m.ContainerName, name, "disk",
		fmt.Sprintf("source=%s", source),
		fmt.Sprintf("path=%s", path),
	}
	if shift {
		args = append(args, "shift=true")
	}
	if readonly {
		args = append(args, "readonly=true")
	}

	return incusExecWithCause(args...)
}

// DiskMount is one disk device for MountDisks.
type DiskMount struct {
	Name, Source, Path string
	Shift, Readonly    bool
}

// maxDevicePatchBytes keeps one MountDisks PATCH body under the kernel's
// per-argument limit (MAX_ARG_STRLEN, 128 KiB): Incus 6.x `query` takes the
// body only as an argument.
const maxDevicePatchBytes = 96 * 1024

// MountDisks adds disk devices with one `incus query -X PATCH` per
// maxDevicePatchBytes of devices instead of one `config device add` each.
// PATCH merges the devices map into the existing devices, but it resets an
// omitted description, so the current one is read first and sent back.
func (m *Manager) MountDisks(mounts []DiskMount) error {
	return m.MountDisksWithConfig(mounts, nil)
}

// MountDisksWithConfig is MountDisks that also sets the config keys, in the
// last PATCH: they are set only together with all devices.
func (m *Manager) MountDisksWithConfig(mounts []DiskMount, config map[string]string) error {
	if len(mounts) == 0 && len(config) == 0 {
		return nil
	}
	instanceURL := fmt.Sprintf("/1.0/instances/%s?project=%s",
		url.PathEscape(m.ContainerName), url.QueryEscape(IncusProject))
	current, err := m.incusQuery("GET", instanceURL, "")
	if err != nil {
		return fmt.Errorf("failed to read instance %s: %w", m.ContainerName, err)
	}
	var inst struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(current), &inst); err != nil {
		return fmt.Errorf("failed to parse instance %s: %w", m.ContainerName, err)
	}

	devices := map[string]map[string]string{}
	size := 0
	flush := func(config map[string]string) error {
		if len(devices) == 0 && len(config) == 0 {
			return nil
		}
		fields := map[string]any{"description": inst.Description, "devices": devices}
		if len(config) > 0 {
			fields["config"] = config
		}
		body, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		if _, err := m.incusQuery("PATCH", instanceURL, string(body)); err != nil {
			return fmt.Errorf("failed to add disk devices: %w", err)
		}
		devices, size = map[string]map[string]string{}, 0
		return nil
	}
	for _, d := range mounts {
		dev := map[string]string{"type": "disk", "source": d.Source, "path": d.Path}
		if d.Shift {
			dev["shift"] = "true"
		}
		if d.Readonly {
			dev["readonly"] = "true"
		}
		entry, err := json.Marshal(map[string]any{d.Name: dev})
		if err != nil {
			return err
		}
		if size+len(entry) > maxDevicePatchBytes {
			if err := flush(nil); err != nil {
				return err
			}
		}
		devices[d.Name] = dev
		size += len(entry)
	}
	return flush(config)
}

// CreatedAt returns when Incus created the container.
func (m *Manager) CreatedAt() (time.Time, error) {
	times, err := m.readContainerTimes()
	return times.CreatedAt, err
}

// LastUsedAt returns when Incus last started the container (its
// last_used_at, set at start, not at stop).
func (m *Manager) LastUsedAt() (time.Time, error) {
	times, err := m.readContainerTimes()
	return times.LastUsedAt, err
}

// containerTimes holds the timestamps Incus keeps for a container.
type containerTimes struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
}

// readContainerTimes reads the container's timestamps from Incus.
func (m *Manager) readContainerTimes() (containerTimes, error) {
	var times containerTimes
	out, err := m.incusQuery("GET", fmt.Sprintf("/1.0/instances/%s?project=%s",
		url.PathEscape(m.ContainerName), url.QueryEscape(IncusProject)), "")
	if err != nil {
		return times, fmt.Errorf("failed to read instance %s: %w", m.ContainerName, err)
	}
	if err := json.Unmarshal([]byte(out), &times); err != nil {
		return times, fmt.Errorf("failed to parse instance %s: %w", m.ContainerName, err)
	}
	return times, nil
}

// incusQuery runs `incus query -X method [--data body] url` and returns stdout.
// `incus query` rejects --project, so the project goes in the URL.
func (m *Manager) incusQuery(method, queryURL, body string) (string, error) {
	args := []string{"-X", method}
	if body != "" {
		args = append(args, "--data", body)
	}
	return incusQuery(append(args, queryURL)...)
}

// incusQuery runs `incus query args...` and returns stdout. It goes through
// execIncusCommand because `incus query` rejects --project. A failed run's
// error holds the stderr in its *ExitError.
func incusQuery(args ...string) (string, error) {
	cmd := execIncusCommand(append([]string{"query"}, args...))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := runIncus(cmd); err != nil {
		return "", ClassifyIncusErr(toExitError(err, strings.TrimSpace(stderr.String())), stderr.String())
	}
	return stdout.String(), nil
}

// AddProxyDevice adds a proxy device to the container for forwarding connections
// (e.g., Unix sockets). The connect string is the host side, listen is the container side.
func (m *Manager) AddProxyDevice(name, connect, listen string, uid, gid int) error {
	args := []string{
		"config", "device", "add", m.ContainerName, name, "proxy",
		fmt.Sprintf("connect=%s", connect),
		fmt.Sprintf("listen=%s", listen),
		"bind=container",
		fmt.Sprintf("uid=%d", uid),
		fmt.Sprintf("gid=%d", gid),
		"mode=0600",
	}
	return IncusExec(args...)
}

// AddHostPortDevice publishes a container TCP port on the host via a proxy
// device: it listens on listenAddr:hostPort in the HOST namespace and
// connects to 127.0.0.1:containerPort inside the container (bind=host), so
// even dev servers bound to container-localhost are reachable. NAT mode is
// deliberately not used — the userspace forkproxy keeps Coi's nft isolation
// rules untouched (#558).
func (m *Manager) AddHostPortDevice(name, listenAddr string, hostPort, containerPort int) error {
	// net.JoinHostPort brackets IPv6 addresses ([::1]:8080) — Incus's proxy
	// address parser requires that form; a bare "tcp:::1:8080" is rejected.
	args := []string{
		"config", "device", "add", m.ContainerName, name, "proxy",
		"listen=tcp:" + net.JoinHostPort(listenAddr, strconv.Itoa(hostPort)),
		fmt.Sprintf("connect=tcp:127.0.0.1:%d", containerPort),
		"bind=host",
	}
	return IncusExec(args...)
}

// RemoveDevice removes a device from the container (silently ignores if not found)
func (m *Manager) RemoveDevice(name string) error {
	return IncusExecQuiet("config", "device", "remove", m.ContainerName, name)
}

// ListDevices returns the names of the container's config devices
// (`incus config device list`), one per line. Works on stopped containers.
func (m *Manager) ListDevices() ([]string, error) {
	out, err := IncusOutput("config", "device", "list", m.ContainerName)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// DeviceConfig returns one of the instance's own devices' config (from the
// instance config cache when fresh) and whether it exists.
func (m *Manager) DeviceConfig(name string) (map[string]string, bool) {
	devices, err := InstanceDevices(m.ContainerName)
	if err != nil {
		return nil, false
	}
	cfg, ok := devices[name]
	return cfg, ok
}

// DiskDevice is the part of a disk device's config coi compares when deciding
// whether an existing device already matches what it would add.
type DiskDevice struct {
	Source, Path    string
	Shift, Readonly bool
	// Pool is set for a storage-pool volume, whose Source names the volume
	// rather than a host path. Empty for host-path disks, coi's own included.
	Pool string
}

// DiskDevices returns the container's own (non-profile) disk devices by name,
// from one `incus config show`. Works on stopped containers.
func (m *Manager) DiskDevices() (map[string]DiskDevice, error) {
	devices, err := InstanceDevices(m.ContainerName)
	if err != nil {
		return nil, err
	}
	return diskDevicesFrom(devices), nil
}

// FreshDiskDevices is DiskDevices without the config cache, which does not see
// what another process changed in the last seconds.
func (m *Manager) FreshDiskDevices() (map[string]DiskDevice, error) {
	invalidateConfigCache()
	return m.DiskDevices()
}

// AppliedState is what an instance actually runs with, profile-inherited
// settings included, for reporting what a session was granted.
type AppliedState struct {
	Disks    map[string]DiskDevice // every disk, the container's own and its profiles'
	EnvNames []string              // environment.* keys, sorted; names only
	Nesting  bool                  // security.nesting, which Docker needs
	// NestingSet is set when security.nesting is set at all (else Nesting
	// is Incus's default, off).
	NestingSet bool
	// KernelSurfaceDenied is set when security.syscalls.deny holds the
	// reduce_kernel_surface denies, which Docker can't run under.
	KernelSurfaceDenied bool
	// RootPool is the storage pool of the root disk ("" if unknown).
	RootPool string
	// Limits are the resource limits in force, by the key coi sets them
	// under: the limits.* instance keys, plus the root disk's limits.read,
	// limits.write, limits.max and size as "root.<key>".
	Limits map[string]string
	// Sockets are the proxy devices that forward a host unix socket into
	// the container, by device name, the container's own and its profiles'.
	Sockets map[string]SocketDevice
}

// SocketDevice is a proxy device forwarding a host unix socket (HostPath) to
// one in the container (ContainerPath).
type SocketDevice struct {
	HostPath, ContainerPath string
}

// LimitKeys are the AppliedState.Limits keys, in reporting order.
var LimitKeys = []string{
	"limits.cpu", "limits.cpu.allowance", "limits.cpu.priority",
	"limits.memory", "limits.memory.enforce", "limits.memory.swap",
	"limits.processes",
	"root.limits.read", "root.limits.write", "root.limits.max", "root.limits.disk.priority", "root.size",
}

// AppliedState reads the instance's expanded config, from one
// `incus config show --expanded` (shared with the other cached reads).
func (m *Manager) AppliedState() (AppliedState, error) {
	ctx := context.Background()
	c, ok := loadInstanceConfig(ctx, m.ContainerName, true)
	if !ok {
		return AppliedState{}, fmt.Errorf("could not read the expanded config of %s", m.ContainerName)
	}
	st := AppliedState{
		Disks:   diskDevicesFrom(c.devices),
		Nesting: isTrue(c.config["security.nesting"]),
		Sockets: socketDevicesFrom(c.devices),
	}
	_, st.NestingSet = c.config["security.nesting"]
	denied := kernelSurfaceDenySyscallSet(c.config["security.syscalls.deny"])
	for _, name := range strings.Fields(KernelSurfaceDenySyscalls) {
		if denied[name] {
			st.KernelSurfaceDenied = true
			break
		}
	}
	st.RootPool = c.devices["root"]["pool"]
	for k := range c.config {
		if name, ok := strings.CutPrefix(k, "environment."); ok && name != "" {
			st.EnvNames = append(st.EnvNames, name)
		}
	}
	sort.Strings(st.EnvNames)
	st.Limits = limitsFrom(c)
	return st, nil
}

// InstanceLimits returns the limits set in the instance's own config (not
// its profiles'), keyed like AppliedState.Limits; unset keys are absent.
// Works on stopped containers.
func (m *Manager) InstanceLimits() (map[string]string, error) {
	c, ok := loadInstanceConfig(context.Background(), m.ContainerName, false)
	if !ok {
		return nil, fmt.Errorf("could not read the config of %s", m.ContainerName)
	}
	return limitsFrom(c), nil
}

// limitsFrom picks the LimitKeys values out of an instance config.
func limitsFrom(c *cachedInstanceConfig) map[string]string {
	out := map[string]string{}
	for _, k := range LimitKeys {
		v := c.config[k]
		if dk, ok := strings.CutPrefix(k, "root."); ok {
			v = c.devices["root"][dk]
		}
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// NestingSetLocally reports whether the instance sets security.nesting in its
// own config (rather than inheriting it from an Incus profile, which a restart
// won't change). ok is false when the config can't be read. A separate read,
// needed only when the applied nesting disagrees with config.
func (m *Manager) NestingSetLocally() (set, ok bool) {
	local, ok := loadInstanceConfig(context.Background(), m.ContainerName, false)
	if !ok {
		return false, false
	}
	_, set = local.config["security.nesting"]
	return set, true
}

// ParseDiskDevices extracts the disk devices from `incus config show` YAML.
func ParseDiskDevices(configYAML string) (map[string]DiskDevice, error) {
	var cfg struct {
		Devices map[string]map[string]string `yaml:"devices"`
	}
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse container config: %w", err)
	}
	return diskDevicesFrom(cfg.Devices), nil
}

// diskDevicesFrom picks the disk devices out of a device config map.
func diskDevicesFrom(devices map[string]map[string]string) map[string]DiskDevice {
	disks := make(map[string]DiskDevice)
	for name, d := range devices {
		if d["type"] != "disk" {
			continue
		}
		disks[name] = DiskDevice{
			Source:   d["source"],
			Path:     d["path"],
			Shift:    isTrue(d["shift"]),
			Readonly: isTrue(d["readonly"]),
			Pool:     d["pool"],
		}
	}
	return disks
}

// socketDevicesFrom picks the proxy devices that listen in the container
// (bind=container) and connect to a host unix socket. With Incus's default
// bind=host the proxy goes the other way, into the container.
func socketDevicesFrom(devices map[string]map[string]string) map[string]SocketDevice {
	sockets := make(map[string]SocketDevice)
	for name, d := range devices {
		if d["type"] != "proxy" || d["bind"] != "container" {
			continue
		}
		host, ok := strings.CutPrefix(d["connect"], "unix:")
		if !ok {
			continue
		}
		listen, ok := strings.CutPrefix(d["listen"], "unix:")
		if !ok {
			continue
		}
		sockets[name] = SocketDevice{HostPath: host, ContainerPath: listen}
	}
	return sockets
}

// isTrue reads an Incus boolean config value.
func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// isFalse reads an Incus boolean config value. An unset one is neither true
// nor false: the key's default applies.
func isFalse(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "no", "off":
		return true
	}
	return false
}

// buildTmpMountUnit returns a systemd tmp.mount unit that mounts /tmp as a
// tmpfs of the given size in bytes. Kept pure so it is unit-testable.
func buildTmpMountUnit(sizeBytes int64) string {
	return fmt.Sprintf(`[Unit]
`+tmpMountDescription+`
DefaultDependencies=no
Conflicts=umount.target
Before=local-fs.target umount.target

[Mount]
What=tmpfs
Where=/tmp
Type=tmpfs
Options=mode=1777,strictatime,nosuid,nodev,size=%d

[Install]
WantedBy=local-fs.target
`, sizeBytes)
}

// SetTmpfsSize mounts /tmp as a tmpfs of the given size (e.g. "2GiB",
// "1024MiB", "512MB", or a raw byte count), inside a RUNNING container.
//
// It uses a systemd tmp.mount unit — a normal in-namespace mount the
// container's own init performs — because Incus silently ignores both a `disk
// source=tmpfs` device and a raw.lxc `lxc.mount.entry` for unprivileged
// containers, leaving /tmp at the default size (#733). The enabled unit mounts
// /tmp now and (for persistent containers) again at every subsequent boot.
func (m *Manager) SetTmpfsSize(size string) error {
	sizeBytes, err := parseSizeBytes(size)
	if err != nil {
		return fmt.Errorf("invalid tmpfs size %q: %w", size, err)
	}
	if sizeBytes <= 0 {
		return fmt.Errorf("invalid tmpfs size %q: must be greater than 0", size)
	}
	if _, err := m.ExecCommand(tmpfsSizeScript(tmpMountUnitPath, sizeBytes), ExecCommandOptions{Capture: true}); err != nil {
		return fmt.Errorf("failed to configure sized /tmp tmpfs: %w", err)
	}
	return nil
}

// RemoveTmpfsSize replaces the tmp.mount unit SetTmpfsSize installed with a
// mask and unmounts its /tmp, inside a RUNNING container. Another tmp.mount is left
// alone. Reports whether coi's unit was there.
func (m *Manager) RemoveTmpfsSize() (bool, error) {
	out, err := m.ExecCommand(tmpfsRemoveScript(tmpMountUnitPath), ExecCommandOptions{Capture: true})
	if err != nil {
		return false, fmt.Errorf("failed to remove sized /tmp tmpfs: %w", err)
	}
	return strings.TrimSpace(out) == "removed", nil
}

// SetTmpCleanup sets the two /tmp cleanup limits of the image inside a
// RUNNING container: maxSize (e.g. "4GiB") for coi-tmp-cleanup.timer and
// maxAge (e.g. "7d") for systemd-tmpfiles-clean.timer. "" is the default, "0"
// turns a limit off. Both files stay on disk, so a persistent container keeps
// the limits across boots.
func (m *Manager) SetTmpCleanup(maxSize, maxAge string) error {
	script, err := tmpCleanupScript(maxSize, maxAge)
	if err != nil {
		return err
	}
	if _, err := m.ExecCommand(script, ExecCommandOptions{Capture: true}); err != nil {
		return fmt.Errorf("failed to configure /tmp cleanup: %w", err)
	}
	return nil
}

// Defaults for an unset [limits.disk] tmp_max_size / tmp_max_age; the image
// build (configure_tmp_cleanup) uses the same values.
const (
	DefaultTmpMaxSize = "4GiB"
	DefaultTmpMaxAge  = "7d"
)

// Files configure_tmp_cleanup reads: the EnvironmentFile of
// coi-tmp-cleanup.service and the tmpfiles.d rule for /tmp.
const (
	tmpCleanupEnvPath  = "/etc/default/coi-tmp-cleanup"
	tmpCleanupConfPath = "/etc/tmpfiles.d/coi-tmp-cleanup.conf"
)

// tmpAgeRegex matches a tmpfiles.d age: a whole number and one unit.
var tmpAgeRegex = regexp.MustCompile(`^[0-9]+(s|m|min|h|d|w)$`)

// tmpCleanupScript writes the cleanup limits for SetTmpCleanup.
func tmpCleanupScript(maxSize, maxAge string) (string, error) {
	if maxSize == "" {
		maxSize = DefaultTmpMaxSize
	}
	if maxAge == "" {
		maxAge = DefaultTmpMaxAge
	}
	sizeBytes, err := parseSizeBytes(maxSize)
	if err != nil || sizeBytes < 0 {
		return "", fmt.Errorf("invalid tmp_max_size %q (examples: \"4GiB\", \"512MiB\", \"0\" for off)", maxSize)
	}
	age := strings.TrimSpace(maxAge)
	switch {
	case age == "0":
		age = "-" // tmpfiles.d: no age, files are never removed
	case !tmpAgeRegex.MatchString(age):
		return "", fmt.Errorf("invalid tmp_max_age %q (examples: \"7d\", \"12h\", \"30min\", \"0\" for off)", maxAge)
	}
	env := fmt.Sprintf("TMP_MAX_BYTES=%d\n", sizeBytes)
	conf := "# Coi: [limits.disk] tmp_max_age\nD /tmp 1777 root root " + age + "\n"
	return "set -e; echo '" + base64.StdEncoding.EncodeToString([]byte(env)) + "' | base64 -d > " + tmpCleanupEnvPath +
		"; echo '" + base64.StdEncoding.EncodeToString([]byte(conf)) + "' | base64 -d > " + tmpCleanupConfPath, nil
}

const tmpMountUnitPath = "/etc/systemd/system/tmp.mount"

// tmpMountDescription marks the unit buildTmpMountUnit writes.
const tmpMountDescription = "Description=coi sized /tmp (tmpfs)"

// tmpfsSizeScript installs the tmp.mount unit at unitPath and mounts it. A
// changed unit is remounted (`reload` of a mount unit remounts it with the new
// options): at boot the enabled old unit already mounted /tmp, and `start` does
// nothing on an active mount. An identical unit (a restarted persistent
// container with an unchanged size) skips `systemctl daemon-reload` (~0.2 s)
// and is only started if it is not active.
func tmpfsSizeScript(unitPath string, sizeBytes int64) string {
	// base64 so the unit's newlines/spaces need no shell quoting.
	b64 := base64.StdEncoding.EncodeToString([]byte(buildTmpMountUnit(sizeBytes)))
	return "set -e; u='" + unitPath + "'; echo '" + b64 + "' | base64 -d > \"$u.coi-new\"; " +
		"if cmp -s \"$u.coi-new\" \"$u\"; then rm -f \"$u.coi-new\"; " +
		"systemctl is-active -q tmp.mount || systemctl start tmp.mount; exit 0; fi; " +
		"mv \"$u.coi-new\" \"$u\"; systemctl daemon-reload; systemctl enable tmp.mount; " +
		"systemctl reload-or-restart tmp.mount"
}

// tmpfsRemoveScript disables coi's unit at unitPath and masks tmp.mount in
// its place, then unmounts /tmp, and prints "removed". It does nothing when
// there is no unit or the unit is not coi's. Masked, not deleted: the image
// masks the RAM-backed tmp.mount Ubuntu 25.10+ enables, and a deleted unit
// would let it mount /tmp at the next boot.
func tmpfsRemoveScript(unitPath string) string {
	return "u='" + unitPath + "'; grep -qx '" + tmpMountDescription + "' \"$u\" 2>/dev/null || exit 0; " +
		"set -e; systemctl disable tmp.mount; ln -sf /dev/null \"$u\"; systemctl daemon-reload; " +
		"systemctl stop tmp.mount || umount -l /tmp; echo removed"
}

// parseSizeBytes parses a size string into bytes. It accepts IEC suffixes
// (KiB/MiB/GiB/TiB, 1024-based), SI suffixes (KB/MB/GB/TB, 1000-based), bare
// binary suffixes (K/M/G/T, 1024-based), an optional trailing B, and a plain
// integer (bytes). Case-insensitive; whitespace around the value is ignored.
func parseSizeBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	lower := strings.ToLower(s)
	// Longest suffixes first so "MiB" wins over "B"/"M".
	units := []struct {
		suffix string
		mul    float64
	}{
		{"kib", 1 << 10},
		{"mib", 1 << 20},
		{"gib", 1 << 30},
		{"tib", 1 << 40},
		{"kb", 1e3},
		{"mb", 1e6},
		{"gb", 1e9},
		{"tb", 1e12},
		{"k", 1 << 10},
		{"m", 1 << 20},
		{"g", 1 << 30},
		{"t", 1 << 40},
		{"b", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(lower, u.suffix) {
			num := strings.TrimSpace(lower[:len(lower)-len(u.suffix)])
			f, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return 0, fmt.Errorf("bad numeric value in %q", s)
			}
			return int64(f * u.mul), nil
		}
	}
	n, err := strconv.ParseInt(lower, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unrecognized size %q", s)
	}
	return n, nil
}

// GetWorkspacePath returns the container path where the "workspace" device is mounted.
// Returns "/workspace" as fallback if the workspace device is not found or cannot be read.
func (m *Manager) GetWorkspacePath() string {
	if p := m.workspaceDeviceField("path"); p != "" {
		return p
	}
	return "/workspace" // fallback
}

// GetWorkspaceSource returns the HOST source path of the persisted workspace
// disk device, or "" when it cannot be determined. A reused container's
// devices persist from creation, so this is how the reuse path detects that
// the current workspace lives somewhere else — the normal situation for a
// named session ([container] session_name) launched from a new location.
func (m *Manager) GetWorkspaceSource() string {
	return m.workspaceDeviceField("source")
}

// workspaceDeviceField reads one field of the workspace device via
// `incus config device get` — the value comes back raw (no YAML rendering to
// mis-parse when a path would need quoting). Returns "" when the device or
// field is absent.
func (m *Manager) workspaceDeviceField(field string) string {
	v, err := IncusOutput("config", "device", "get", m.ContainerName, "workspace", field)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// Exec executes a command in the container (no output capture)
func (m *Manager) Exec(args ...string) error {
	cmdArgs := append([]string{"exec", m.ContainerName, "--"}, args...)
	return IncusExec(cmdArgs...)
}

// appendExecOpts appends the working-directory and user/group flags shared by
// the exec builders, in that order. It deliberately does NOT add
// --force-interactive (caller-specific, must precede these), the env
// (execEnv) or the trailing "--"/command, so callers keep control of those.
func appendExecOpts(args []string, opts ExecCommandOptions) []string {
	// Add working directory
	if opts.Cwd != "" {
		args = append(args, "--cwd", opts.Cwd)
	}

	// Add user/group
	if opts.User != nil {
		args = append(args, "--user", fmt.Sprintf("%d", *opts.User))
		group := opts.User // default to same as user
		if opts.Group != nil {
			group = opts.Group
		}
		args = append(args, "--group", fmt.Sprintf("%d", *group))
	}

	return args
}

// ExecArgs executes command arguments in the container with options
func (m *Manager) ExecArgs(commandArgs []string, opts ExecCommandOptions) error {
	args := []string{"exec", m.ContainerName}

	// Add force-interactive flag for interactive sessions (required for tmux attach)
	if opts.Interactive {
		args = append(args, "--force-interactive")
	}

	args = appendExecOpts(args, opts)

	envArgs, envIn, err := m.execEnv(opts, !opts.Interactive)
	if err != nil {
		return err
	}
	args = append(args, "--")
	args = append(args, envArgs...)
	args = append(args, commandArgs...)

	// Support interactive mode
	if opts.Interactive {
		return IncusExecInteractive(args...)
	}

	return incusExecInput(context.Background(), envIn, args...)
}

// ExecArgsStreamed is the non-interactive ExecArgs that reports whether the
// command wrote anything to stderr while its output streamed to the
// terminal. The CLI uses the flag to tell an Incus failure (the incus client
// prints its error on stderr) from the command's own exit 1 without asking
// Incus again; the stderr itself is not kept, because the command's output
// has no size bound. On a [exec] timeout the error matches ErrExecTimedOut.
func (m *Manager) ExecArgsStreamed(commandArgs []string, opts ExecCommandOptions) (bool, error) {
	args := []string{"exec", m.ContainerName}
	args = appendExecOpts(args, opts)
	envArgs, envIn, err := m.execEnv(opts, true)
	if err != nil {
		return false, err
	}
	args = append(args, "--")
	args = append(args, envArgs...)
	if opts.Timeout > 0 {
		args = append(args, timeoutWords(opts.Timeout)...)
	}
	args = append(args, commandArgs...)
	if opts.Timeout == 0 {
		return runIncusStreamingSeen(envIn, args...)
	}

	var seen seenWriter
	timedOut, err := runExecLimited(envIn, os.Stderr, io.MultiWriter(os.Stderr, &seen), opts.Timeout, args...)
	if timedOut {
		err = SentinelError(ErrExecTimedOut, "command timed out after "+opts.Timeout.String())
	}
	return bool(seen), err
}

// ExecArgsCapture executes a command with raw arguments and captures output (no bash -c wrapping, preserves whitespace)
func (m *Manager) ExecArgsCapture(commandArgs []string, opts ExecCommandOptions) (string, error) {
	output, _, err := m.ExecArgsCaptureStreams(commandArgs, opts)
	return output, err
}

// ExecArgsCaptureStreams is ExecArgsCapture that also returns the command's
// stderr, not trimmed, on success and on failure.
func (m *Manager) ExecArgsCaptureStreams(commandArgs []string, opts ExecCommandOptions) (string, string, error) {
	capture, err := m.ExecArgsCaptureResult(commandArgs, opts)
	return capture.Stdout, capture.Stderr, err
}

// ExecArgsCaptureResult runs the command and returns its captured streams
// with the byte totals [exec] max_output counts: without a limit the totals
// are the lengths of the kept text. On a [exec] timeout the error matches
// ErrExecTimedOut and the output produced before the stop is kept.
func (m *Manager) ExecArgsCaptureResult(commandArgs []string, opts ExecCommandOptions) (ExecCapture, error) {
	envArgs, envIn, err := envFromStdin(opts.Env)
	if err != nil {
		return ExecCapture{}, err
	}
	args := appendExecOpts([]string{"exec", m.ContainerName}, opts)
	args = append(args, "--")
	args = append(args, envArgs...)
	if opts.Timeout > 0 {
		args = append(args, timeoutWords(opts.Timeout)...)
	}
	args = append(args, commandArgs...)

	if opts.Timeout == 0 && opts.MaxOutput == 0 {
		stdout, stderr, err := incusOutputStreamsInput(context.Background(), envIn, args...)
		return ExecCapture{
			Stdout:      stdout,
			Stderr:      stderr,
			StdoutTotal: int64(len(stdout)),
			StderrTotal: int64(len(stderr)),
		}, err
	}

	var stdout, stderr headTail
	stdout.max = opts.MaxOutput
	stderr.max = opts.MaxOutput
	timedOut, err := runExecLimited(envIn, &stdout, &stderr, opts.Timeout, args...)
	capture := ExecCapture{
		Stdout:      stdout.String(),
		Stderr:      stderr.String(),
		StdoutTotal: stdout.Total,
		StderrTotal: stderr.Total,
	}
	if timedOut {
		return capture, SentinelError(ErrExecTimedOut, "command timed out after "+opts.Timeout.String())
	}
	if err != nil {
		return capture, toExitError(err, strings.TrimSpace(stderr.String()))
	}
	return capture, nil
}

// ExecCommandOptions holds options for executing commands
type ExecCommandOptions struct {
	User        *int
	Group       *int
	Cwd         string
	Env         map[string]string
	Capture     bool
	Interactive bool // Attach stdin/stdout/stderr for interactive sessions
	// Stdin is the command's input; used only with Capture.
	Stdin io.Reader
	// Timeout bounds the command's run; on expiry the command is stopped and
	// the error matches ErrExecTimedOut. ExecArgs ignores it: killing an
	// attached exec would leave the caller's terminal in raw mode. 0 = no limit.
	Timeout time.Duration
	// MaxOutput caps the bytes kept per captured stream, head and tail
	// preserved; used only on the capture paths. 0 = keep everything.
	MaxOutput int
}

// execEnv returns the argv words that set opts.Env for the command, and the
// exec's stdin when it carries the env. stdinFree says the command reads no
// stdin, so the env goes on stdin; otherwise it is staged in a file first.
func (m *Manager) execEnv(opts ExecCommandOptions, stdinFree bool) ([]string, io.Reader, error) {
	if stdinFree {
		return envFromStdin(opts.Env)
	}
	envArgs, err := StageExecEnv(context.Background(), m.ContainerName, opts.User, opts.Group, opts.Env)
	return envArgs, nil, err
}

// ExecCommand executes a bash command in the container with user context
func (m *Manager) ExecCommand(command string, opts ExecCommandOptions) (string, error) {
	return m.execBash([]string{"bash", "-c", command}, opts)
}

// ExecScript runs script in the container as a bash script read from stdin
// (`bash -s`), captured like ExecCommand with Capture. The script is never an
// argv element, so Linux's per-argument limit (MAX_ARG_STRLEN, 128 KiB) does
// not apply to it. opts.Stdin must be unset: stdin carries the script.
func (m *Manager) ExecScript(script string, opts ExecCommandOptions) (string, error) {
	if opts.Stdin != nil {
		return "", fmt.Errorf("ExecScript: opts.Stdin must be nil, stdin carries the script")
	}
	if opts.Interactive {
		return "", fmt.Errorf("ExecScript: Interactive is not supported, stdin carries the script")
	}
	opts.Capture = true
	opts.Stdin = strings.NewReader(script)
	return m.execBash([]string{"bash", "-s"}, opts)
}

// execBash runs bashArgv (bash plus its arguments) in the container with
// opts' user, group, cwd, env and I/O.
func (m *Manager) execBash(bashArgv []string, opts ExecCommandOptions) (string, error) {
	args := []string{"exec", m.ContainerName}

	// Add force-interactive flag for interactive sessions (required for tmux attach)
	if opts.Interactive {
		args = append(args, "--force-interactive")
	}

	args = appendExecOpts(args, opts)

	stdinFree := !opts.Interactive && (!opts.Capture || opts.Stdin == nil)
	envArgs, envIn, err := m.execEnv(opts, stdinFree)
	if err != nil {
		return "", err
	}

	// Add command
	args = append(args, "--")
	args = append(args, envArgs...)
	args = append(args, bashArgv...)

	if opts.Capture {
		if opts.Stdin != nil {
			envIn = opts.Stdin
		}
		if envIn != nil {
			return incusOutputInput(context.Background(), envIn, args...)
		}
		return IncusOutput(args...)
	}

	if opts.Interactive {
		return "", IncusExecInteractive(args...)
	}

	return "", incusExecInput(context.Background(), envIn, args...)
}

// PushFile pushes a file into the container. The pushed file keeps the
// source's UID, GID and mode: Incus 7.5+ makes it root-owned and applies the
// umask unless they are passed explicitly.
func (m *Manager) PushFile(source, destination string) error {
	// Ensure destination starts with /
	if !strings.HasPrefix(destination, "/") {
		destination = "/" + destination
	}
	dest := m.ContainerName + destination
	info, err := os.Stat(source)
	if err != nil {
		return IncusFilePush(source, dest)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return IncusFilePush(source, dest)
	}
	return IncusFilePushWithOwner(source, dest, int(st.Uid), int(st.Gid), fmt.Sprintf("%04o", info.Mode().Perm()))
}

// PullDirectory pulls a directory from the container recursively
func (m *Manager) PullDirectory(containerPath, localPath string) error {
	if !strings.HasPrefix(containerPath, "/") {
		containerPath = "/" + containerPath
	}

	// Fail fast, before anything is transferred. This function used to clear
	// the way for the final rename with os.RemoveAll(localPath),
	// which recursively deleted whole host trees when a caller passed
	// an existing directory such as "../" as the destination.
	// Refusing an existing destination keeps every deletion
	// explicit and owned by the caller.
	if _, err := os.Lstat(localPath); err == nil {
		return fmt.Errorf("destination %q already exists; remove it or choose another name", localPath)
	} else if !os.IsNotExist(err) {
		return err
	}

	// Incus creates a subdirectory when pulling, so we pull to a temp location
	// then move the contents to the desired location
	tempDir, err := os.MkdirTemp("", "coi-pull-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	// Pull to temp directory (creates tempDir/dirname/). Capture stderr into
	// the returned error — otherwise a missing source path surfaces as a
	// bare "exit status 1" and callers like session.saveSessionData cannot
	// tell "no config yet" apart from a real failure, turning benign
	// first-run cleanups into "Warning: Failed to save session data" noise.
	source := m.ContainerName + containerPath
	cmdArgs := buildIncusCommand("file", "pull", "-r", source, tempDir)
	cmd := execIncusCommand(cmdArgs)
	var stderr bytes.Buffer
	cmd.Stdout = nil
	cmd.Stderr = &stderr
	if err := runIncus(cmd); err != nil {
		stderrMsg := strings.TrimSpace(stderr.String())
		if stderrMsg == "" {
			return classifyKeepText(err, "")
		}
		return classifyKeepText(fmt.Errorf("%s: %w", stderrMsg, err), stderrMsg)
	}

	// Find the pulled directory (it will be the only item in tempDir)
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("no files pulled")
	}

	// Move the pulled directory to the desired location
	pulledDir := filepath.Join(tempDir, entries[0].Name())

	// The pulled tree is container-controlled (untrusted). Drop every symlink and
	// special file (FIFO/socket/device) BEFORE materializing it on the host —
	// otherwise a container-planted symlink such as
	// `x -> /home/user/.ssh/authorized_keys` would be recreated on the host, a
	// symlink-extraction (Zip-Slip-class) host-tampering vector that per-link
	// target checks cannot fully close (chained symlinks defeat them). Best-effort
	// and done here so it covers both the os.Rename path and the copyDirRecursive
	// cross-device fallback.
	sanitizePulledTree(pulledDir)

	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return err
	}

	// Move the pulled directory to the final location, falling back to a copy
	// when it's on a different filesystem (cross-device rename).
	return renameOrCopy(pulledDir, localPath, copyDirRecursive)
}

// ErrRemoteIsDirectory is returned by PullFile when the remote source is a
// directory, which requires a recursive pull. Callers can errors.Is against it
// (rather than sniffing error text) to suggest the -r flag.
var ErrRemoteIsDirectory = errors.New("remote path is a directory; use a recursive pull")

// PullFile pulls a single file from the container to the host.
// The destination's parent is created if missing.
// If localPath is an existing file, it is replaced atomically.
// If localPath is an existing directory, nothing happens and an error is returned.
// Content is staged in a temp directory first, so a failed transfer cannot leave a truncated file behind.
func (m *Manager) PullFile(containerPath, localPath string) error {
	if !strings.HasPrefix(containerPath, "/") {
		containerPath = "/" + containerPath
	}

	if fi, err := os.Lstat(localPath); err == nil && fi.IsDir() {
		return fmt.Errorf("destination %q is an existing directory; remove it or choose another name", localPath)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}

	// Create staging dir
	tempDir, err := os.MkdirTemp("", "coi-pull-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	// Pull into the staging dir
	// -P stages a symlink source as the link itself, so the regular-file
	// check below refuses it on every client.
	source := m.ContainerName + containerPath
	pullArgs := []string{"file", "pull"}
	if pullNoDereferenceSupported() {
		pullArgs = append(pullArgs, "-P")
	}
	cmdArgs := buildIncusCommand(append(pullArgs, source, tempDir)...)
	cmd := execIncusCommand(cmdArgs)
	var stderr bytes.Buffer
	cmd.Stdout = nil
	cmd.Stderr = &stderr
	if err := runIncus(cmd); err != nil {
		stderrMsg := strings.TrimSpace(stderr.String())
		joined := err
		if stderrMsg != "" {
			joined = fmt.Errorf("%s: %w", stderrMsg, err)
		}
		// Classify before the directory sniff below: an unavailable-daemon
		// text can name a directory (a socket path) and would otherwise read
		// as "use -r".
		if classified := classifyKeepText(joined, stderrMsg); classified != joined {
			return classified
		}
		// incus reports a non-recursive pull of a directory via stderr; surface it as
		// a typed error so the CLI can suggest -r without sniffing text itself.
		if strings.Contains(stderrMsg, "directory") || strings.Contains(stderrMsg, "recursive") {
			return fmt.Errorf("%s: %w", stderrMsg, ErrRemoteIsDirectory)
		}
		return joined
	}

	// Take whatever incus staged rather than assuming its basename: a single-file
	// pull writes exactly one entry into the (empty) staging dir.
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		return err
	}
	if len(entries) != 1 {
		return fmt.Errorf("expected exactly one entry in staging directory, got %d", len(entries))
	}
	staged := filepath.Join(tempDir, entries[0].Name())
	fi, err := os.Lstat(staged)
	if err != nil {
		return fmt.Errorf("pulled file missing from staging directory: %w", err)
	}
	if fi.IsDir() {
		return fmt.Errorf("refusing to pull %s: %w", containerPath, ErrRemoteIsDirectory)
	}
	// Container content is untrusted so only materialize regular files on the host
	// (drop symlinks/special files, same policy as sanitizePulledTree for trees).
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to pull %s: not a regular file", containerPath)
	}

	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return err
	}

	// Replace the destination atomically, falling back to a copy when staged and
	// localPath are on different filesystems (cross-device rename).
	return renameOrCopy(staged, localPath, copyFile)
}

// renameOrCopy moves src to dst with os.Rename, falling back — only on a
// cross-device (EXDEV) rename — to copying (via copyFn) into a temp dir on dst's
// filesystem and then atomically renaming into place, so dst is still replaced
// atomically. copyFn is copyFile for a single file or copyDirRecursive for a
// tree.
func renameOrCopy(src, dst string, copyFn func(src, dst string) error) error {
	if err := os.Rename(src, dst); err != nil {
		if !isCrossDeviceError(err) {
			return err
		}
		// Create a temporary directory on the same filesystem as dst.
		tempDestDir, err := os.MkdirTemp(filepath.Dir(dst), "coi-pull-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tempDestDir)

		// Copy into a temp target, then atomically rename to the final location.
		tempTarget := filepath.Join(tempDestDir, filepath.Base(dst))
		if err := copyFn(src, tempTarget); err != nil {
			return err
		}
		return os.Rename(tempTarget, dst)
	}
	return nil
}

// isCrossDeviceError checks if the error is a cross-device link error (EXDEV)
func isCrossDeviceError(err error) bool {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		if errno, ok := linkErr.Err.(syscall.Errno); ok {
			return errno == syscall.EXDEV
		}
	}
	return false
}

// copyDirRecursive copies a directory recursively from src to dst
func copyDirRecursive(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(dst, srcInfo.Mode()); err != nil {
		return err
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())

		// Handle symlinks
		if entry.Type()&os.ModeSymlink != 0 {
			if err := copySymlink(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}

		if entry.IsDir() {
			if err := copyDirRecursive(srcPath, dstPath); err != nil {
				return err
			}
		} else {
			if err := copyFile(srcPath, dstPath); err != nil {
				return err
			}
		}
	}

	return nil
}

// sanitizePulledTree drops every entry under root that is not a regular file or
// a directory — i.e. symlinks, FIFOs, sockets, and device nodes.
//
// Content pulled from a container is untrusted. Recreating a container symlink
// on the host is a symlink-extraction (Zip-Slip-class) host-tampering vector,
// and per-link target validation is defeatable by chained symlinks (a symlink to
// the parent plus a link traversing through it both pass a lexical "within root"
// check yet escape at runtime). Dropping ALL symlinks — and special files, which
// can hang or confuse the host-side copy — removes the whole class. Only regular
// files and directories, which cannot point outside the tree, are kept.
//
// Best-effort: walk and remove errors are logged, never fatal, so a transient
// cleanup error cannot turn an otherwise-fine session-state save into a hard
// failure. Removal happens after the walk (no fs mutation inside the WalkDir
// callback; gosec G122).
func sanitizePulledTree(root string) {
	var toRemove []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: skipping unwalkable pulled entry %s: %v\n", path, walkErr)
			return nil
		}
		if d.IsDir() || d.Type().IsRegular() {
			return nil
		}
		// symlink / FIFO / socket / device / other irregular type — drop it.
		fmt.Fprintf(os.Stderr, "Warning: dropping non-regular entry from pulled content: %s\n", path)
		toRemove = append(toRemove, path)
		return nil
	})

	for _, p := range toRemove {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: failed to remove pulled entry %s: %v\n", p, err)
		}
	}
}

// copySymlink copies a symbolic link from src to dst. Untrusted (container)
// trees are passed through sanitizePulledTree first, which strips all symlinks,
// so this is reached only for trusted/internal copies.
func copySymlink(src, dst string) error {
	link, err := os.Readlink(src)
	if err != nil {
		return err
	}
	return os.Symlink(link, dst)
}

// copyFile copies a single file from src to dst
func copyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return err
	}

	dstFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, srcInfo.Mode()) //nolint:gosec // G703: dst is a validated internal path passed by the caller, not user-supplied
	if err != nil {
		return err
	}

	if _, err = io.Copy(dstFile, srcFile); err != nil {
		// Best-effort close; prefer the copy error if both occur.
		_ = dstFile.Close()
		return err
	}

	// Propagate any error that occurs while flushing/closing the writable file.
	return dstFile.Close()
}

// PushDirectory pushes a directory to the container recursively, so that
// containerPath is the pushed directory itself (not a directory inside it).
// Every entry keeps its source UID, GID and mode: an Incus 7.5+ client (or an
// LTS one with the backport, such as 7.0.2) makes them root-owned and applies
// the umask unless the push passes --archive.
func (m *Manager) PushDirectory(localPath, containerPath string) error {
	// Check if source directory exists
	if info, err := os.Stat(localPath); err != nil || !info.IsDir() {
		return nil // Skip if not a directory (intentional nilerr)
	}
	// Incus names the pushed directory after the local one, so an absolute
	// path is needed for "." or a trailing slash to carry the real name.
	if abs, err := filepath.Abs(localPath); err == nil {
		localPath = abs
	}

	// Incus creates <dest>/<local name>, so push to the parent, e.g. /local/dir
	// to container:/remote/ creates /remote/dir. When the target has another
	// name, push from a stage on the host under that name: exec (mktemp/mv
	// in the container) would fail on a stopped container.
	args := []string{"file", "push", "-r"}
	if pushArchiveSupported() {
		args = append(args, "--archive")
	}
	target := path.Clean("/" + containerPath)
	if target == "/" {
		return incusExecClassified(append(args, localPath, m.ContainerName+"/")...)
	}
	parent, name := path.Dir(target), path.Base(target)
	if !strings.HasSuffix(parent, "/") {
		parent += "/"
	}
	src := localPath
	if name != filepath.Base(localPath) {
		stage, err := os.MkdirTemp("", "coi-push-*")
		if err != nil {
			return err
		}
		defer removeStage(stage)
		src = filepath.Join(stage, name)
		// -H pushes the tree a link points to under the link's name, so
		// each entry keeps its owner: a copy staged by a non-root coi is
		// owned by it. The client refuses FIFOs, sockets and devices, which
		// the copy skips.
		if pushFollowSupported() && !hasUnpushable(localPath) {
			if err := stagePushLink(localPath, src); err != nil {
				return fmt.Errorf("failed to stage %s for the push: %w", localPath, err)
			}
			args = append(args, "-H")
		} else if err := stagePushTree(localPath, src); err != nil {
			return fmt.Errorf("failed to stage %s for the push: %w", localPath, err)
		}
	}
	return incusExecClassified(append(args, src, m.ContainerName+parent)...)
}

// PathKind is what a container path is, as reported by Manager.PathKind.
type PathKind string

// Possible PathKind values.
const (
	PathDir   PathKind = "dir"   // a directory
	PathOther PathKind = "other" // any other entry; a symlink counts as the link itself
	PathNone  PathKind = "none"  // nothing at that path
)

// PathKind reports what a path is in the container. It uses the
// instance files API, not exec, so it also works on a stopped container.
func (m *Manager) PathKind(p string) (PathKind, error) {
	// `incus query` rejects --project, so the project goes in the URL.
	query := fmt.Sprintf("/1.0/instances/%s/files?path=%s&project=%s",
		url.PathEscape(m.ContainerName), url.QueryEscape(p), url.QueryEscape(IncusProject))
	out, err := incusQuery(query)
	if err != nil {
		if errors.Is(err, ErrContainerNotFound) || errors.Is(err, ErrIncusUnavailable) {
			return "", err
		}
		var exitErr *ExitError
		if errors.As(err, &exitErr) && strings.Contains(strings.ToLower(exitErr.Stderr), "not found") {
			return PathNone, nil
		}
		return "", err
	}
	// A directory answers with its entry names as JSON; a file or symlink
	// answers with its raw content.
	var entries []string
	if json.Unmarshal([]byte(out), &entries) == nil {
		return PathDir, nil
	}
	return PathOther, nil
}

// Chown changes ownership of a path in the container
func (m *Manager) Chown(path string, uid, gid int) error {
	return m.ExecArgs([]string{"chown", "-R", fmt.Sprintf("%d:%d", uid, gid), path}, ExecCommandOptions{})
}

// DirExists checks if a directory exists in the container
func (m *Manager) DirExists(path string) (bool, error) {
	err := m.ExecArgs([]string{"test", "-d", path}, ExecCommandOptions{})
	return err == nil, nil
}

// FileExists checks if a file exists in the container
func (m *Manager) FileExists(path string) (bool, error) {
	err := m.ExecArgs([]string{"test", "-f", path}, ExecCommandOptions{})
	return err == nil, nil
}

// Available checks if Incus is available on this system
func Available() bool {
	// Check if incus binary exists
	if _, err := exec.LookPath("incus"); err != nil {
		return false
	}

	cmd := exec.Command("incus", "--project", IncusProject, "info")
	cmd.Stdout = nil
	cmd.Stderr = nil
	return runIncus(cmd) == nil
}

// The group-activation hints name newgrp first: it also works in a
// hand-made Lima or Colima VM, where a new login session does not activate
// the group (the SSH connection is reused).
const (
	incusGroupNotActiveMsg = "you have been added to the incus-admin group but your current session does not have it active yet\n" +
		"Run newgrp incus-admin, or log out and back in"
	incusGroupNotMemberMsg = "incus is not available — please add your user to the incus-admin group:\n" +
		"  sudo usermod -aG incus-admin $USER\n" +
		"Then run newgrp incus-admin, or log out and back in"
)

// The daemon hint enables and starts in one command: a unit that was only
// started is down again after the next reboot. The installer says the same.
const incusDaemonNotRunningMsg = "incus is not available — please check that the Incus daemon is running (sudo systemctl enable --now incus)"

// IncusNotAvailableError returns a descriptive error explaining why Incus is not
// accessible. It distinguishes the following cases so the user knows exactly
// what to do:
//  1. Incus binary is not installed.
//  2. incus-admin group does not exist (Incus not properly installed).
//  3. User is in the incus-admin group in /etc/group but the current session
//     was started before the group was added — a re-login is needed.
//  4. User is not in the incus-admin group at all.
//  5. Group is active in the session but the Incus daemon is not running.
//
// Every case matches ErrIncusUnavailable, so the CLI exits 3.
func IncusNotAvailableError() error {
	if _, err := exec.LookPath("incus"); err != nil {
		return incusUnavailable("incus is not installed — please install Incus first")
	}

	currentUser, err := user.Current()
	if err != nil {
		return incusUnavailable("incus is not available — please ensure you are in the incus-admin group")
	}

	incusGroup, err := user.LookupGroup("incus-admin")
	if err != nil {
		// Group doesn't exist — Incus not installed properly or daemon not running.
		return incusUnavailable("incus is not available — the incus-admin group does not exist; please install Incus")
	}

	// Use os.Getgroups() (getgroups(2)) to get the actual supplementary GIDs
	// of the current process — not the group database. This is what determines
	// whether the running session can actually use incus.
	incusGID, _ := strconv.Atoi(incusGroup.Gid)
	activeGIDs, err := os.Getgroups()
	if err == nil {
		for _, gid := range activeGIDs {
			if gid == incusGID {
				// Group is active but incus still doesn't work — daemon issue.
				return incusUnavailable(incusDaemonNotRunningMsg)
			}
		}
	}

	// Group exists but is not active — check whether it's in /etc/group.
	if UserInGroupFile(currentUser.Username, "incus-admin") {
		return incusUnavailable(incusGroupNotActiveMsg)
	}

	return incusUnavailable(incusGroupNotMemberMsg)
}

// incusUnavailable returns msg as an error matching ErrIncusUnavailable.
func incusUnavailable(msg string) error {
	return SentinelError(ErrIncusUnavailable, msg)
}

// UserInGroupFile reports whether username appears in the member list of
// groupName in /etc/group, regardless of whether the group is active in the
// current session.
func UserInGroupFile(username, groupName string) bool {
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, groupName+":") {
			continue
		}
		// Format: name:password:gid:member1,member2,...
		parts := strings.SplitN(line, ":", 4)
		if len(parts) != 4 {
			continue
		}
		for _, member := range strings.Split(parts[3], ",") {
			if strings.TrimSpace(member) == username {
				return true
			}
		}
	}
	return false
}

// CreateFile writes content to containerPath in the container, owned by
// root with mode 0600 (not the host user, whose UID may be outside the
// container's ID range); use CreateFileWithOwner for other attributes.
func (m *Manager) CreateFile(containerPath, content string) error {
	return m.CreateFileWithOwner(containerPath, content, 0, 0, "0600")
}

// CreateFileWithOwner creates a file in the container with explicit ownership
// and mode, applied atomically by the push itself rather than by a follow-up
// chown/chmod. Use for files that must not inherit the host temp file's owner
// or 0600 mode, e.g. root-owned policy files the unprivileged code user only
// reads.
func (m *Manager) CreateFileWithOwner(containerPath, content string, uid, gid int, mode string) error {
	tmpPath, err := writeTempFile(containerPath, content)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)

	return m.PushFileWithOwner(tmpPath, containerPath, uid, gid, mode)
}

// PushFileWithOwner pushes a file into the container with explicit ownership
// and mode (see IncusFilePushWithOwner).
func (m *Manager) PushFileWithOwner(source, destination string, uid, gid int, mode string) error {
	if !strings.HasPrefix(destination, "/") {
		destination = "/" + destination
	}
	return IncusFilePushWithOwner(source, m.ContainerName+destination, uid, gid, mode)
}

// writeTempFile writes content to a unique host temp file (named after the
// container path to avoid collisions with concurrent sessions) and returns
// its path. The caller removes it.
func writeTempFile(containerPath, content string) (string, error) {
	tmpFile, err := os.CreateTemp("", fmt.Sprintf("coi-%s-*", filepath.Base(containerPath)))
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.WriteString(content); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

// ExecHostCommand executes a command on the host (not in container)
func (m *Manager) ExecHostCommand(command string, capture bool) (string, error) {
	cmd := exec.Command("sh", "-c", command)
	defer timing.Start(timing.CatHost, command)()

	if capture {
		output, err := cmd.CombinedOutput()
		return string(output), err
	}

	return "", cmd.Run()
}

// SnapshotInfo holds information about a container snapshot
type SnapshotInfo struct {
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Stateful    bool       `json:"stateful"`
	Description string     `json:"description,omitempty"`
}

// CreateSnapshot creates a snapshot of the container
func (m *Manager) CreateSnapshot(name string, stateful bool) error {
	return SnapshotCreate(m.ContainerName, name, stateful)
}

// ListSnapshots lists all snapshots for the container
func (m *Manager) ListSnapshots() ([]SnapshotInfo, error) {
	output, err := SnapshotList(m.ContainerName)
	if err != nil {
		return nil, err
	}

	// Parse JSON output from incus snapshot list
	var rawSnapshots []struct {
		Name      string `json:"name"`
		CreatedAt string `json:"created_at"`
		ExpiresAt string `json:"expires_at"`
		Stateful  bool   `json:"stateful"`
	}

	if err := json.Unmarshal([]byte(output), &rawSnapshots); err != nil {
		return nil, fmt.Errorf("failed to parse snapshot list: %w", err)
	}

	// Convert to SnapshotInfo
	snapshots := make([]SnapshotInfo, 0, len(rawSnapshots))
	for _, raw := range rawSnapshots {
		info := SnapshotInfo{
			Name:     raw.Name,
			Stateful: raw.Stateful,
		}

		// Parse created_at
		if raw.CreatedAt != "" {
			if t, err := time.Parse(time.RFC3339, raw.CreatedAt); err == nil {
				info.CreatedAt = t
			}
		}

		// Parse expires_at if present
		if raw.ExpiresAt != "" && raw.ExpiresAt != "0001-01-01T00:00:00Z" {
			if t, err := time.Parse(time.RFC3339, raw.ExpiresAt); err == nil {
				info.ExpiresAt = &t
			}
		}

		snapshots = append(snapshots, info)
	}

	return snapshots, nil
}

// RestoreSnapshot restores the container from a snapshot
func (m *Manager) RestoreSnapshot(name string, stateful bool) error {
	return SnapshotRestore(m.ContainerName, name, stateful)
}

// DeleteSnapshot deletes a snapshot from the container
func (m *Manager) DeleteSnapshot(name string) error {
	return SnapshotDelete(m.ContainerName, name)
}

// SnapshotExists checks if a snapshot exists for the container
func (m *Manager) SnapshotExists(name string) (bool, error) {
	snapshots, err := m.ListSnapshots()
	if err != nil {
		return false, err
	}

	for _, s := range snapshots {
		if s.Name == name {
			return true, nil
		}
	}

	return false, nil
}

// GetSnapshotInfo retrieves detailed information about a specific snapshot
func (m *Manager) GetSnapshotInfo(name string) (*SnapshotInfo, error) {
	snapshots, err := m.ListSnapshots()
	if err != nil {
		return nil, err
	}

	for _, s := range snapshots {
		if s.Name == name {
			return &s, nil
		}
	}

	return nil, fmt.Errorf("snapshot '%s' not found for container '%s'", name, m.ContainerName)
}
