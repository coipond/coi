package session

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
)

// sshAgentDevice / sshAgentContainerPath are the fixed identifiers for the
// built-in SSH agent forward, kept stable so persistent containers re-point the
// same device across sessions.
const (
	sshAgentDevice        = SSHAgentDeviceName
	sshAgentContainerPath = "/tmp/ssh-agent.sock"
)

// SSHAgentDeviceName is the Incus proxy-device name of the forwarded SSH
// agent, kept stable so persistent containers re-point the same device.
const SSHAgentDeviceName = "ssh-agent"

// sessionReuseWait is how long forwardSocket gives an already-matching device
// to show the container socket during a session launch: the device came up
// with the container, so a short wait covers an appearing socket. A container
// that just started has an empty /tmp and probes once instead (0).
const sessionReuseWait = time.Second

// AgentRelayStarter brings up the host relay that filters the SSH agent
// protocol for a container and returns the socket the proxy device connects
// to. It passes identity listing, signing and session binds to the real agent
// socket, so a container can use the keys but cannot change the host agent. A
// nil starter means the agent is not forwarded: coi never falls back to the
// unfiltered agent socket.
type AgentRelayStarter func(containerName, agentSocket string) (relaySocket string, err error)

// SetupSSHAgentForwarding forwards the host SSH agent ($SSH_AUTH_SOCK) into the
// container through the filtering relay started by startRelay. Returns the
// container socket path, or "" if skipped (no SSH_AUTH_SOCK / invalid socket /
// relay could not start). Kept for callers that only want the SSH agent (e.g.
// ConfigureContainer / coi-pond).
func SetupSSHAgentForwarding(mgr container.ContainerManager, containerName string, startRelay AgentRelayStarter, logger func(string)) (string, error) {
	entry, ok := sshAgentSocketEntry(containerName, startRelay, logger)
	if !ok {
		return "", nil
	}
	path, forwarded, err := forwardSocket(mgr, entry, sessionReuseWait, logger)
	if err != nil {
		return "", err
	}
	if !forwarded {
		return "", nil
	}
	return path, nil
}

// ForwardConfiguredSockets forwards the host SSH agent (when includeSSHAgent,
// through the relay started by startRelay) plus every entry in sc into the
// container, returning a map of env var name -> in-container socket path for
// the entries that were forwarded and declare an EnvVar. Socket devices of
// earlier sessions on a reused container are removed. Per-entry failures are
// logged, never fatal.
func ForwardConfiguredSockets(mgr container.ContainerManager, sc *SocketConfig, containerName string, startRelay AgentRelayStarter, includeSSHAgent, reused bool, logger func(string)) map[string]string {
	env, _ := forwardConfiguredSockets(mgr, sc, containerName, startRelay, includeSSHAgent, reused, logger)
	return env
}

// forwardConfiguredSockets is ForwardConfiguredSockets that also returns the
// entries actually forwarded, for the startup grants report. A reused
// persistent container keeps the socket devices of earlier sessions, so every
// one this session does not forward is removed: forward_agent turned off, a
// [[sockets]] entry removed or dropped by the trust gate, a host socket gone,
// or the SSH agent relay that could not start. A container created by this
// session (reused false) has none to remove.
func forwardConfiguredSockets(mgr socketForwarder, sc *SocketConfig, containerName string, startRelay AgentRelayStarter, includeSSHAgent, reused bool, logger func(string)) (map[string]string, []SocketEntry) {
	var entries []SocketEntry
	if includeSSHAgent {
		if e, ok := sshAgentSocketEntry(containerName, startRelay, logger); ok {
			entries = append(entries, e)
		}
	}
	if sc != nil {
		entries = append(entries, sc.Sockets...)
	}
	// Listed before forwarding: the list shares the config cache entry that
	// forwardSocket reads next, while a list after the device writes would
	// cost another `incus config show`.
	existing := map[string]bool{}
	if reused {
		requested := make(map[string]bool, len(entries))
		for _, e := range entries {
			requested[e.DeviceName] = true
		}
		for _, d := range socketDeviceNames(mgr, logger) {
			existing[d] = true
			if !requested[d] {
				removeSocketDevice(mgr, d, logger)
			}
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	env, forwarded := forwardSockets(mgr, entries, logger)
	done := make(map[string]bool, len(forwarded))
	for _, e := range forwarded {
		done[e.DeviceName] = true
	}
	// forwardSocket replaces the device of an entry it tried and leaves
	// alone the one whose host socket it skipped.
	for _, e := range entries {
		if existing[e.DeviceName] && !done[e.DeviceName] && hostSocketSkipReason(filepath.Clean(e.HostPath)) != "" {
			removeSocketDevice(mgr, e.DeviceName, logger)
		}
	}
	return env, forwarded
}

// ReconcileSSHAgentForward brings a started container's ssh-agent device in
// line with the current config, for `coi container start` (which runs no full
// session setup). A container with no ssh-agent device is left alone. One that
// has it is re-forwarded through the relay; if forwarding is off, the agent is
// gone, or the relay cannot start, the device is removed rather than left
// pointing at the unfiltered agent or a dead relay. resumed tells it the
// container was resumed from frozen rather than booted: a resume leaves /tmp
// intact, so a device that already matches the relay is kept without a probe.
// [[sockets]] devices are never touched.
func ReconcileSSHAgentForward(mgr socketForwarder, containerName string, forward, resumed bool, startRelay AgentRelayStarter, logger func(string)) {
	var found bool
	for _, d := range socketDeviceNames(mgr, logger) {
		if d == sshAgentDevice {
			found = true
			break
		}
	}
	if !found {
		return
	}
	if forward {
		if e, ok := sshAgentSocketEntry(containerName, startRelay, logger); ok {
			// A resume does not boot the guest, so /tmp kept its sockets: a
			// device that already points at the relay still has its listener
			// and needs no probe to prove it. A device that does not match
			// (an older coi's direct forward) is still rebuilt below.
			if resumed {
				if r, ok := mgr.(deviceConfigReader); ok {
					if cfg, found := r.DeviceConfig(e.DeviceName); found &&
						socketDeviceMatches(cfg, e.deviceConnectPath(), e.ContainerPath) {
						return
					}
				}
			}
			// The container booted: from a stopped state its /tmp is empty,
			// so a matching device cannot be serving. Probe once, then
			// rebuild it.
			if _, ok, err := forwardSocket(mgr, e, 0, logger); err == nil && ok {
				return
			}
		}
	}
	removeSocketDevice(mgr, sshAgentDevice, logger)
}

// isSocketDevice reports whether a device name is one socket forwarding
// creates: the SSH agent's or a [[sockets]] entry's (socket-<n>).
func isSocketDevice(name string) bool {
	if name == sshAgentDevice {
		return true
	}
	n, ok := strings.CutPrefix(name, "socket-")
	if !ok || n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// socketDeviceNames returns the names of the container's socket devices,
// sorted.
func socketDeviceNames(mgr container.ContainerDevices, logger func(string)) []string {
	devices, err := mgr.ListDevices()
	if err != nil {
		logger(fmt.Sprintf("Warning: could not list devices to remove stale socket forwards: %v", err))
		return nil
	}
	var out []string
	for _, d := range devices {
		if isSocketDevice(d) {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// removeSocketDevice removes a socket device this session does not forward.
func removeSocketDevice(mgr container.ContainerDevices, name string, logger func(string)) {
	if err := mgr.RemoveDevice(name); err != nil {
		logger(fmt.Sprintf("Warning: could not remove stale socket device %s: %v", name, err))
	}
}

// sshAgentSocketEntry builds the synthetic socket entry for the host SSH agent,
// reading the live $SSH_AUTH_SOCK and starting the filtering relay that the
// proxy device connects to. ok is false when there is nothing to forward: no
// agent socket, an inaccessible one, no relay starter, or a relay that could
// not start (coi never forwards the unfiltered agent socket).
func sshAgentSocketEntry(containerName string, startRelay AgentRelayStarter, logger func(string)) (SocketEntry, bool) {
	hostSocket := filepath.Clean(os.Getenv("SSH_AUTH_SOCK"))
	if hostSocket == "." || hostSocket == "" {
		logger("SSH agent forwarding skipped: SSH_AUTH_SOCK not set on host")
		return SocketEntry{}, false
	}
	if reason := hostSocketSkipReason(hostSocket); reason != "" {
		logger("Socket forwarding skipped: " + reason)
		return SocketEntry{}, false
	}
	if startRelay == nil {
		logger("SSH agent not forwarded: could not start the agent relay: no relay starter configured")
		return SocketEntry{}, false
	}
	relaySocket, err := startRelay(containerName, hostSocket)
	if err != nil {
		logger("SSH agent not forwarded: could not start the agent relay: " + err.Error())
		return SocketEntry{}, false
	}
	return SocketEntry{
		HostPath:      hostSocket,
		RelayPath:     relaySocket,
		ContainerPath: sshAgentContainerPath,
		EnvVar:        "SSH_AUTH_SOCK",
		DeviceName:    sshAgentDevice,
	}, true
}

// socketForwarder is the narrow slice of the container API that socket
// forwarding needs: adding/removing proxy devices and probing for the socket
// inside the container. Kept small so it can be faked in unit tests.
type socketForwarder interface {
	container.ContainerDevices
	container.ContainerExecution
}

// forwardSockets forwards each entry into the container and returns a map of
// env var name -> in-container socket path for the entries that were forwarded
// successfully and declare an EnvVar, plus every entry that was forwarded.
// Per-entry failures are logged, not fatal.
func forwardSockets(mgr socketForwarder, entries []SocketEntry, logger func(string)) (map[string]string, []SocketEntry) {
	env := map[string]string{}
	var forwarded []SocketEntry
	for _, e := range entries {
		path, ok, err := forwardSocket(mgr, e, sessionReuseWait, logger)
		if err != nil {
			logger(fmt.Sprintf("Warning: socket forwarding failed for %s: %v", e.HostPath, err))
			continue
		}
		if !ok {
			continue
		}
		e.ContainerPath = path
		forwarded = append(forwarded, e)
		if e.EnvVar != "" {
			env[e.EnvVar] = path
		}
	}
	return env, forwarded
}

// forwardSocket forwards a single host unix socket into the container via an
// Incus proxy device, verifying it appears (with one retry to work around an
// Incus race). The device connects to RelayPath when set (the filtered SSH
// agent), otherwise to HostPath. reuseWait is how long an already-matching
// device is given for the container socket to be there before the device is
// rebuilt: a session waits a second (the socket may still be appearing), while
// a container that just started has an empty /tmp and passes 0 to probe once.
// Returns the container path and whether it was forwarded. A missing/invalid
// host socket is skipped (ok=false, nil error), matching the original
// SSH-agent behavior.
func forwardSocket(mgr socketForwarder, e SocketEntry, reuseWait time.Duration, logger func(string)) (string, bool, error) {
	hostSocket := filepath.Clean(e.HostPath)
	if reason := hostSocketSkipReason(hostSocket); reason != "" {
		logger("Socket forwarding skipped: " + reason)
		return "", false, nil
	}
	connectPath := e.deviceConnectPath()

	// A reused persistent container usually still has this exact device from
	// the previous session: keep it when it is identical and the socket is
	// there, instead of remove + re-add + poll on every launch.
	if r, ok := mgr.(deviceConfigReader); ok {
		if cfg, found := r.DeviceConfig(e.DeviceName); found && socketDeviceMatches(cfg, connectPath, e.ContainerPath) {
			if waitForContainerSocket(mgr, e.ContainerPath, reuseWait) {
				logger(fmt.Sprintf("Forwarding socket: %s -> %s (device unchanged)", connectPath, e.ContainerPath))
				return e.ContainerPath, true, nil
			}
		}
	}

	// Remove any existing device of this name (host socket path may have changed
	// between sessions on a reused persistent container).
	_ = mgr.RemoveDevice(e.DeviceName)

	logger(fmt.Sprintf("Forwarding socket: %s -> %s", connectPath, e.ContainerPath))
	if err := addSocketProxyDevice(mgr, e.DeviceName, connectPath, e.ContainerPath); err != nil {
		// The old device may still be there (its removal failed once), still
		// forwarding whatever it forwarded before. Try the remove-and-add pair
		// once more; if that fails too, leave no stale device behind silently.
		_ = mgr.RemoveDevice(e.DeviceName)
		if err2 := addSocketProxyDevice(mgr, e.DeviceName, connectPath, e.ContainerPath); err2 != nil {
			if rerr := mgr.RemoveDevice(e.DeviceName); rerr != nil {
				// Incus answers "Device doesn't exist" when the device is
				// not there (a new container whose add failed): only a
				// device that still exists could keep forwarding the old
				// socket, so stay quiet only when the list proves it gone.
				if names, lerr := mgr.ListDevices(); lerr != nil || slices.Contains(names, e.DeviceName) {
					logger(fmt.Sprintf("Warning: socket device %s could not be added or removed (add: %v; remove: %v); it may still forward the old socket", e.DeviceName, err2, rerr))
				}
			}
			return "", false, fmt.Errorf("failed to add proxy device %q: %w", e.DeviceName, err2)
		}
	}

	if waitForContainerSocket(mgr, e.ContainerPath, 5*time.Second) {
		return e.ContainerPath, true, nil
	}

	// Incus proxy devices can lag on freshly-started containers; retry once.
	logger(fmt.Sprintf("Socket %s not yet available, retrying device setup...", e.ContainerPath))
	_ = mgr.RemoveDevice(e.DeviceName)
	if err := addSocketProxyDevice(mgr, e.DeviceName, connectPath, e.ContainerPath); err != nil {
		return "", false, fmt.Errorf("failed to re-add proxy device %q: %w", e.DeviceName, err)
	}
	if !waitForContainerSocket(mgr, e.ContainerPath, 5*time.Second) {
		logger(fmt.Sprintf("Warning: socket %s did not appear in container after retry", e.ContainerPath))
		return "", false, nil
	}
	return e.ContainerPath, true, nil
}

// deviceConnectPath is the host path the proxy device connects to: the relay
// socket for the filtered SSH agent, otherwise the entry's own host socket.
func (e SocketEntry) deviceConnectPath() string {
	if e.RelayPath != "" {
		return filepath.Clean(e.RelayPath)
	}
	return filepath.Clean(e.HostPath)
}

// hostSocketSkipReason says why hostSocket can't be forwarded, or "" when it
// is a Unix domain socket.
func hostSocketSkipReason(hostSocket string) string {
	if hostSocket == "." || hostSocket == "" {
		return "empty host socket path"
	}
	fi, err := os.Stat(hostSocket) //nolint:gosec // G703: the host user's own agent or configured socket, only stat'ed
	if err != nil {
		return fmt.Sprintf("%s not accessible: %v", hostSocket, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Sprintf("%s is not a Unix domain socket", hostSocket)
	}
	return ""
}

// deviceConfigReader is implemented by *container.Manager (kept out of the
// fakes' interfaces): one device's config, from the instance config cache.
type deviceConfigReader interface {
	DeviceConfig(name string) (map[string]string, bool)
}

// socketDeviceMatches reports whether an existing device is exactly the proxy
// addSocketProxyDevice would create for connectSocket -> containerSocket. The
// host path is compared exactly: SSH_AUTH_SOCK changes between host logins.
func socketDeviceMatches(cfg map[string]string, connectSocket, containerSocket string) bool {
	uid := fmt.Sprintf("%d", container.CodeUID)
	return cfg["type"] == "proxy" &&
		cfg["connect"] == "unix:"+connectSocket &&
		cfg["listen"] == "unix:"+containerSocket &&
		cfg["bind"] == "container" &&
		cfg["uid"] == uid && cfg["gid"] == uid &&
		cfg["mode"] == "0600"
}

// addSocketProxyDevice adds a proxy device forwarding
// connectSocket -> containerSocket.
func addSocketProxyDevice(mgr container.ContainerDevices, deviceName, connectSocket, containerSocket string) error {
	return mgr.AddProxyDevice(
		deviceName,
		fmt.Sprintf("unix:%s", connectSocket),
		fmt.Sprintf("unix:%s", containerSocket),
		container.CodeUID,
		container.CodeUID,
	)
}

// waitForContainerSocket polls for a Unix socket to appear inside
// the container. It always runs at least one check, so a zero timeout means
// "probe once, do not wait".
func waitForContainerSocket(mgr container.ContainerExecution, socketPath string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	checkCmd := fmt.Sprintf("test -S %s", socketPath)
	for {
		if _, err := mgr.ExecCommand(checkCmd, container.ExecCommandOptions{Capture: true}); err == nil {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}
