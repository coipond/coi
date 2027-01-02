package session

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// fakeForwarder implements the narrow socketForwarder interface for unit tests.
// It records proxy-device operations and reports a configurable set of
// in-container socket paths as "present" so waitForContainerSocket succeeds.
type fakeForwarder struct {
	added          []addedDevice
	removed        []string
	presentAfter   int // number of AddProxyDevice calls before a socket "appears"
	addCalls       int
	devices        []string // what ListDevices returns
	listErr        error
	listCalls      int
	addsAtList     int // AddProxyDevice calls made before the last ListDevices
	addErr         error
	addErrFirst    error // if set, only the first AddProxyDevice fails
	removeFailures int   // first N RemoveDevice calls fail with a real error
	execCalls      int   // number of "test -S" probes
}

type addedDevice struct {
	name, connect, listen string
	uid, gid              int
}

func (f *fakeForwarder) MountDisk(_, _, _ string, _, _ bool) error { return nil }
func (f *fakeForwarder) SetTmpfsSize(_ string) error               { return nil }

func (f *fakeForwarder) AddProxyDevice(name, connect, listen string, uid, gid int) error {
	f.addCalls++
	if f.addErr != nil {
		return f.addErr
	}
	if f.addErrFirst != nil && f.addCalls == 1 {
		return f.addErrFirst
	}
	f.added = append(f.added, addedDevice{name, connect, listen, uid, gid})
	f.devices = append(f.devices, name)
	return nil
}

func (f *fakeForwarder) AddHostPortDevice(name, listenAddr string, hostPort, containerPort int) error {
	return nil
}

// RemoveDevice mimics Incus: a real failure when removeFailures is armed,
// "Device doesn't exist" when no such device is configured, success otherwise.
func (f *fakeForwarder) RemoveDevice(name string) error {
	if f.removeFailures > 0 {
		f.removeFailures--
		return fmt.Errorf("remove failed")
	}
	i := slices.Index(f.devices, name)
	if i < 0 {
		return fmt.Errorf("Error: Device %s doesn't exist", name)
	}
	f.devices = append(f.devices[:i], f.devices[i+1:]...)
	f.removed = append(f.removed, name)
	return nil
}

func (f *fakeForwarder) ListDevices() ([]string, error) {
	f.listCalls++
	f.addsAtList = f.addCalls
	return f.devices, f.listErr
}

func (f *fakeForwarder) Exec(_ ...string) error                                    { return nil }
func (f *fakeForwarder) ExecArgs(_ []string, _ container.ExecCommandOptions) error { return nil }
func (f *fakeForwarder) ExecHostCommand(_ string, _ bool) (string, error)          { return "", nil }

func (f *fakeForwarder) ExecArgsCapture(_ []string, _ container.ExecCommandOptions) (string, error) {
	return "", nil
}

// ExecCommand answers the `test -S <path>` probe: present once enough
// AddProxyDevice calls have happened.
func (f *fakeForwarder) ExecCommand(command string, _ container.ExecCommandOptions) (string, error) {
	if strings.HasPrefix(command, "test -S ") {
		f.execCalls++
		if f.addCalls >= f.presentAfter {
			return "", nil
		}
		return "", fmt.Errorf("not present yet")
	}
	return "", nil
}

func newTestSocket(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, name)
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatalf("failed to create unix socket: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return p
}

// stubRelay returns an AgentRelayStarter that reports a fixed relay socket path
// (forwardSocket never stats the relay path, only the agent socket) and the
// path it reports.
func stubRelay() (AgentRelayStarter, string) {
	relay := "/tmp/coi-test-relay.sock"
	return func(string, string) (string, error) { return relay, nil }, relay
}

func TestForwardSockets_ForwardsAndReturnsEnv(t *testing.T) {
	host := newTestSocket(t, "broker.sock")
	f := &fakeForwarder{presentAfter: 1}
	entries := []SocketEntry{{
		HostPath:      host,
		ContainerPath: "/run/broker.sock",
		EnvVar:        "BROKER_SOCK",
		DeviceName:    "socket-0",
	}}

	env, forwarded := forwardSockets(f, entries, func(string) {})

	if got := env["BROKER_SOCK"]; got != "/run/broker.sock" {
		t.Fatalf("env[BROKER_SOCK] = %q, want /run/broker.sock", got)
	}
	if len(f.added) != 1 {
		t.Fatalf("expected 1 proxy device added, got %d", len(f.added))
	}
	a := f.added[0]
	if a.name != "socket-0" || a.connect != "unix:"+host || a.listen != "unix:/run/broker.sock" {
		t.Fatalf("unexpected proxy device args: %+v", a)
	}
	if a.uid != container.CodeUID || a.gid != container.CodeUID {
		t.Fatalf("proxy device uid/gid = %d/%d, want %d", a.uid, a.gid, container.CodeUID)
	}
	if len(forwarded) != 1 || forwarded[0].ContainerPath != "/run/broker.sock" || forwarded[0].HostPath != host {
		t.Fatalf("forwarded = %+v, want the one broker entry", forwarded)
	}
}

func TestForwardSocket_RetriesWhenSocketLate(t *testing.T) {
	host := newTestSocket(t, "late.sock")
	// Socket only appears after the second AddProxyDevice (the retry path).
	f := &fakeForwarder{presentAfter: 2}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/late.sock", DeviceName: "socket-0"}

	path, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {})
	if err != nil || !ok || path != "/run/late.sock" {
		t.Fatalf("forwardSocket retry: path=%q ok=%v err=%v", path, ok, err)
	}
	if f.addCalls != 2 {
		t.Fatalf("expected 2 AddProxyDevice calls (initial + retry), got %d", f.addCalls)
	}
}

func TestForwardSocket_SkipsMissingHostSocket(t *testing.T) {
	f := &fakeForwarder{presentAfter: 0}
	e := SocketEntry{HostPath: "/nonexistent/missing.sock", ContainerPath: "/run/x.sock", DeviceName: "socket-0"}

	path, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {})
	if err != nil || ok || path != "" {
		t.Fatalf("missing host socket should be skipped (ok=false, no error): path=%q ok=%v err=%v", path, ok, err)
	}
	if len(f.added) != 0 {
		t.Fatalf("no proxy device should be added for a missing host socket, got %d", len(f.added))
	}
}

func TestForwardSocket_SkipsNonSocketHostPath(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular.txt")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeForwarder{presentAfter: 0}
	e := SocketEntry{HostPath: regular, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}

	if _, ok, _ := forwardSocket(f, e, sessionReuseWait, func(string) {}); ok {
		t.Fatal("a regular file (not a socket) must not be forwarded")
	}
}

func TestSSHAgentSocketEntry_UsesFixedDeviceAndEnv(t *testing.T) {
	host := newTestSocket(t, "agent.sock")
	t.Setenv("SSH_AUTH_SOCK", host)
	starter, relay := stubRelay()

	e, ok := sshAgentSocketEntry("c", starter, func(string) {})
	if !ok {
		t.Fatal("sshAgentSocketEntry should succeed when SSH_AUTH_SOCK is set")
	}
	if e.DeviceName != sshAgentDevice || e.ContainerPath != sshAgentContainerPath || e.EnvVar != "SSH_AUTH_SOCK" {
		t.Fatalf("unexpected SSH agent entry: %+v", e)
	}
	if e.HostPath != host || e.RelayPath != relay {
		t.Fatalf("entry host/relay = %q/%q, want the agent socket and the relay socket", e.HostPath, e.RelayPath)
	}
}

func TestSSHAgentSocketEntry_SkipsWhenUnset(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, ok := sshAgentSocketEntry("c", nil, func(string) {}); ok {
		t.Fatal("sshAgentSocketEntry should report ok=false when SSH_AUTH_SOCK is unset")
	}
}

// A relay that cannot start means no forward: coi never falls back to the
// unfiltered agent socket. Both a nil starter and a starter error do this, and
// say so.
func TestSSHAgentSocketEntry_NoRelayMeansNoForward(t *testing.T) {
	host := newTestSocket(t, "agent.sock")
	t.Setenv("SSH_AUTH_SOCK", host)

	var logs []string
	log := func(s string) { logs = append(logs, s) }
	if _, ok := sshAgentSocketEntry("c", nil, log); ok {
		t.Error("nil starter must not forward the agent")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not start the agent relay") {
		t.Errorf("nil starter logs = %v, want the relay message", logs)
	}

	logs = nil
	failing := func(string, string) (string, error) { return "", fmt.Errorf("relay down") }
	if _, ok := sshAgentSocketEntry("c", failing, log); ok {
		t.Error("a failed relay must not forward the agent")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not start the agent relay: relay down") {
		t.Errorf("failed starter logs = %v, want the relay message with the cause", logs)
	}
}

// The proxy device connects to the relay socket, never the agent socket.
func TestForwardSocket_ConnectsToRelayNotAgent(t *testing.T) {
	agent := newTestSocket(t, "agent.sock")
	relay := newTestSocket(t, "relay.sock")
	f := &fakeForwarder{presentAfter: 1}
	e := SocketEntry{HostPath: agent, RelayPath: relay, ContainerPath: sshAgentContainerPath, DeviceName: sshAgentDevice}
	if _, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {}); err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if len(f.added) != 1 {
		t.Fatalf("adds = %d, want 1", len(f.added))
	}
	if f.added[0].connect != "unix:"+relay {
		t.Errorf("device connect = %q, want the relay socket %q", f.added[0].connect, "unix:"+relay)
	}
	if strings.Contains(f.added[0].connect, agent) {
		t.Errorf("device must not connect to the agent socket: %q", f.added[0].connect)
	}
}

// fakeForwarderWithDevices also exposes existing device config, like the
// real manager does from the instance config cache.
type fakeForwarderWithDevices struct {
	*fakeForwarder
	devices map[string]map[string]string
}

func (f *fakeForwarderWithDevices) DeviceConfig(name string) (map[string]string, bool) {
	cfg, ok := f.devices[name]
	return cfg, ok
}

// RemoveDevice answers from the device map first: a device the map holds
// exists even when the plain list does not carry it.
func (f *fakeForwarderWithDevices) RemoveDevice(name string) error {
	if _, ok := f.devices[name]; ok {
		delete(f.devices, name)
		f.removed = append(f.removed, name)
		return nil
	}
	return f.fakeForwarder.RemoveDevice(name)
}

func existingSocketDevice(host, listen string) map[string]string {
	uid := fmt.Sprintf("%d", container.CodeUID)
	return map[string]string{
		"type": "proxy", "connect": "unix:" + host, "listen": "unix:" + listen,
		"bind": "container", "uid": uid, "gid": uid, "mode": "0600",
	}
}

// A reused container whose proxy device is already identical keeps it: no
// remove, no re-add.
func TestForwardSocket_KeepsIdenticalDevice(t *testing.T) {
	host := newTestSocket(t, "same.sock")
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{presentAfter: 0},
		devices:       map[string]map[string]string{"socket-0": existingSocketDevice(host, "/run/same.sock")},
	}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/same.sock", DeviceName: "socket-0"}
	path, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {})
	if err != nil || !ok || path != "/run/same.sock" {
		t.Fatalf("path=%q ok=%v err=%v", path, ok, err)
	}
	if len(f.removed) != 0 || f.addCalls != 0 {
		t.Errorf("identical device must be kept: removed=%v adds=%d", f.removed, f.addCalls)
	}
}

// A container that just started has an empty /tmp: with a zero reuseWait the
// matching device is probed once (no second of polling for a socket that
// cannot be there) and then rebuilt.
func TestForwardSocket_ZeroWaitProbesOnceThenRebuilds(t *testing.T) {
	host := newTestSocket(t, "start.sock")
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{presentAfter: 1},
		devices:       map[string]map[string]string{"socket-0": existingSocketDevice(host, "/run/start.sock")},
	}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/start.sock", DeviceName: "socket-0"}
	path, ok, err := forwardSocket(f, e, 0, func(string) {})
	if err != nil || !ok || path != "/run/start.sock" {
		t.Fatalf("path=%q ok=%v err=%v", path, ok, err)
	}
	if f.addCalls != 1 {
		t.Errorf("adds=%d, want the device rebuilt once", f.addCalls)
	}
	// One probe of the stale device, one check after the rebuild: a waiting
	// probe would add ~10 more.
	if f.execCalls != 2 {
		t.Errorf("socket probes=%d, want 2 (one probe + one post-add check)", f.execCalls)
	}
}

// A changed host socket path (new login, new SSH_AUTH_SOCK) is re-forwarded.
func TestForwardSocket_ReplacesChangedDevice(t *testing.T) {
	host := newTestSocket(t, "new.sock")
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{presentAfter: 1},
		devices:       map[string]map[string]string{"socket-0": existingSocketDevice("/tmp/old-agent.sock", "/run/x.sock")},
	}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	if _, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {}); err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if len(f.removed) != 1 || f.addCalls != 1 || f.added[0].connect != "unix:"+host {
		t.Errorf("changed device must be replaced: removed=%v added=%+v", f.removed, f.added)
	}
}

// A reused container keeps the socket devices of earlier sessions: with
// forward_agent off and no [[sockets]], the SSH agent's and every socket-<n>
// device go, and nothing else is touched.
func TestForwardConfiguredSockets_RemovesStaleDevicesWhenNothingForwarded(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	f := &fakeForwarder{devices: []string{"workspace", "ssh-agent", "socket-0", "socket-12", "socket-x", "coi-port-web", "mount-0"}}
	env, forwarded := forwardConfiguredSockets(f, nil, "c", nil, false, true, func(string) {})
	if len(env) != 0 || len(forwarded) != 0 || f.addCalls != 0 {
		t.Fatalf("nothing should be forwarded: env=%v forwarded=%v adds=%d", env, forwarded, f.addCalls)
	}
	if got := strings.Join(f.removed, ","); got != "socket-0,socket-12,ssh-agent" {
		t.Errorf("removed = %q, want socket-0,socket-12,ssh-agent", got)
	}
}

// Devices this session forwards stay; a [[sockets]] entry removed from
// config (socket-1) and one whose host socket is gone (socket-2) do not.
func TestForwardConfiguredSockets_KeepsOnlyForwardedDevices(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, relay := stubRelay()
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{devices: []string{"ssh-agent", "socket-0", "socket-1", "socket-2"}},
		devices: map[string]map[string]string{
			"ssh-agent": existingSocketDevice(relay, sshAgentContainerPath),
			"socket-0":  existingSocketDevice(host, "/run/a.sock"),
		},
	}
	sc := &SocketConfig{Sockets: []SocketEntry{
		{HostPath: host, ContainerPath: "/run/a.sock", DeviceName: "socket-0"},
		{HostPath: filepath.Join(t.TempDir(), "gone.sock"), ContainerPath: "/run/gone.sock", DeviceName: "socket-2"},
	}}
	env, forwarded := forwardConfiguredSockets(f, sc, "c", starter, true, true, func(string) {})
	if env["SSH_AUTH_SOCK"] != sshAgentContainerPath || len(forwarded) != 2 {
		t.Fatalf("env=%v forwarded=%+v", env, forwarded)
	}
	if got := strings.Join(f.removed, ","); got != "socket-1,socket-2" {
		t.Errorf("removed = %q, want socket-1,socket-2", got)
	}
	// One list, before any device write, so it shares forwardSocket's
	// cached config read.
	if f.listCalls != 1 || f.addsAtList != 0 {
		t.Errorf("devices listed %d times, after %d adds; want once, before forwarding", f.listCalls, f.addsAtList)
	}
}

// The list comes before the device writes even when one is added.
func TestForwardConfiguredSockets_ListsBeforeAdding(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, _ := stubRelay()
	f := &fakeForwarder{devices: []string{"socket-0"}}
	forwardConfiguredSockets(f, nil, "c", starter, true, true, func(string) {})
	if f.addCalls != 1 || f.listCalls != 1 || f.addsAtList != 0 {
		t.Errorf("adds=%d lists=%d addsAtList=%d; want the list once, before the add", f.addCalls, f.listCalls, f.addsAtList)
	}
	if strings.Join(f.removed, ",") != "socket-0" {
		t.Errorf("removed = %v, want the stale socket-0 (the agent device was not there to remove)", f.removed)
	}
}

// A container created by this session can't hold devices of an earlier
// one: no list, no removal.
func TestForwardConfiguredSockets_FreshContainerSkipsList(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	f := &fakeForwarder{devices: []string{"ssh-agent"}}
	forwardConfiguredSockets(f, nil, "c", nil, false, false, func(string) {})
	if f.listCalls != 0 || len(f.removed) != 0 {
		t.Errorf("lists=%d removed=%v, want neither", f.listCalls, f.removed)
	}
}

// A device list that can't be read is logged; forwarding still works.
func TestForwardConfiguredSockets_ListErrorIsLogged(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	f := &fakeForwarder{listErr: fmt.Errorf("incus down")}
	var logs []string
	forwardConfiguredSockets(f, nil, "c", nil, false, true, func(s string) { logs = append(logs, s) })
	if len(f.removed) != 0 {
		t.Errorf("removed = %v", f.removed)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not list devices to remove stale socket forwards: incus down") {
		t.Errorf("logs = %v", logs)
	}
}

// When the add keeps failing, the forward path removes the device (the
// removal succeeds here, so nothing is warned about): a failed forward never
// leaves a device behind silently.
func TestForwardConfiguredSockets_FailedAddRemovesDevice(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarder{devices: []string{"socket-0"}, addErr: fmt.Errorf("add failed")}
	sc := &SocketConfig{Sockets: []SocketEntry{{HostPath: host, ContainerPath: "/run/a.sock", DeviceName: "socket-0"}}}
	var logs []string
	_, forwarded := forwardConfiguredSockets(f, sc, "c", nil, false, true, func(s string) { logs = append(logs, s) })
	if len(forwarded) != 0 || len(f.removed) == 0 {
		t.Errorf("forwarded=%v removed=%v, want none forwarded and socket-0 removed", forwarded, f.removed)
	}
	if strings.Contains(strings.Join(logs, "\n"), "could not remove stale socket device") {
		t.Errorf("logs = %v", logs)
	}
}

// fakeSocketManager is a container.ContainerManager whose socket-forwarding
// methods go to a fakeForwarder; any other call panics.
type fakeSocketManager struct {
	container.ContainerManager
	f *fakeForwarder
}

func (m *fakeSocketManager) ListDevices() ([]string, error) { return m.f.ListDevices() }
func (m *fakeSocketManager) RemoveDevice(name string) error { return m.f.RemoveDevice(name) }
func (m *fakeSocketManager) AddProxyDevice(name, connect, listen string, uid, gid int) error {
	return m.f.AddProxyDevice(name, connect, listen, uid, gid)
}

func (m *fakeSocketManager) ExecCommand(command string, opts container.ExecCommandOptions) (string, error) {
	return m.f.ExecCommand(command, opts)
}

// coi shell removes a stale device only from a container it did not create
// (skipLaunch), and doesn't list the devices of one it did.
func TestPhaseForwardSockets_ReusedOnly(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, skipLaunch := range []bool{true, false} {
		f := &fakeForwarder{devices: []string{"ssh-agent"}}
		st := &setupState{
			opts:       SetupOptions{Logger: func(string) {}},
			result:     &SetupResult{Manager: &fakeSocketManager{f: f}},
			skipLaunch: skipLaunch,
		}
		if _, err := st.phaseForwardSockets(t.Context()); err != nil {
			t.Fatal(err)
		}
		if skipLaunch && (f.listCalls != 1 || strings.Join(f.removed, ",") != "ssh-agent") {
			t.Errorf("reused: lists=%d removed=%v, want the stale ssh-agent removed", f.listCalls, f.removed)
		}
		if !skipLaunch && (f.listCalls != 0 || len(f.removed) != 0) {
			t.Errorf("new container: lists=%d removed=%v, want neither", f.listCalls, f.removed)
		}
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f *fakeForwarder) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (m *fakeSocketManager) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return m.ExecCommand(script, opts)
}

// ReconcileSSHAgentForward (coi container start) leaves a container with no
// ssh-agent device alone, re-forwards one that exists through the relay, drops
// it when forwarding is off or the relay fails, and never touches [[sockets]].
func TestReconcileSSHAgentForward_NoDeviceDoesNothing(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	f := &fakeForwarder{devices: []string{"socket-0", "workspace"}}
	ReconcileSSHAgentForward(f, "c", true, false, mustStarter, func(string) {})
	if f.addCalls != 0 || len(f.removed) != 0 {
		t.Errorf("adds=%d removed=%v, want neither", f.addCalls, f.removed)
	}
}

func TestReconcileSSHAgentForward_ReforwardsThroughRelay(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, relay := stubRelay()
	f := &fakeForwarder{devices: []string{"ssh-agent"}, presentAfter: 1}
	ReconcileSSHAgentForward(f, "c", true, false, starter, func(string) {})
	if len(f.added) != 1 || f.added[0].connect != "unix:"+relay {
		t.Errorf("added=%+v, want the ssh-agent device re-pointed at the relay", f.added)
	}
}

func TestReconcileSSHAgentForward_OffRemovesDevice(t *testing.T) {
	f := &fakeForwarder{devices: []string{"ssh-agent", "socket-0"}}
	ReconcileSSHAgentForward(f, "c", false, false, mustStarter, func(string) {})
	if got := strings.Join(f.removed, ","); got != "ssh-agent" {
		t.Errorf("removed=%q, want only ssh-agent (sockets untouched)", got)
	}
	if f.addCalls != 0 {
		t.Errorf("adds=%d, want none", f.addCalls)
	}
}

func TestReconcileSSHAgentForward_RelayFailureRemovesDevice(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	failing := func(string, string) (string, error) { return "", fmt.Errorf("relay down") }
	f := &fakeForwarder{devices: []string{"ssh-agent"}}
	ReconcileSSHAgentForward(f, "c", true, false, failing, func(string) {})
	if got := strings.Join(f.removed, ","); got != "ssh-agent" {
		t.Errorf("removed=%q, want ssh-agent removed when the relay cannot start", got)
	}
}

// mustStarter is a starter for tests that never reach it (forwarding off or no
// device); it fails loudly if a test wires it up by mistake.
func mustStarter(string, string) (string, error) {
	panic("starter must not be called")
}

// On the container-start path a matching device is probed once (the boot
// emptied /tmp, so the socket cannot be there yet), then rebuilt.
func TestReconcileSSHAgentForward_ProbesOnceOnStart(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, relay := stubRelay()
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{devices: []string{"ssh-agent"}, presentAfter: 1},
		devices:       map[string]map[string]string{"ssh-agent": existingSocketDevice(relay, sshAgentContainerPath)},
	}
	ReconcileSSHAgentForward(f, "c", true, false, starter, func(string) {})
	if f.addCalls != 1 {
		t.Errorf("adds=%d, want the device rebuilt once", f.addCalls)
	}
	if f.execCalls != 2 {
		t.Errorf("socket probes=%d, want 2 (one probe + one post-add check)", f.execCalls)
	}
}

// A resume does not boot the guest: /tmp kept its sockets, so a device that
// already points at the relay still has its listener. It is kept as it is: no
// probe, no remove-and-add.
func TestReconcileSSHAgentForward_ResumedMatchingDeviceKept(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, relay := stubRelay()
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{devices: []string{"ssh-agent"}},
		devices:       map[string]map[string]string{"ssh-agent": existingSocketDevice(relay, sshAgentContainerPath)},
	}
	ReconcileSSHAgentForward(f, "c", true, true, starter, func(string) {})
	if f.addCalls != 0 || len(f.removed) != 0 {
		t.Errorf("adds=%d removed=%v, want the matching device kept", f.addCalls, f.removed)
	}
	if f.execCalls != 0 {
		t.Errorf("socket probes=%d, want none on a resume", f.execCalls)
	}
}

// A resume whose device still points at the agent directly (left by an older
// coi) is moved to the relay: rebuilt, with only the post-add check left as a
// probe.
func TestReconcileSSHAgentForward_ResumedDirectDeviceMoved(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, relay := stubRelay()
	direct := newTestSocket(t, "agent.sock")
	f := &fakeForwarderWithDevices{
		fakeForwarder: &fakeForwarder{devices: []string{"ssh-agent"}, presentAfter: 1},
		devices:       map[string]map[string]string{"ssh-agent": existingSocketDevice(direct, sshAgentContainerPath)},
	}
	ReconcileSSHAgentForward(f, "c", true, true, starter, func(string) {})
	if len(f.added) != 1 || f.added[0].connect != "unix:"+relay {
		t.Errorf("added=%+v, want the device re-pointed at the relay", f.added)
	}
	if f.execCalls != 1 {
		t.Errorf("socket probes=%d, want only the post-add check", f.execCalls)
	}
}

// When the forward itself fails (the add never succeeds), the device is
// removed rather than left pointing at the unfiltered agent.
func TestReconcileSSHAgentForward_AddFailureRemovesDevice(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", newTestSocket(t, "agent.sock"))
	starter, _ := stubRelay()
	f := &fakeForwarder{devices: []string{"ssh-agent"}, addErr: fmt.Errorf("already exists")}
	ReconcileSSHAgentForward(f, "c", true, false, starter, func(string) {})
	if !strings.Contains(strings.Join(f.removed, ","), "ssh-agent") {
		t.Errorf("removed=%v, want the failed ssh-agent device removed", f.removed)
	}
}

// When the add fails even after the remove-and-add retry, forwardSocket does
// not leave the old device behind: it removes it (and says so if that fails).
func TestForwardSocket_AddFailureRemovesOldDevice(t *testing.T) {
	host := newTestSocket(t, "a.sock")
	// The first remove fails (the reviewer's repro): only the failure path's
	// own removes can clear the old device.
	f := &fakeForwarder{devices: []string{"socket-0"}, addErr: fmt.Errorf("already exists"), removeFailures: 1}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	_, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {})
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v, want a failed forward", ok, err)
	}
	if len(f.removed) == 0 {
		t.Error("the old device must be removed when the add keeps failing")
	}
}

// The remove-and-add pair is retried once: when only the first remove and the
// first add fail, the retry lands the device on the new socket.
func TestForwardSocket_RetriesAddAfterRemoveFailure(t *testing.T) {
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarder{devices: []string{"socket-0"}, addErrFirst: fmt.Errorf("already exists"), removeFailures: 1}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	_, ok, err := forwardSocket(f, e, sessionReuseWait, func(string) {})
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v, want the retried add to succeed", ok, err)
	}
	if f.addCalls != 2 || len(f.added) != 1 || f.added[0].connect != "unix:"+host {
		t.Errorf("adds=%d added=%+v, want the device re-added on the second try", f.addCalls, f.added)
	}
}

// When neither the add nor the remove works and the device is still there,
// the user hears about it: it may keep forwarding the old socket.
func TestForwardSocket_AddAndRemoveFailureWarnsWhenDeviceRemains(t *testing.T) {
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarder{devices: []string{"socket-0"}, addErr: fmt.Errorf("boom"), removeFailures: 99}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	var logs []string
	_, ok, err := forwardSocket(f, e, sessionReuseWait, func(s string) { logs = append(logs, s) })
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v, want a failed forward", ok, err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not be added or removed") {
		t.Errorf("logs = %v, want the warning about the device left behind", logs)
	}
}

// When the device list fails too, nothing proves the old device is gone, so
// the user still hears that it may keep forwarding the old socket.
func TestForwardSocket_AddRemoveAndListFailureWarns(t *testing.T) {
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarder{listErr: fmt.Errorf("list failed"), addErr: fmt.Errorf("boom"), removeFailures: 99}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	var logs []string
	_, ok, err := forwardSocket(f, e, sessionReuseWait, func(s string) { logs = append(logs, s) })
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v, want a failed forward", ok, err)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "could not be added or removed") {
		t.Errorf("logs = %v, want the warning: the device may still be there", logs)
	}
}

// On a new container the add can fail with no device ever created; Incus then
// answers "Device doesn't exist" to the removes. Nothing is left behind, so
// the "may still forward the old socket" warning would be a lie.
func TestForwardSocket_FailedAddOnNewContainerDoesNotWarn(t *testing.T) {
	host := newTestSocket(t, "a.sock")
	f := &fakeForwarder{addErr: fmt.Errorf("boom")}
	e := SocketEntry{HostPath: host, ContainerPath: "/run/x.sock", DeviceName: "socket-0"}
	var logs []string
	_, ok, err := forwardSocket(f, e, sessionReuseWait, func(s string) { logs = append(logs, s) })
	if ok || err == nil {
		t.Fatalf("ok=%v err=%v, want a failed forward", ok, err)
	}
	if strings.Contains(strings.Join(logs, "\n"), "could not be added or removed") {
		t.Errorf("logs = %v, want no warning: no device was ever there", logs)
	}
}
