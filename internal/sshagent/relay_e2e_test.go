package sshagent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests drive the relay with the real tools a container uses - git and
// ssh against a real ssh-agent - so the forwarded protocol is proven against
// actual clients, not just the fake agent. They need no Incus.

// startAgentAndRelay starts a throwaway ssh-agent holding a fresh ed25519 key
// and a relay in front of it; it returns the relay socket and the key path.
// addArgs go to ssh-add before the key path.
func startAgentAndRelay(t *testing.T, addArgs ...string) (relaySock, keyPath string) {
	t.Helper()
	dir := shortTempDir(t)
	keyPath = filepath.Join(dir, "id_ed25519")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "relay-e2e", "-f", keyPath)

	agentSock := filepath.Join(dir, "agent.sock")
	agent := exec.Command("ssh-agent", "-D", "-a", agentSock)
	if err := agent.Start(); err != nil {
		t.Skipf("ssh-agent: %v", err)
	}
	t.Cleanup(func() { _ = agent.Process.Kill() })
	for i := 0; i < 100 && !agentSockReady(agentSock); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !agentSockReady(agentSock) {
		t.Skip("ssh-agent never created its socket")
	}
	add := exec.Command("ssh-add", append([]string{"-q"}, append(addArgs, keyPath)...)...)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	if out, err := add.CombinedOutput(); err != nil {
		t.Skipf("ssh-add: %v %s", err, out)
	}

	relaySock = filepath.Join(dir, "relay.sock")
	ln, err := net.Listen("unix", relaySock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go Serve(ctx, ln, func() (net.Conn, error) { return net.Dial("unix", agentSock) })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("unix", relaySock); err == nil {
			_ = c.Close()
			return relaySock, keyPath
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("relay never listened")
	return "", ""
}

// TestRelayGitSSHSignedCommit signs a commit with an agent-held key through
// the relay (gpg.format = ssh) and verifies it: the signing path a developer
// hits, end to end.
func TestRelayGitSSHSignedCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git missing")
	}
	relaySock, keyPath := startAgentAndRelay(t)
	repo := t.TempDir()
	env := append(os.Environ(), "SSH_AUTH_SOCK="+relaySock, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(env, "GIT_DIR="+filepath.Join(repo, ".git"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "user.email", "relay@test.invalid")
	git("config", "user.name", "relay test")
	git("config", "gpg.format", "ssh")
	git("config", "user.signingkey", keyPath+".pub")
	// verify-commit matches the signer against an allowed-principals file.
	signers := filepath.Join(repo, "signers")
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signers, []byte("relay@test.invalid "+string(pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	git("config", "gpg.ssh.allowedSignersFile", signers)
	if err := os.WriteFile(filepath.Join(repo, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "f")
	git("commit", "-S", "-q", "-m", "signed through the relay")
	if out := git("verify-commit", "-v", "HEAD"); !strings.Contains(out, `Good "git" signature`) {
		t.Fatalf("verify-commit: %s", out)
	}
}

// findSSHD returns the sshd binary path, skipping the test when it is missing.
func findSSHD(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if p == "sshd" {
			if abs, err := exec.LookPath(p); err == nil {
				return abs
			}
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("sshd missing")
	return ""
}

// startSSHD runs a throwaway sshd in the foreground (-D) so the test can reap
// it, on loopback only, with the given host key and authorized keys, on a
// free port polled rather than slept on. It returns the port and the log path
// the skip messages quote.
func startSSHD(t *testing.T, hostKey, authKeys string) (port int, logPath string) {
	t.Helper()
	sshdPath := findSSHD(t)
	dir := shortTempDir(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cfg := filepath.Join(dir, "sshd_config")
	logPath = filepath.Join(dir, "sshd.log")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(
		"Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPasswordAuthentication no\nUsePAM no\nStrictModes no\n",
		port, hostKey, authKeys)), 0o600); err != nil {
		t.Fatal(err)
	}
	sshd := exec.Command(sshdPath, "-D", "-f", cfg, "-E", logPath)
	if err := sshd.Start(); err != nil {
		t.Skipf("sshd cannot start: %v", err)
	}
	t.Cleanup(func() {
		_ = sshd.Process.Kill()
		_, _ = sshd.Process.Wait()
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			return port, logPath
		}
		if sshd.ProcessState != nil && sshd.ProcessState.Exited() {
			logb, _ := os.ReadFile(logPath)
			t.Skipf("sshd exited at once: %s", logb)
		}
		if time.Now().After(deadline) {
			logb, _ := os.ReadFile(logPath)
			t.Skipf("sshd never listened on %s: %s", addr, logb)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sshLoginThroughRelay runs `ssh <user>@127.0.0.1 true` through the relay
// socket and returns the combined output and the error.
func sshLoginThroughRelay(relaySock, user string, port int) (string, error) {
	probe := exec.Command("ssh", "-F", "/dev/null", "-p", fmt.Sprint(port),
		"-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", user+"@127.0.0.1", "true")
	probe.Env = append(os.Environ(), "SSH_AUTH_SOCK="+relaySock)
	out, err := probe.CombinedOutput()
	return string(out), err
}

// sshdCannotServe reports whether a failed ssh login means sshd itself cannot
// serve here (its unprivileged child is blocked): an environment gap, not a
// broken relay.
func sshdCannotServe(out string) bool {
	return strings.Contains(out, "kex_exchange_identification") || strings.Contains(out, "Connection reset")
}

// TestRelaySSHLogin logs in over SSH with an agent-held key through the relay,
// against a throwaway sshd. It skips only when sshd is missing or cannot
// serve connections here; a login that fails against a serving sshd fails the
// test.
func TestRelaySSHLogin(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh missing")
	}
	relaySock, keyPath := startAgentAndRelay(t)
	dir := shortTempDir(t)
	hostKey := filepath.Join(dir, "hostkey")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	authKeys := filepath.Join(dir, "authorized_keys")
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authKeys, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	port, logPath := startSSHD(t, hostKey, authKeys)

	u, err := user.Current()
	if err != nil || u.Username == "" {
		t.Skipf("cannot determine the current user: %v", err)
	}
	out, err := sshLoginThroughRelay(relaySock, u.Username, port)
	if err != nil {
		if sshdCannotServe(out) {
			logb, _ := os.ReadFile(logPath)
			t.Skipf("sshd cannot serve connections here (privsep?): %s\nsshd log: %s", out, logb)
		}
		t.Fatalf("ssh login through the relay failed: %v\n%s", err, out)
	}
}

// TestRelaySSHLogin_DestinationConstrainedKey proves the session-bind
// extension reaches the agent: a key added with a destination constraint
// (ssh-add -h, OpenSSH 8.9+) signs through the relay for the allowed host
// and not for another one. The constraint matches the host key, so the
// known_hosts alias needs no DNS.
func TestRelaySSHLogin_DestinationConstrainedKey(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh missing")
	}
	dir := shortTempDir(t)
	hostKeyA := filepath.Join(dir, "hostkey-a")
	hostKeyB := filepath.Join(dir, "hostkey-b")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKeyA)
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKeyB)
	pubA, err := os.ReadFile(hostKeyA + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("relay-a "+string(pubA)), 0o600); err != nil {
		t.Fatal(err)
	}
	relaySock, keyPath := startAgentAndRelay(t, "-H", knownHosts, "-h", "relay-a")
	authKeys := filepath.Join(dir, "authorized_keys")
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authKeys, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	portA, logA := startSSHD(t, hostKeyA, authKeys)
	portB, logB := startSSHD(t, hostKeyB, authKeys)

	u, err := user.Current()
	if err != nil || u.Username == "" {
		t.Skipf("cannot determine the current user: %v", err)
	}
	out, err := sshLoginThroughRelay(relaySock, u.Username, portA)
	if err != nil {
		if sshdCannotServe(out) {
			logb, _ := os.ReadFile(logA)
			t.Skipf("sshd cannot serve connections here (privsep?): %s\nsshd log: %s", out, logb)
		}
		t.Fatalf("login to the constrained host failed: %v\n%s", err, out)
	}
	out, err = sshLoginThroughRelay(relaySock, u.Username, portB)
	if err == nil {
		t.Fatal("login to another host succeeded with a destination-constrained key, want refusal")
	}
	if sshdCannotServe(out) {
		logb, _ := os.ReadFile(logB)
		t.Skipf("sshd cannot serve connections here (privsep?): %s\nsshd log: %s", out, logb)
	}
	// Permission denied proves sshd B served and refused the key: a
	// connection error must not count as a pass.
	if !strings.Contains(out, "Permission denied") {
		t.Fatalf("login to another host failed differently, want Permission denied: %v\n%s", err, out)
	}
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", name, err, out)
	}
}

func agentSockReady(p string) bool { _, err := os.Stat(p); return err == nil }
