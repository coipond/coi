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
func startAgentAndRelay(t *testing.T) (relaySock, keyPath string) {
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
	add := exec.Command("ssh-add", "-q", keyPath)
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

// TestRelaySSHLogin logs in over SSH with an agent-held key through the relay,
// against a throwaway sshd. sshd runs in the foreground (-D) so the test can
// reap it, on loopback only, and the port is polled rather than slept on. It
// skips only when sshd is missing or cannot serve connections here (its
// privilege-separated child may be blocked in a sandbox); a login that fails
// against a serving sshd fails the test.
func TestRelaySSHLogin(t *testing.T) {
	sshdPath := ""
	for _, p := range []string{"sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if p == "sshd" {
			if abs, err := exec.LookPath(p); err == nil {
				sshdPath = abs
				break
			}
			continue
		}
		if _, err := os.Stat(p); err == nil {
			sshdPath = p
			break
		}
	}
	if sshdPath == "" {
		t.Skip("sshd missing")
	}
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
	cfg := filepath.Join(dir, "sshd_config")
	port := 2200 + os.Getpid()%1000
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(
		"Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPasswordAuthentication no\nUsePAM no\nStrictModes no\n",
		port, hostKey, authKeys)), 0o600); err != nil {
		t.Fatal(err)
	}
	sshd := exec.Command(sshdPath, "-D", "-f", cfg, "-E", filepath.Join(dir, "sshd.log"))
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
			break
		}
		if sshd.ProcessState != nil && sshd.ProcessState.Exited() {
			logb, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
			t.Skipf("sshd exited at once: %s", logb)
		}
		if time.Now().After(deadline) {
			logb, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
			t.Skipf("sshd never listened on %s: %s", addr, logb)
		}
		time.Sleep(50 * time.Millisecond)
	}

	u, err := user.Current()
	if err != nil || u.Username == "" {
		t.Skipf("cannot determine the current user: %v", err)
	}
	probe := exec.Command("ssh", "-p", fmt.Sprint(port), "-o", "UserKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
		u.Username+"@127.0.0.1", "true")
	probe.Env = append(os.Environ(), "SSH_AUTH_SOCK="+relaySock)
	if out, err := probe.CombinedOutput(); err != nil {
		s := string(out)
		// A reset during the handshake means sshd itself cannot serve here
		// (its unprivileged child is blocked): an environment gap, not a
		// broken relay. Any other failed login is a real failure.
		if strings.Contains(s, "kex_exchange_identification") || strings.Contains(s, "Connection reset") {
			logb, _ := os.ReadFile(filepath.Join(dir, "sshd.log"))
			t.Skipf("sshd cannot serve connections here (privsep?): %s\nsshd log: %s", s, logb)
		}
		t.Fatalf("ssh login through the relay failed: %v\n%s", err, out)
	}
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", name, err, out)
	}
}

func agentSockReady(p string) bool { _, err := os.Stat(p); return err == nil }
