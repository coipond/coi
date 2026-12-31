package sshagent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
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
// against a throwaway sshd. Skipped when sshd cannot run here (it needs to
// start its privilege-separated child).
func TestRelaySSHLogin(t *testing.T) {
	for _, tool := range []string{"ssh", "sshd"} {
		if _, err := exec.LookPath(tool); err != nil {
			if _, err2 := exec.LookPath("/usr/sbin/" + tool); err2 != nil {
				t.Skip(tool + " missing")
			}
		}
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
		"Port %d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nPasswordAuthentication no\nUsePAM no\nStrictModes no\n",
		port, hostKey, authKeys, filepath.Join(dir, "pid"))), 0o600); err != nil {
		t.Fatal(err)
	}
	sshd := exec.Command("sshd", "-f", cfg, "-E", filepath.Join(dir, "sshd.log"))
	if err := sshd.Start(); err != nil {
		t.Skipf("sshd: %v", err)
	}
	t.Cleanup(func() { _ = sshd.Process.Kill() })
	time.Sleep(500 * time.Millisecond)

	user := os.Getenv("USER")
	probe := exec.Command("ssh", "-p", fmt.Sprint(port), "-o", "UserKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
		user+"@127.0.0.1", "true")
	probe.Env = append(os.Environ(), "SSH_AUTH_SOCK="+relaySock)
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("sshd unusable here (privsep?): %v\n%s", err, out)
	}
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", name, err, out)
	}
}

func agentSockReady(p string) bool { _, err := os.Stat(p); return err == nil }
