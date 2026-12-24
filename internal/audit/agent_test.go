package audit

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestAgentScript_ProcessStartedAfterStartedIsReported runs agent.sh with a
// stub ps that delays every capture, so a process started right after the
// host sees collector.started is inside the loop's first capture. The
// baseline must complete before collector.started is emitted, or such a
// process is never reported for its whole life.
func TestAgentScript_ProcessStartedAfterStartedIsReported(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("agent.sh is targeted at Linux containers")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	realPs, err := exec.LookPath("ps")
	if err != nil {
		t.Skip("no ps in PATH")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep in PATH")
	}

	tmp := t.TempDir()

	// Stub ps: every capture takes half a second, widening the window
	// between the agent start and the first snapshot to far beyond what it
	// takes to slip a process into it.
	stubPs := filepath.Join(tmp, "ps")
	if err := os.WriteFile(stubPs, []byte("#!/bin/sh\nsleep 0.5\nexec "+realPs+" \"$@\"\n"), 0o755); err != nil {
		t.Fatalf("write stub ps: %v", err)
	}
	// Stub ss: present but silent, so the net source adds no events.
	stubSs := filepath.Join(tmp, "ss")
	if err := os.WriteFile(stubSs, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write stub ss: %v", err)
	}

	agentPath := filepath.Join(tmp, "agent.sh")
	patched := strings.NewReplacer(
		"/var/log/audit/audit.log", filepath.Join(tmp, "noop-audit"),
		"/var/log/syslog", filepath.Join(tmp, "noop-syslog"),
		"/var/log/auth.log", filepath.Join(tmp, "noop-auth"),
		"/var/log/messages", filepath.Join(tmp, "noop-messages"),
		// Keep the agent's state files inside tmp: a /tmp/.coi-audit-ps-prev
		// left by an earlier run would mask a missing baseline.
		"/tmp/.coi-audit-", filepath.Join(tmp, ".coi-audit-"),
	).Replace(string(agentScript))
	if err := os.WriteFile(agentPath, []byte(patched), 0o700); err != nil {
		t.Fatalf("write agent: %v", err)
	}

	cmd := exec.Command(sh, agentPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(os.Environ(),
		"PATH="+tmp+string(os.PathListSeparator)+os.Getenv("PATH"),
		"COI_AUDIT_NET_INTERVAL=3600",
		"COI_AUDIT_PROC_INTERVAL=1",
		"COI_AUDIT_HEARTBEAT_INTERVAL=3600",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	killAgent := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}
	t.Cleanup(killAgent)

	// scanner.Scan() blocks until a line arrives, so a bail timer ends the
	// waits below by killing the agent when a deadline passes.
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var sawStart bool
	bail := time.AfterFunc(10*time.Second, killAgent)
	for scanner.Scan() {
		ev, perr := ParseLine(scanner.Text())
		if perr != nil || ev == nil {
			continue
		}
		if ev.Type == TypeAudit && ev.Msg == "collector.started" {
			sawStart = true
			break
		}
	}
	bail.Stop()
	if !sawStart {
		t.Fatal("no collector.started event within 10s")
	}

	// The sentinel stands in for a process the host starts as soon as it
	// sees the stream: argv[0] is the sentinel name, like `exec -a`.
	const sentinel = "coi-audit-agent-test-sentinel"
	sentinelCmd := exec.Command(sleep, "30")
	sentinelCmd.Args = []string{sentinel, "30"}
	if err := sentinelCmd.Start(); err != nil {
		t.Fatalf("start sentinel: %v", err)
	}
	t.Cleanup(func() {
		_ = sentinelCmd.Process.Kill()
		_, _ = sentinelCmd.Process.Wait()
	})

	var found bool
	bail = time.AfterFunc(15*time.Second, killAgent)
	defer bail.Stop()
	for scanner.Scan() {
		ev, perr := ParseLine(scanner.Text())
		if perr != nil || ev == nil {
			continue
		}
		if ev.Type == TypeExec && strings.Contains(ev.Args, sentinel) {
			found = true
			break
		}
	}
	if !found {
		t.Error("a process started after collector.started was never reported as an exec event")
	}
}

// TestAgentScript_TimestampKeepsZeroPaddedMs runs agent.sh with a stub date
// reproducing the non-GNU implementations the agent can meet: uutils date
// 0.10.0 (Ubuntu 26.04), whose %3N drops the ms field's leading zeros before
// cutting it to width (.018952348 prints .189, so events inside one second
// sort backwards), and busybox date, which prints an unsupported %N
// specifier literally. The emitted ts must keep the zero-padded ms field
// from %N, or carry no ms field at all when %N is unsupported.
func TestAgentScript_TimestampKeepsZeroPaddedMs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("agent.sh is targeted at Linux containers")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}

	cases := []struct {
		name     string
		dateStub string
		want     string
	}{
		{
			name: "uutils",
			dateStub: `#!/bin/sh
case "$*" in
*%3N*) echo "2026-05-05T14:30:11.189Z" ;;
*.%N*) echo "2026-05-05T14:30:11.018952348" ;;
*) echo "2026-05-05T14:30:11Z" ;;
esac
`,
			want: "2026-05-05T14:30:11.018Z",
		},
		{
			// A date printing %N without the leading zero, the way uutils
			// prints the N field when asked for a width: pad before cutting.
			name: "short-ns",
			dateStub: `#!/bin/sh
case "$*" in
*.%N*) echo "2026-05-05T14:30:11.18952348" ;;
*) echo "2026-05-05T14:30:11Z" ;;
esac
`,
			want: "2026-05-05T14:30:11.018Z",
		},
		{
			name: "busybox",
			dateStub: `#!/bin/sh
case "$*" in
*%3N*) echo "2026-05-05T14:30:11.%3NZ" ;;
*.%N*) echo "2026-05-05T14:30:11.%NZ" ;;
*) echo "2026-05-05T14:30:11Z" ;;
esac
`,
			want: "2026-05-05T14:30:11Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			if err := os.WriteFile(filepath.Join(tmp, "date"), []byte(tc.dateStub), 0o755); err != nil {
				t.Fatalf("write stub date: %v", err)
			}
			// Silent ps and ss, so collector.started is the only event.
			for _, name := range []string{"ps", "ss"} {
				if err := os.WriteFile(filepath.Join(tmp, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatalf("write stub %s: %v", name, err)
				}
			}

			agentPath := filepath.Join(tmp, "agent.sh")
			patched := strings.NewReplacer(
				"/var/log/audit/audit.log", filepath.Join(tmp, "noop-audit"),
				"/var/log/syslog", filepath.Join(tmp, "noop-syslog"),
				"/var/log/auth.log", filepath.Join(tmp, "noop-auth"),
				"/var/log/messages", filepath.Join(tmp, "noop-messages"),
				"/tmp/.coi-audit-", filepath.Join(tmp, ".coi-audit-"),
			).Replace(string(agentScript))
			if err := os.WriteFile(agentPath, []byte(patched), 0o700); err != nil {
				t.Fatalf("write agent: %v", err)
			}

			cmd := exec.Command(sh, agentPath)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Env = append(os.Environ(),
				"PATH="+tmp+string(os.PathListSeparator)+os.Getenv("PATH"),
				"COI_AUDIT_NET_INTERVAL=3600",
				"COI_AUDIT_PROC_INTERVAL=3600",
				"COI_AUDIT_HEARTBEAT_INTERVAL=3600",
			)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatalf("pipe: %v", err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start agent: %v", err)
			}
			killAgent := func() {
				if cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				_ = cmd.Wait()
			}
			t.Cleanup(killAgent)

			scanner := bufio.NewScanner(stdout)
			bail := time.AfterFunc(10*time.Second, killAgent)
			defer bail.Stop()
			for scanner.Scan() {
				ev, perr := ParseLine(scanner.Text())
				if perr != nil || ev == nil || ev.Type != TypeAudit || ev.Msg != "collector.started" {
					continue
				}
				if ev.TS != tc.want {
					t.Errorf("ts = %q, want %q", ev.TS, tc.want)
				}
				return
			}
			t.Fatal("no collector.started event within 10s")
		})
	}
}
