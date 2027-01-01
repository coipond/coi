package cli

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// `coi audit --follow` pushes its agent as root, never as the host user
// running coi. The push fails here, so no stream starts.
func TestRunAuditFollow_PushesAgentAsRoot(t *testing.T) {
	logPath := fakeIncusCases(t, "c1", "", "RUNNING", `  *"file push"*) exit 1 ;;
`)
	err := runAuditFollow(t.Context(), "c1")
	if err == nil || !strings.Contains(err.Error(), "push agent into container") {
		t.Fatalf("want the push error, got %v", err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), "file push --uid 0 --gid 0 --mode 0700 ") ||
		!strings.Contains(string(calls), " c1/tmp/coi-audit-collector.sh") {
		t.Errorf("want a root-owned 0700 agent push, got:\n%s", calls)
	}
}

// The whole command must honour the signal on the --follow path too: a
// real SIGTERM while `coi audit <container> --follow` is blocked printing
// to a paused stdout ends it with nil. A stub incus answers the container
// check and streams one oversized agent event, so no Incus daemon is
// needed.
func TestRunAudit_FollowStopsOnSignalWithPausedStdout(t *testing.T) {
	fakeIncusCases(t, "coi-c1", "", "RUNNING", `  *"exec "*) awk 'BEGIN{printf "{\"type\":\"exec\",\"args\":\"";for(i=0;i<131072;i++)printf "x";printf "\"}\n"}'; exec sleep 30 ;;
`)

	oldFile, oldFollow := auditFile, auditFollow
	auditFile, auditFollow = "", true
	defer func() { auditFile, auditFollow = oldFile, oldFollow }()

	// stdout is a pipe nobody reads: the stream blocks once it fills it.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = pw
	defer func() {
		os.Stdout = old
		pw.Close() // unblocks the abandoned write
		pr.Close()
	}()
	capacity, err := unix.FcntlInt(pr.Fd(), unix.F_GETPIPE_SZ, 0)
	if err != nil {
		t.Fatal(err)
	}

	auditCmd.SetContext(t.Context())
	done := make(chan error, 1)
	go func() { done <- runAudit(auditCmd, []string{"coi-c1"}) }()

	// Wait until the pipe is full: the stream is blocked in the write, and
	// runAudit has installed its signal handler by now.
	deadline := time.Now().Add(5 * time.Second)
	for {
		pending, err := unix.IoctlGetInt(int(pr.Fd()), unix.TIOCINQ)
		if err != nil {
			t.Fatal(err)
		}
		if pending >= capacity {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the follow stream never filled the stdout pipe")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runAudit after SIGTERM: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runAudit stayed blocked on the paused stdout after SIGTERM")
	}
}
