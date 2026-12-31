package monitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseAuthLogLine_FailedPassword(t *testing.T) {
	line := "Jun  5 12:00:00 host sshd[1234]: Failed password for invalid user attacker from 1.2.3.4 port 22222 ssh2"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelWarning {
		t.Errorf("level = %s, want warning", ev.Level)
	}
	if ev.Category != "auth" {
		t.Errorf("category = %s, want auth", ev.Category)
	}
	if ev.Evidence.AuthLog == nil {
		t.Fatal("AuthLog evidence is nil")
	}
	if ev.Evidence.AuthLog.Pattern != "ssh_failed_password" {
		t.Errorf("pattern = %s, want ssh_failed_password", ev.Evidence.AuthLog.Pattern)
	}
	if ev.Evidence.AuthLog.LogFile != "auth.log" {
		t.Errorf("log_file = %s, want auth.log", ev.Evidence.AuthLog.LogFile)
	}
}

func TestParseAuthLogLine_InvalidUser(t *testing.T) {
	line := "Jun  5 12:00:01 host sshd[1234]: Invalid user foo from 10.0.0.1 port 54321"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Evidence.AuthLog.Pattern != "ssh_invalid_user" {
		t.Errorf("pattern = %s, want ssh_invalid_user", ev.Evidence.AuthLog.Pattern)
	}
	if ev.Level != ThreatLevelWarning {
		t.Errorf("level = %s, want warning", ev.Level)
	}
}

func TestParseAuthLogLine_PamAuthFailure(t *testing.T) {
	line := "Jun  5 12:00:02 host pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Evidence.AuthLog.Pattern != "pam_auth_failure" {
		t.Errorf("pattern = %s, want pam_auth_failure", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_SudoNotAllowed(t *testing.T) {
	line := "Jun  5 12:00:03 host sudo: user : command not allowed ; TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelHigh {
		t.Errorf("level = %s, want high", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "sudo_not_allowed" {
		t.Errorf("pattern = %s, want sudo_not_allowed", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_SudoNotInSudoers(t *testing.T) {
	line := "Jun  5 12:00:04 host sudo: hacker is not in the sudoers file. This incident will be reported."
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelHigh {
		t.Errorf("level = %s, want high", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "sudo_not_in_sudoers" {
		t.Errorf("pattern = %s, want sudo_not_in_sudoers", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_SuFailed(t *testing.T) {
	line := "Jun  5 12:00:05 host su[5678]: FAILED su for root by user"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelHigh {
		t.Errorf("level = %s, want high", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "su_failed" {
		t.Errorf("pattern = %s, want su_failed", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_RootSession(t *testing.T) {
	line := "Jun  5 12:00:06 host su[5678]: pam_unix(su:session): session opened for user root by user(uid=1000)"
	ev := parseAuthLogLine("auth.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelWarning {
		t.Errorf("level = %s, want warning", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "root_session" {
		t.Errorf("pattern = %s, want root_session", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_Benign(t *testing.T) {
	benignLines := []string{
		"Jun  5 12:00:07 host sshd[1234]: Accepted publickey for code from 10.0.0.1 port 54321 ssh2",
		"Jun  5 12:00:08 host CRON[9876]: pam_unix(cron:session): session opened for user code by (uid=0)",
		"Jun  5 12:00:09 host systemd-logind[1]: New session 1 of user code.",
		"",
		"some random log line with no keywords",
	}
	for _, line := range benignLines {
		ev := parseAuthLogLine("auth.log", line)
		if ev != nil {
			t.Errorf("line %q: expected nil, got threat %s (pattern=%s)", line, ev.Title, ev.Evidence.AuthLog.Pattern)
		}
	}
}

func TestParseAuthLogLine_LongLineTruncated(t *testing.T) {
	long := "Failed password for "
	for len(long) < 350 {
		long += "x"
	}
	ev := parseAuthLogLine("auth.log", long)
	if ev == nil {
		t.Fatal("expected threat event for long line, got nil")
	}
	if len(ev.Evidence.AuthLog.Line) > 305 {
		t.Errorf("line not truncated: len=%d", len(ev.Evidence.AuthLog.Line))
	}
}

func TestEvidenceString_AuthLog(t *testing.T) {
	e := Evidence{AuthLog: &AuthLogThreat{LogFile: "auth.log", Pattern: "ssh_failed_password"}}
	s := e.String()
	if s != "auth:auth.log:ssh_failed_password" {
		t.Errorf("Evidence.String() = %q, want auth:auth.log:ssh_failed_password", s)
	}
}

func TestParseAuthLogLine_AuditdAuthFailure(t *testing.T) {
	line := `type=USER_AUTH msg=audit(1234567890.123:456): pid=1234 uid=0 auid=1000 ses=1 msg='op=PAM:authentication acct="user" exe="/usr/bin/sshd" res=failed'`
	ev := parseAuthLogLine("audit.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelHigh {
		t.Errorf("level = %s, want high", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "auditd_auth_failure" {
		t.Errorf("pattern = %s, want auditd_auth_failure", ev.Evidence.AuthLog.Pattern)
	}
	if ev.Evidence.AuthLog.LogFile != "audit.log" {
		t.Errorf("log_file = %s, want audit.log", ev.Evidence.AuthLog.LogFile)
	}
}

func TestParseAuthLogLine_AuditdUserCmdFailed(t *testing.T) {
	line := `type=USER_CMD msg=audit(1234567890.456:789): pid=5678 uid=1000 auid=1000 ses=1 msg='cwd="/home/user" cmd="bash" terminal=pts/0 res=failed'`
	ev := parseAuthLogLine("audit.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelHigh {
		t.Errorf("level = %s, want high", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "auditd_user_cmd_failed" {
		t.Errorf("pattern = %s, want auditd_user_cmd_failed", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_AuditdLoginFailure(t *testing.T) {
	line := `type=USER_LOGIN msg=audit(1234567890.789:101): pid=1234 uid=0 auid=999 ses=1 msg='op=login id=0 exe="/usr/bin/su" res=failed'`
	ev := parseAuthLogLine("audit.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelWarning {
		t.Errorf("level = %s, want warning", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "auditd_login_failure" {
		t.Errorf("pattern = %s, want auditd_login_failure", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_AuditdAcctFailure(t *testing.T) {
	line := `type=USER_ACCT msg=audit(1234567890.999:202): pid=9999 uid=0 auid=1000 ses=2 msg='op=PAM:accounting acct="hacker" exe="/usr/bin/sudo" res=failed'`
	ev := parseAuthLogLine("audit.log", line)
	if ev == nil {
		t.Fatal("expected threat event, got nil")
	}
	if ev.Level != ThreatLevelWarning {
		t.Errorf("level = %s, want warning", ev.Level)
	}
	if ev.Evidence.AuthLog.Pattern != "auditd_acct_failure" {
		t.Errorf("pattern = %s, want auditd_acct_failure", ev.Evidence.AuthLog.Pattern)
	}
}

func TestParseAuthLogLine_AuditdSuccessNotFlagged(t *testing.T) {
	// Successful auditd events should not trigger alerts
	benign := []string{
		`type=USER_AUTH msg=audit(1234567890.123:456): pid=1234 uid=0 auid=1000 ses=1 msg='op=PAM:authentication acct="user" res=success'`,
		`type=USER_CMD msg=audit(1234567890.456:789): pid=5678 uid=0 auid=0 ses=1 msg='cwd="/root" cmd="ls" res=success'`,
		`type=SYSCALL msg=audit(1234567890.789:101): arch=c000003e syscall=59 success=yes`,
	}
	for _, line := range benign {
		ev := parseAuthLogLine("audit.log", line)
		if ev != nil {
			t.Errorf("line %q: expected nil, got threat pattern=%s", line, ev.Evidence.AuthLog.Pattern)
		}
	}
}

func TestLogCandidatesIncludesAuditLog(t *testing.T) {
	found := false
	for _, c := range logCandidates {
		if c == "var/log/audit/audit.log" {
			found = true
			break
		}
	}
	if !found {
		t.Error("logCandidates does not include var/log/audit/audit.log")
	}
}

func TestReadFileChunk_ReadsFromBeginning(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.log")
	content := "line one\nline two\n"
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	chunk, err := readFileChunk(f, logState{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(chunk.data) != content {
		t.Errorf("want %q got %q", content, string(chunk.data))
	}
	if chunk.start != 0 {
		t.Errorf("want start 0 got %d", chunk.start)
	}
	if chunk.inode == 0 {
		t.Error("want non-zero inode")
	}
}

func TestReadFileChunk_RespectsOffset(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.log")
	first := "already read\n"
	second := "new line\n"
	if err := os.WriteFile(f, []byte(first+second), 0o644); err != nil {
		t.Fatal(err)
	}

	chunk, err := readFileChunk(f, logState{offset: int64(len(first))})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(chunk.data) != second {
		t.Errorf("want %q got %q", second, string(chunk.data))
	}
	if chunk.start != int64(len(first)) {
		t.Errorf("want start %d got %d", len(first), chunk.start)
	}
}

func TestReadFileChunk_NoNewContent(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.log")
	content := "existing\n"
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	chunk, err := readFileChunk(f, logState{offset: int64(len(content))})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if chunk.data != nil {
		t.Errorf("want nil data when no new content, got %q", string(chunk.data))
	}
	if chunk.start != int64(len(content)) {
		t.Errorf("offset should not change, want %d got %d", len(content), chunk.start)
	}
}

func TestReadFileChunk_FileNotFound(t *testing.T) {
	if _, err := readFileChunk("/nonexistent/path/file.log", logState{}); err == nil {
		t.Error("expected error for non-existent file, got nil")
	}
}

// readFileChunk refuses a non-regular file on its own: the poll must never
// block on a FIFO, whichever path handed it one. A dangling symlink is simply
// not there for the host read.
func TestReadFileChunk_NonRegular(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "auth.log")
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, err := readFileChunk(fifo, logState{}); !errors.Is(err, errNotRegularFile) {
		t.Errorf("err = %v, want errNotRegularFile for a FIFO", err)
	}
	dangling := filepath.Join(dir, "gone.log")
	if err := os.Symlink(filepath.Join(dir, "nope"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := readFileChunk(dangling, logState{}); !os.IsNotExist(err) {
		t.Errorf("err = %v, want ENOENT for a dangling symlink", err)
	}
}

func TestReadFileChunk_RotationByTruncation(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.log")
	original := "old content\n"
	if err := os.WriteFile(f, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate rotation: overwrite with shorter content so size < offset.
	rotated := "new\n"
	if err := os.WriteFile(f, []byte(rotated), 0o644); err != nil {
		t.Fatal(err)
	}

	// State has offset past end of new file — should reset to 0.
	chunk, err := readFileChunk(f, logState{offset: int64(len(original))})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if chunk.start != 0 {
		t.Errorf("want start 0 after rotation, got %d", chunk.start)
	}
	if string(chunk.data) != rotated {
		t.Errorf("want rotated content %q got %q", rotated, string(chunk.data))
	}
}

func TestReadFileChunk_RotationByInodeChange(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "test.log")
	original := "line one\nline two\n"
	if err := os.WriteFile(f, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	// Read first to capture the real inode.
	chunk, err := readFileChunk(f, logState{})
	if err != nil {
		t.Fatalf("unexpected error on first read: %v", err)
	}
	inode := chunk.inode

	// Simulate log rotation: remove and recreate (new inode).
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	rotated := "fresh log\n"
	if err := os.WriteFile(f, []byte(rotated), 0o644); err != nil {
		t.Fatal(err)
	}

	// State has old inode and offset at end of original file.
	chunk, err = readFileChunk(f, logState{offset: int64(len(original)), inode: inode})
	if err != nil {
		t.Fatalf("unexpected error after rotation: %v", err)
	}
	if chunk.start != 0 {
		t.Errorf("want start 0 after inode change, got %d", chunk.start)
	}
	if string(chunk.data) != rotated {
		t.Errorf("want rotated content %q got %q", rotated, string(chunk.data))
	}
}

// TestReadFileChunk_RotationMissedWhenInodeUnknown documents the hazard the
// inode handling in pollFile guards against: when the stored inode is 0
// (unknown — the log has not been read with a known inode yet), readFileChunk
// CANNOT detect a rotation whose replacement file is >= the old offset, so
// the post-rotation content is silently skipped. This is exactly why every
// read path must record a fresh inode instead of clobbering it with 0.
func TestReadFileChunk_RotationMissedWhenInodeUnknown(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "test.log")
	original := "line one is here\n" // 17 bytes
	if err := os.WriteFile(f, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	// Rotate into a fresh file (new inode) whose size == the old offset.
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	rotated := "line two is here\n" // also 17 bytes → size == offset
	if err := os.WriteFile(f, []byte(rotated), 0o644); err != nil {
		t.Fatal(err)
	}

	// inode: 0 disables the inode check; size == offset defeats the size check.
	chunk, err := readFileChunk(f, logState{offset: int64(len(original)), inode: 0})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if chunk.start != int64(len(original)) || len(chunk.data) != 0 {
		t.Fatalf("hazard characterization changed: with a lost inode the rotation "+
			"should be missed (start=%d, len(data)=%d)", chunk.start, len(chunk.data))
	}
}

// TestPollFile_DetectsRotationViaProcRoot exercises the real pollFile host-side
// TestPollFile_DetectsRotationViaProcRoot exercises the real pollFile host-side
// path (resolving rel inside the container root of the PID) across a log
// rotation, which is what the test_log_rotation_handled integration test
// relies on. With the inode of the last read kept (every read path records a
// fresh one), a rotation into a same-size file is still detected.
func TestPollFile_DetectsRotationViaProcRoot(t *testing.T) {
	root := fakeProcRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "var", "log", "auth.log")
	const rel = "var/log/auth.log"

	first := "Jun  5 12:00:00 coi sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
	if err := os.WriteFile(logPath, []byte(first), 0o644); err != nil {
		t.Fatal(err)
	}

	var threats []ThreatEvent
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	const pid = 1

	lw.pollFile(context.Background(), rel, states, pid)
	if len(threats) != 1 {
		t.Fatalf("want 1 threat before rotation, got %d", len(threats))
	}
	if states[rel].inode == 0 {
		t.Fatal("want a non-zero inode recorded after host-side read")
	}

	// Simulate returning from a transient fallback blip: the fix preserves the
	// last-known inode, so mark the state accordingly (inode intact).
	st := states[rel]
	st.usingFallback = true
	states[rel] = st

	// Rotate the way logrotate does: move the old file aside (keeping its inode
	// allocated) then create a fresh file — this GUARANTEES a new inode. A plain
	// remove+recreate can reuse the just-freed inode, which for a same-length
	// file is genuinely indistinguishable from "no change" (same inode, same
	// size) and is not what this test is about.
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	second := "Jun  5 12:00:01 coi sshd[2]: Failed password for a from 2.2.2.2 port 22 ssh2\n"
	if err := os.WriteFile(logPath, []byte(second), 0o644); err != nil {
		t.Fatal(err)
	}

	lw.pollFile(context.Background(), rel, states, pid)
	found := false
	for _, e := range threats {
		if strings.Contains(e.Description, "2.2.2.2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("post-rotation attacker line not detected; threats=%d", len(threats))
	}
}

// signalAllThreads sends SIGURG (handled and ignored by the Go runtime) to
// every thread of this process, so a thread blocked in poll(2) gets EINTR.
func signalAllThreads(t *testing.T) {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		tid, err := strconv.Atoi(task.Name())
		if err != nil {
			continue
		}
		_ = unix.Tgkill(os.Getpid(), tid, unix.SIGURG)
	}
}

// TestInotifyReader_SurvivesSignals checks that the reader keeps running when
// a signal (SIGCHLD from the monitor's incus subprocesses) interrupts poll(2):
// poll is never restarted after a signal, so EINTR must not stop the reader.
func TestInotifyReader_SurvivesSignals(t *testing.T) {
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Skipf("inotify unavailable: %v", err)
	}

	logPath := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.InotifyAddWatch(ifd, logPath, unix.IN_MODIFY); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	events := inotifyReader(ctx, ifd)
	t.Cleanup(func() {
		// Close ifd only after the reader stops, so it can't read the next
		// test's inotify fd once the number is reused.
		cancel()
		for range events {
		}
		unix.Close(ifd)
	})
	for range 50 {
		signalAllThreads(t)
		time.Sleep(10 * time.Millisecond)
	}

	if err := os.WriteFile(logPath, []byte("line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case ev, ok := <-events:
		if !ok {
			t.Fatal("inotify reader stopped after a signal interrupted poll")
		}
		if ev.mask&unix.IN_MODIFY == 0 {
			t.Fatalf("want IN_MODIFY, got mask %#x", ev.mask)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no inotify event after the write")
	}
}

// fakeIncusInfoSelf puts an incus on PATH whose `incus info` reports this
// process, so /proc/<pid>/root/<rel> is the host path /<rel>.
func fakeIncusInfoSelf(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"PID: " + strconv.Itoa(os.Getpid()) + "\"\n"
	if err := os.WriteFile(filepath.Join(bin, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestLogWatcherRun_FallsBackToPollingWhenReaderStops checks that Run keeps
// watching by polling, and reports it, when the inotify reader stops while the
// session is still live.
func TestLogWatcherRun_FallsBackToPollingWhenReaderStops(t *testing.T) {
	// The fake root of this PID: pollFile resolves the log inside it.
	root := fakeProcRootPID(t, os.Getpid())
	logPath := filepath.Join(root, "var", "log", "auth.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	fakeIncusInfoSelf(t)

	oldCandidates, oldInterval, oldReader := logCandidates, logPollInterval, newInotifyReader
	t.Cleanup(func() {
		logCandidates, logPollInterval, newInotifyReader = oldCandidates, oldInterval, oldReader
	})
	logCandidates = []string{"var/log/auth.log"}
	logPollInterval = 50 * time.Millisecond
	newInotifyReader = func(context.Context, int) <-chan inotifyRawEvent {
		ch := make(chan inotifyRawEvent)
		close(ch)
		return ch
	}

	threats := make(chan ThreatEvent, 4)
	errs := make(chan error, 4)
	lw := NewLogWatcher("coi-logwatcher-fallback-test",
		func(e ThreatEvent) { threats <- e },
		func(err error) {
			select {
			case errs <- err:
			default:
			}
		})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lw.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	select {
	case err := <-errs:
		if !strings.Contains(err.Error(), "falling back to") {
			t.Fatalf("want the fallback message, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no fallback message after the reader stopped")
	}

	line := "Jun  5 12:00:00 coi sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
	if err := os.WriteFile(logPath, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-threats:
		if e.Evidence.AuthLog == nil || e.Evidence.AuthLog.Pattern != "ssh_failed_password" {
			t.Fatalf("want ssh_failed_password, got %+v", e.Evidence)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("line written after the fallback was not detected")
	}
}

// TestLogWatcherRun_StopsReaderBeforeClosingFd checks that when Run returns
// its inotify reader has stopped, and that the reader stopped while the fd was
// still open.
func TestLogWatcherRun_StopsReaderBeforeClosingFd(t *testing.T) {
	fakeIncusInfoSelf(t)
	oldCandidates, oldReader := logCandidates, newInotifyReader
	t.Cleanup(func() { logCandidates, newInotifyReader = oldCandidates, oldReader })
	logCandidates = []string{strings.TrimPrefix(filepath.Join(t.TempDir(), "auth.log"), "/")}

	var events <-chan inotifyRawEvent
	fdOpenAtReaderStop := make(chan bool, 1)
	newInotifyReader = func(ctx context.Context, ifd int) <-chan inotifyRawEvent {
		inner := inotifyReader(ctx, ifd)
		out := make(chan inotifyRawEvent)
		go func() {
			defer close(out)
			for ev := range inner {
				out <- ev
			}
			_, err := unix.FcntlInt(uintptr(ifd), unix.F_GETFD, 0)
			fdOpenAtReaderStop <- err == nil
		}()
		events = out
		return out
	}

	lw := NewLogWatcher("coi-logwatcher-stop-test", nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lw.Run(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond) // let Run start the reader
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	if events == nil {
		t.Fatal("Run did not start the inotify reader")
	}
	select {
	case _, ok := <-events:
		if ok {
			t.Fatal("unexpected event after Run returned")
		}
	default:
		t.Fatal("inotify reader still running after Run returned")
	}
	if !<-fdOpenAtReaderStop {
		t.Fatal("Run closed the inotify fd before its reader stopped")
	}
}

// sshLine is an auth.log line matching ssh_failed_password with the given
// client address.
func sshLine(addr string) string {
	return "Jun  5 12:00:00 coi sshd[1]: Failed password for a from " + addr + " port 22 ssh2\n"
}

// fillerOf returns n bytes that match no log pattern.
func fillerOf(n int) string { return strings.Repeat("x", n) }

// pollHost drives lw.pollFile through the host path: pid is this process, so
// /proc/<pid>/root/<rel> is the host path /<rel>.
func pollHost(lw *LogWatcher, rel string, states map[string]logState) {
	lw.pollFile(context.Background(), rel, states, os.Getpid())
}

func TestPollFile_CutNoticeOnce_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	// One matching line before the read window and one inside it: only the
	// newest maxLogRead bytes are read, and the gap is reported once.
	content := sshLine("1.1.1.1") + fillerOf(maxLogRead) + "\n" + sshLine("2.2.2.2")
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 1 || !strings.Contains(threats[0].Description, "2.2.2.2") {
		t.Fatalf("threats = %d, want only the line inside the window", len(threats))
	}
	wantSkipped := strconv.Itoa(len(content) - maxLogRead)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), wantSkipped+" bytes skipped") {
		t.Fatalf("errs = %v, want one cut notice naming %s skipped bytes", errs, wantSkipped)
	}

	// A second over-limit append: the gap is not reported again.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(fillerOf(maxLogRead) + "\n" + sshLine("3.3.3.3")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	pollHost(lw, rel, states)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "3.3.3.3") {
		t.Fatalf("threats = %d, want the newest line found", len(threats))
	}
	if len(errs) != 1 {
		t.Fatalf("errs = %v, want no second cut notice", errs)
	}

	// An append of exactly the limit is not a cut: no notice, and the offset
	// still lands at the end of the file.
	if err := os.WriteFile(logPath, []byte(fillerOf(maxLogRead-1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	states[rel] = logState{}
	pollHost(lw, rel, states)
	if len(errs) != 1 {
		t.Fatalf("errs = %v, want no notice for a read of exactly the limit", errs)
	}
	if states[rel].offset != int64(maxLogRead) {
		t.Errorf("offset = %d, want %d", states[rel].offset, maxLogRead)
	}
}

func TestPollFile_SparseFileCut_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(50 << 20); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("\n"+sshLine("9.9.9.9")), 50<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	pollHost(lw, rel, states)
	if len(threats) != 1 || !strings.Contains(threats[0].Description, "9.9.9.9") {
		t.Fatalf("threats = %v, want the line at the end of the sparse file", threats)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "bytes skipped") {
		t.Fatalf("errs = %v, want one cut notice", errs)
	}
}

func TestPollFile_PartialLineReRead_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}

	line := sshLine("1.1.1.1")
	if err := os.WriteFile(logPath, []byte(strings.TrimSuffix(line, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none before the newline arrives", len(threats))
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	pollHost(lw, rel, states)
	if len(threats) != 1 {
		t.Fatalf("threats = %d, want the completed line once", len(threats))
	}
}

// An unfinished line longer than the read limit must not stall the watcher:
// the read jumps to the newest bytes each poll, and once the line is
// finished the lines after it are found.
func TestPollFile_UnfinishedOverLimit_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	long := strings.Repeat("y", maxLogRead+10)
	if err := os.WriteFile(logPath, []byte(long), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none for the unfinished line", len(threats))
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n" + sshLine("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	pollHost(lw, rel, states)
	if len(threats) != 1 || !strings.Contains(threats[0].Description, "1.1.1.1") {
		t.Fatalf("threats = %v, want the line after the finished long line", threats)
	}
}

func TestPollFile_Shrink_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}

	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")+fillerOf(100)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 1 {
		t.Fatalf("threats = %d, want the first line", len(threats))
	}

	if err := os.WriteFile(logPath, []byte(sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "2.2.2.2") {
		t.Fatalf("threats = %d, want the shorter file read from 0", len(threats))
	}
}

func TestPollFile_RotationOverLimit_Host(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)

	if err := os.Rename(logPath, filepath.Join(dir, "auth.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(fillerOf(maxLogRead)+"\n"+sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "2.2.2.2") {
		t.Fatalf("threats = %d, want the rotated file read from its newest part", len(threats))
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "bytes skipped") {
		t.Fatalf("errs = %v, want one cut notice", errs)
	}
}

// A FIFO or a directory at a log path is skipped with one notice, without a
// fallback call (a tail of a FIFO would block); a regular file later at the
// same path is read again.
func TestPollFile_SkipsNonRegular_Host(t *testing.T) {
	for _, kind := range []string{"fifo", "dir"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "auth.log")
			rel := strings.TrimPrefix(logPath, "/")
			switch kind {
			case "fifo":
				if err := unix.Mkfifo(logPath, 0o644); err != nil {
					t.Skipf("mkfifo: %v", err)
				}
			case "dir":
				if err := os.Mkdir(logPath, 0o755); err != nil {
					t.Fatal(err)
				}
			}

			logPath2 := fakePauseIncus(t)
			var threats []ThreatEvent
			var errs []error
			lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
				func(e error) { errs = append(errs, e) })
			states := map[string]logState{rel: {offset: 5, inode: 7}}

			pollHost(lw, rel, states)
			pollHost(lw, rel, states)
			if len(threats) != 0 {
				t.Fatalf("threats = %d, want none", len(threats))
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "skipping") {
				t.Fatalf("errs = %v, want one skip notice", errs)
			}
			if st := states[rel]; st.offset != 5 || st.inode != 7 {
				t.Errorf("state = %+v, want offset and inode kept", st)
			}
			if b, _ := os.ReadFile(logPath2); len(b) != 0 {
				t.Errorf("incus calls = %q, want none", b)
			}

			// A regular file at the same path resumes the watch.
			if err := os.Remove(logPath); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
				t.Fatal(err)
			}
			pollHost(lw, rel, states)
			if len(threats) != 1 {
				t.Fatalf("threats = %d, want the regular file read", len(threats))
			}
		})
	}
}

// A log that is absent on both paths stays silent and keeps the state.
func TestPollFile_MissingSilent(t *testing.T) {
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 missing" ;;`)
	rel := "var/log/auth.log"

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{rel: {offset: 5, inode: 7}}

	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none", len(threats))
	}
	for _, e := range errs {
		if strings.Contains(e.Error(), "skipping") || strings.Contains(e.Error(), "skipped") {
			t.Fatalf("errs = %v, want no cut or skip notice for a missing log", errs)
		}
	}
	if st := states[rel]; st.offset != 5 || st.inode != 7 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
	if calls, _ := os.ReadFile(logPath); !strings.Contains(string(calls), "coi-log-tail") {
		t.Errorf("incus calls = %q, want the tail exec", calls)
	}
}

// fallbackLog arms the fake incus to run the real tail script on the host.
func fallbackLog(t *testing.T) string {
	t.Helper()
	return fakePauseIncus(t, containerScanArm("sh"))
}

func TestPollFile_Fallback_CutNoticeOnce(t *testing.T) {
	fallbackLog(t)
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")+fillerOf(maxLogRead)+"\n"+sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 1 || !strings.Contains(threats[0].Description, "2.2.2.2") {
		t.Fatalf("threats = %v, want only the line inside the window", threats)
	}
	if len(errs) != 2 || !strings.Contains(errs[1].Error(), "bytes skipped") {
		t.Fatalf("errs = %v, want the fallback transition and one cut notice", errs)
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(fillerOf(maxLogRead) + "\n" + sshLine("3.3.3.3")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "3.3.3.3") {
		t.Fatalf("threats = %d, want the newest line found", len(threats))
	}
	if len(errs) != 2 {
		t.Fatalf("errs = %v, want no second cut notice", errs)
	}
}

// The fallback records a fresh inode, so a rotation into a same-size file is
// detected there too.
func TestPollFile_Fallback_RotationSameSize(t *testing.T) {
	fallbackLog(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	rel := strings.TrimPrefix(logPath, "/")

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}

	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 1 {
		t.Fatalf("threats = %d, want the first line", len(threats))
	}
	if states[rel].inode == 0 {
		t.Fatal("want the fallback to record a fresh inode")
	}

	if err := os.Rename(logPath, filepath.Join(dir, "auth.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "2.2.2.2") {
		t.Fatalf("threats = %d, want the rotated same-size file read", len(threats))
	}
}

// The fallback never copies a whole log to the host: no incus file pull.
func TestPollFile_Fallback_NoFilePull(t *testing.T) {
	logPath := fallbackLog(t)
	file := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(file, "/")
	if err := os.WriteFile(file, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}

	lw := NewLogWatcher("c1", nil, nil)
	lw.pollFile(context.Background(), rel, map[string]logState{}, 0)

	calls, _ := os.ReadFile(logPath)
	if strings.Contains(string(calls), "file pull") {
		t.Errorf("incus calls = %q, want no file pull", calls)
	}
}

// A malformed header (the container chooses these numbers) is refused: the
// state is kept and a later good poll works.
func TestPollFile_Fallback_MalformedHeader(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf 'log 0 file 5 1 9 0\nbroken\n' ;;`)
	rel := "var/log/auth.log"

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{rel: {offset: 3, inode: 9}}

	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none from a bad header", len(threats))
	}
	if st := states[rel]; st.offset != 3 || st.inode != 9 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}

	fallbackLog(t)
	file := filepath.Join(t.TempDir(), "auth.log")
	rel2 := strings.TrimPrefix(file, "/")
	if err := os.WriteFile(file, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	states2 := map[string]logState{}
	lw.pollFile(context.Background(), rel2, states2, 0)
	if len(threats) != 1 {
		t.Fatalf("threats = %d, want the next good poll to work", len(threats))
	}
}

// The container controls the exec output, so the host bounds it: an answer
// over the limit is dropped with one skip notice and the state kept.
func TestPollFile_Fallback_OutputOverLimit(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf 'log 0 file 10 1 0 0\n'; head -c 5000000 /dev/zero ;;`)
	rel := "var/log/auth.log"

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{rel: {offset: 3, inode: 9}}

	lw.pollFile(context.Background(), rel, states, 0)
	lw.pollFile(context.Background(), rel, states, 0)
	var skips int
	for _, e := range errs {
		if strings.Contains(e.Error(), "skipping") {
			skips++
		}
	}
	if skips != 1 {
		t.Fatalf("errs = %v, want exactly one skip notice", errs)
	}
	if st := states[rel]; st.offset != 3 || st.inode != 9 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
}

// A hung exec must not stall the poll: logReadTimeout stops it.
func TestPollFile_Fallback_BoundsHungExec(t *testing.T) {
	old := logReadTimeout
	t.Cleanup(func() { logReadTimeout = old })
	logReadTimeout = 200 * time.Millisecond
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) exec sleep 30 ;;`)
	rel := "var/log/auth.log"

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{rel: {offset: 3, inode: 9}}

	start := time.Now()
	lw.pollFile(context.Background(), rel, states, 0)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %v, want the exec stopped near logReadTimeout", elapsed)
	}
	if st := states[rel]; st.offset != 3 || st.inode != 9 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
}

// Switching host path → fallback → host path loses no line, reports none
// twice, and keeps the cut flag across the state writes.
func TestPollFile_HostFallbackHost_NoLossNoDup(t *testing.T) {
	fallbackLog(t)
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	pid := os.Getpid()

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, pid)

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(sshLine("2.2.2.2")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	lw.pollFile(context.Background(), rel, states, 0)

	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(fillerOf(maxLogRead+200)+"\n"+sshLine("3.3.3.3")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(errs) != 2 || !strings.Contains(errs[1].Error(), "bytes skipped") {
		t.Fatalf("errs = %v, want the transition and one cut notice", errs)
	}

	if err := os.WriteFile(logPath, []byte(sshLine("4.4.4.4")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, pid)

	if len(threats) != 4 {
		t.Fatalf("threats = %d (%v), want each line exactly once", len(threats), threats)
	}
	for i, want := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		if !strings.Contains(threats[i].Description, want) {
			t.Errorf("threat %d = %v, want %s", i, threats[i].Description, want)
		}
	}
}

// TestMonitorPatternsDoNotFlagTheLogTail: the tail command runs in the
// container on every fallback poll; its own command line and the helpers it
// runs must not read as a reverse shell or an environment scan.
func TestMonitorPatternsDoNotFlagTheLogTail(t *testing.T) {
	argv := []string{"sh", "-c", logTailScript, "coi-log-tail", "1048576", "/var/log/auth.log", "0", "0"}
	procs := []Process{{PID: 1, Name: "sh", Command: strings.Join(argv, " "), Argv: argv}}
	if threats := DetectReverseShells(procs); len(threats) != 0 {
		t.Errorf("threats = %+v, want none for the monitor's own log tail", threats)
	}
	if threats := DetectEnvScanning(procs); len(threats) != 0 {
		t.Errorf("threats = %+v, want none for the monitor's own log tail", threats)
	}
	for _, cmd := range []string{
		strings.Join(argv, " "),
		"stat -Lc %s %i /proc/self/fd/3",
		"tail -c +1025 /proc/self/fd/3",
		"head -c 1048576",
	} {
		if name := matchSuspiciousExec(cmd, defaultExecPatterns); name != "" {
			t.Errorf("matchSuspiciousExec(%q) = %s, want none", cmd, name)
		}
	}
}

// The container script answers "other" for a path it will not read: skip
// notice once, state kept.
func TestPollFile_Fallback_OtherSkips(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 other" ;;`)
	rel := "var/log/auth.log"

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{rel: {offset: 3, inode: 9}}

	lw.pollFile(context.Background(), rel, states, 0)
	lw.pollFile(context.Background(), rel, states, 0)
	var skips int
	for _, e := range errs {
		if strings.Contains(e.Error(), "skipping") {
			skips++
		}
	}
	if skips != 1 {
		t.Fatalf("errs = %v, want exactly one skip notice", errs)
	}
	if st := states[rel]; st.offset != 3 || st.inode != 9 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
}

// A symlinked log is read at its target when the target is a regular file;
// a dangling symlink, a FIFO or a directory is skipped with the notice. The
// tail exec runs the real script here.
func TestPollFile_Fallback_SymlinkRule(t *testing.T) {
	for _, kind := range []string{"regular", "dangling", "fifo", "dir"} {
		t.Run(kind, func(t *testing.T) {
			fallbackLog(t)
			dir := t.TempDir()
			rel := strings.TrimPrefix(filepath.Join(dir, "auth.log"), "/")
			switch kind {
			case "regular":
				if err := os.WriteFile(filepath.Join(dir, "target"), []byte(sshLine("9.9.9.9")), 0o644); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(filepath.Join(dir, "target"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "dir":
				if err := os.Mkdir(filepath.Join(dir, "target"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			target := filepath.Join(dir, "target")
			if kind == "dangling" {
				target = filepath.Join(dir, "gone")
			}
			if err := os.Symlink(target, "/"+rel); err != nil {
				t.Fatal(err)
			}

			var threats []ThreatEvent
			var errs []error
			lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
				func(e error) { errs = append(errs, e) })
			lw.pollFile(context.Background(), rel, map[string]logState{}, 0)

			if kind == "regular" {
				if len(threats) != 1 || !strings.Contains(threats[0].Description, "9.9.9.9") {
					t.Fatalf("threats = %v, want the target's line read", threats)
				}
				if n := countContains(errs, "skipping"); n != 0 {
					t.Errorf("skip notices = %d, want none: %v", n, errs)
				}
				return
			}
			if len(threats) != 0 {
				t.Fatalf("threats = %d, want none", len(threats))
			}
			if n := countContains(errs, "skipping"); n != 1 {
				t.Errorf("skip notices = %d, want one: %v", n, errs)
			}
		})
	}
}

// A header whose data did not (fully) arrive is refused: the section is
// incomplete, the log keeps its state, and a later good poll works.
func TestPollFile_Fallback_DataShort(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf 'log 0 file 3000000 1 0 0\n'; head -c 100 /dev/zero ;;`)
	rel := "var/log/auth.log"

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{rel: {offset: 3, inode: 9}}

	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none", len(threats))
	}
	if st := states[rel]; st.offset != 3 || st.inode != 9 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
}

// Two complete lines in one read are reported once each: the offset advances
// past the last newline, not the first.
func TestPollFile_TwoLinesOnePoll_Host(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")+sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}

	var threats []ThreatEvent
	lw := NewLogWatcher("unused", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	pollHost(lw, rel, states)
	if len(threats) != 2 {
		t.Fatalf("threats = %d, want both lines once", len(threats))
	}
	if st := states[rel]; st.offset != int64(len(sshLine("1.1.1.1"))+len(sshLine("2.2.2.2"))) {
		t.Errorf("offset = %d, want the end of the file", st.offset)
	}
	pollHost(lw, rel, states)
	if len(threats) != 2 {
		t.Fatalf("threats = %d, want no repeats on the next poll", len(threats))
	}
}

// The container chooses the header numbers, so every clause that refuses a
// header the script would never print is tested here: a hostile container
// must not be able to push the host offset or the read limit anywhere.
func TestParseLogTailHeader(t *testing.T) {
	for _, tc := range []struct {
		name    string
		header  string
		dataLen int
		wantErr bool
	}{
		{"good", "file 10 7 4 0", 6, false},
		{"good with skipped", "file 100 7 0 90", 100, false},
		{"good empty data", "file 10 7 10 0", 0, false},
		{"six fields", "file 10 7 0 0 9", 10, true},
		{"four fields", "file 10 7 0", 10, true},
		{"wrong word", "tail 10 7 0 0", 10, true},
		{"negative size", "file -1 7 0 0", 0, true},
		{"negative inode", "file 10 -7 0 0", 0, true},
		{"negative start", "file 10 7 -1 0", 0, true},
		{"negative skipped", "file 10 7 0 -1", 10, true},
		{"non-numeric inode", "file 10 x 0 0", 0, true},
		{"start past size", "file 5 7 6 0", 0, true},
		{"data past size", "file 5 7 0 0", 6, true},
		{"data over the limit", "file 3000000 7 0 0", maxLogRead + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parseLogTailHeader([]byte(tc.header), tc.dataLen)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseLogTailHeader(%q) = %+v, want an error", tc.header, c)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLogTailHeader(%q) err = %v", tc.header, err)
			}
		})
	}
}

// execCalls counts the incus calls in a fake-incus call log (the tail script
// spans many lines, its argv0 marker appears once per call). No log at all
// means incus was never called: zero.
func execCalls(t *testing.T, logPath string) int {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	return strings.Count(string(b), "coi-log-tail")
}

// statusListing is a fakePauseIncus arm that answers the status listing
// (`list ... --columns=ns`) with c1 in the given status. An empty status
// leaves Incus not listing the container at all.
func statusListing(status string) string {
	if status == "" {
		return `*"--columns=ns"*) true ;;`
	}
	return `*"--columns=ns"*) echo "c1,` + status + `" ;;`
}

// One poll cycle reads every fallback log through a single incus exec: each
// exec is a full client + daemon + agent round trip, and the cycle runs
// every few seconds for the whole session.
func TestPollCycle_OneExecPerCycle(t *testing.T) {
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 missing"; echo "log 1 missing"; echo "log 2 missing" ;;`)
	rels := []string{"var/log/auth.log", "var/log/syslog", "var/log/audit/audit.log"}

	lw := NewLogWatcher("c1", nil, nil)
	lw.pollCycle(context.Background(), rels, map[string]logState{}, 0)
	if n := execCalls(t, logPath); n != 1 {
		t.Errorf("incus execs = %d, want one for all three logs", n)
	}
}

// TestPollCycle_MixedHostAndFallback checks one cycle answers what the host
// can and asks the container about the rest in ONE exec: the host reads its
// log, stays quiet about a log that is absent, and sends the log it cannot
// resolve to the exec, alone.
func TestPollCycle_MixedHostAndFallback(t *testing.T) {
	root := fakeProcRootPID(t, os.Getpid())
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 missing" ;;`)
	if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostLog := filepath.Join(root, "var", "log", "syslog")
	if err := os.WriteFile(hostLog, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	// A regular file where a directory should be: the host lookup cannot
	// resolve the path, so only the container can say what is there.
	if err := os.WriteFile(filepath.Join(root, "var", "lib"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	rels := []string{"var/log/syslog", "var/log/audit/audit.log", "var/lib/dpkg/status.log"}
	lw.pollCycle(context.Background(), rels, states, os.Getpid())

	if len(threats) != 1 {
		t.Errorf("threats = %d, want the host log read", len(threats))
	}
	if n := execCalls(t, logPath); n != 1 {
		t.Fatalf("incus execs = %d, want one for the log the host could not resolve", n)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "/var/lib/dpkg/status.log") {
		t.Errorf("the exec is missing the log the host could not resolve: %s", b)
	}
	for _, rel := range []string{"var/log/syslog", "var/log/audit/audit.log"} {
		if strings.Contains(string(b), "/"+rel) {
			t.Errorf("the exec carried %s, which the host had already answered: %s", rel, b)
		}
	}
}

// TestPollCycle_AbsentLogNoExec checks a log the host lookup finds absent
// inside a root it can read is answered there: no exec per poll, and nothing
// said. The stock image has no auth.log and no audit.log, so this is the
// common shape of a cycle.
func TestPollCycle_AbsentLogNoExec(t *testing.T) {
	root := fakeProcRootPID(t, os.Getpid())
	if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	calls := fakePauseIncus(t)
	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	rels := []string{"var/log/auth.log", "var/log/syslog", "var/log/audit/audit.log"}
	for i := 0; i < 2; i++ {
		lw.pollCycle(context.Background(), rels, states, os.Getpid())
	}
	if len(errs) != 0 {
		t.Errorf("onError calls: %v, want none: an absent log is not a gap", errs)
	}
	if n := execCalls(t, calls); n != 0 {
		t.Errorf("tail execs = %d, want none: the host says all three are absent", n)
	}
	for _, rel := range rels {
		if st, ok := states[rel]; ok && (st.offset != 0 || st.inode != 0) {
			t.Errorf("state of %s = %+v, want it kept", rel, st)
		}
	}
}

// TestPollCycle_DeadPidUsesExec checks a pid whose root the host cannot open
// at all keeps using the exec: an absent log there says nothing about the
// container, because the host could not look inside it.
func TestPollCycle_DeadPidUsesExec(t *testing.T) {
	calls := fakePauseIncus(t, `*"exec c1 -- sh -c"*) for i in 0 1 2; do echo "log $i missing"; done ;;`)
	lw := NewLogWatcher("c1", nil, nil)
	states := map[string]logState{}
	rels := []string{"var/log/auth.log", "var/log/syslog", "var/log/audit/audit.log"}
	// A pid above any the kernel can hand out: /proc/<pid>/root is not there.
	lw.pollCycle(context.Background(), rels, states, 1<<30)

	if n := execCalls(t, calls); n != 1 {
		t.Fatalf("tail execs = %d, want one for all three logs", n)
	}
	b, _ := os.ReadFile(calls)
	for _, rel := range rels {
		if !strings.Contains(string(b), "/"+rel) {
			t.Errorf("the exec is missing %s: %s", rel, b)
		}
	}
}

// A log that hangs the exec must not drop the logs already read: the output
// that arrived is parsed and applied, the rest keep their state.
func TestPollCycle_PartialOutputApplies(t *testing.T) {
	old := logReadTimeout
	t.Cleanup(func() { logReadTimeout = old })
	logReadTimeout = 200 * time.Millisecond
	fakePauseIncus(t, statusListing("Running"), `*"exec c1 -- sh -c"*) printf 'log 0 file 6 1 0 0\nhello\nlog 0 end\n'; exec sleep 30 ;;`)
	rel0, rel1 := "var/log/auth.log", "var/log/syslog"

	lw := NewLogWatcher("c1", nil, nil)
	states := map[string]logState{rel1: {offset: 7, inode: 3}}
	lw.pollCycle(context.Background(), []string{rel0, rel1}, states, 0)

	if st := states[rel0]; st.offset != 6 {
		t.Errorf("log 0 state = %+v, want the section that arrived applied", st)
	}
	if st := states[rel1]; st.offset != 7 || st.inode != 3 {
		t.Errorf("log 1 state = %+v, want offset and inode kept", st)
	}
}

// The exec's output limit covers every log of the cycle, not the batch as a
// whole: two logs that each carry a full window are both read.
func TestPollCycle_OutputLimitCoversEveryLog(t *testing.T) {
	fallbackLog(t)
	rels := make([]string, 2)
	for i := range rels {
		rels[i] = strings.TrimPrefix(filepath.Join(t.TempDir(), "auth.log"), "/")
		data := strings.Repeat("a\n", maxLogRead) + sshLine("9.9.9.9")
		if err := os.WriteFile("/"+rels[i], []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	lw.pollCycle(context.Background(), rels, map[string]logState{}, 0)
	if len(threats) != 2 {
		t.Errorf("threats = %d, want one per log", len(threats))
	}
}

// A section that does not carry the expected log number desynchronises the
// stream: that log and every later one keep their state.
func TestPollCycle_BadSectionStopsRest(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) printf 'log 0 file 6 1 0 0\nhello\nlog 0 end\nbogus\nlog 1 file 6 1 0 0\nworld\nlog 1 end\n' ;;`)
	rel0, rel1 := "var/log/auth.log", "var/log/syslog"

	lw := NewLogWatcher("c1", nil, nil)
	states := map[string]logState{rel1: {offset: 7, inode: 3}}
	lw.pollCycle(context.Background(), []string{rel0, rel1}, states, 0)

	if st := states[rel0]; st.offset != 6 {
		t.Errorf("log 0 state = %+v, want the good section applied", st)
	}
	if st := states[rel1]; st.offset != 7 || st.inode != 3 {
		t.Errorf("log 1 state = %+v, want offset and inode kept", st)
	}
}

func TestParseLogTailSections(t *testing.T) {
	rels := []string{"a.log", "b.log"}
	for _, tc := range []struct {
		name string
		out  string
		want []tailResult
	}{
		{"missing then file", "log 0 missing\nlog 1 file 4 9 0 0\nabc\nlog 1 end\n", []tailResult{
			{present: true, missing: true},
			{present: true, chunk: logChunk{data: []byte("abc\n"), start: 0, inode: 9, size: 4}},
		}},
		{"other", "log 0 other\nlog 1 missing\n", []tailResult{
			{present: true, other: true},
			{present: true, missing: true},
		}},
		{"empty output", "", nil},
		{"wrong number", "log 1 file 3 9 0 0\nabc\n", []tailResult{{}, {}}},
		{"truncated data", "log 0 file 9 1 0 0\nabc\n", []tailResult{{}, {}}},
		{"bad header", "log 0 file x 1 0 0\n", []tailResult{{}, {}}},
		{"first missing keeps second", "log 0 missing\nlog 1 file 3 5 0 0\nhi\nlog 1 end\n", []tailResult{
			{present: true, missing: true},
			{present: true, chunk: logChunk{data: []byte("hi\n"), start: 0, inode: 5, size: 3}},
		}},
		{"end marker missing", "log 0 file 3 9 0 0\nabc\nlog 1 missing\n", []tailResult{{}, {}}},
		{"unreadable", "log 0 unreadable\nlog 1 missing\n", []tailResult{
			{present: true, unreadable: true},
			{present: true, missing: true},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseLogTailSections([]byte(tc.out), rels)
			if len(tc.want) == 0 {
				if got[0].present || got[1].present {
					t.Fatalf("got %+v, want nothing parsed", got)
				}
				return
			}
			for i := range rels {
				if got[i].present != tc.want[i].present || got[i].missing != tc.want[i].missing ||
					got[i].other != tc.want[i].other || !bytes.Equal(got[i].chunk.data, tc.want[i].chunk.data) ||
					got[i].chunk.start != tc.want[i].chunk.start || got[i].chunk.inode != tc.want[i].chunk.inode {
					t.Errorf("result %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// The real script tails several logs in one exec: every log's lines are
// found and each log's own limit and rotation state apply.
func TestPollCycle_MultiLogRealScript(t *testing.T) {
	logPath := fallbackLog(t)
	dir := t.TempDir()
	rels := []string{}
	for i, addr := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		p := filepath.Join(dir, fmt.Sprintf("log%d", i))
		if err := os.WriteFile(p, []byte(sshLine(addr)), 0o644); err != nil {
			t.Fatal(err)
		}
		rels = append(rels, strings.TrimPrefix(p, "/"))
	}

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	lw.pollCycle(context.Background(), rels, states, 0)

	if len(threats) != 3 {
		t.Fatalf("threats = %d, want one per log", len(threats))
	}
	if n := execCalls(t, logPath); n != 1 {
		t.Errorf("incus execs = %d, want one", n)
	}
	for _, rel := range rels {
		if st := states[rel]; st.offset != int64(len(sshLine("1.1.1.1"))) {
			t.Errorf("%s state = %+v, want the offset at the line end", rel, st)
		}
	}
}

// tailWrapper arms a fake tail earlier in PATH that runs act (a shell
// snippet) before every real tail call: it changes the first log between
// the script's stat and its tail, the race the section framing must survive.
func tailWrapper(t *testing.T, act string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "tail"),
		[]byte("#!/bin/sh\n"+act+"\nexec /usr/bin/tail \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// A log that grows between the script's stat and its tail must not spill
// past its section: every log in the cycle still gets its answer.
func TestPollCycle_GrowthDuringRead(t *testing.T) {
	fallbackLog(t)
	dir := t.TempDir()
	rels := make([]string, 3)
	for i, addr := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		rels[i] = strings.TrimPrefix(filepath.Join(dir, "log"+string(rune('0'+i))), "/")
		if err := os.WriteFile("/"+rels[i], []byte(sshLine(addr)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tailWrapper(t, "echo grown >> /"+rels[0])

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	for i := 0; i < 5; i++ {
		lw.pollCycle(context.Background(), rels, states, 0)
	}
	if len(threats) != 3 {
		t.Fatalf("threats = %d, want one per log despite the growth", len(threats))
	}
	for _, rel := range rels[1:] {
		if st := states[rel]; st.inode == 0 {
			t.Errorf("%s state = %+v, want an answer every cycle", rel, st)
		}
	}
}

// A log truncated between the stat and the tail (copytruncate rotation)
// must not pull the next log's bytes into its section: the next log's line
// is reported once, as its own.
func TestPollCycle_TruncationDuringRead(t *testing.T) {
	fallbackLog(t)
	dir := t.TempDir()
	rel0 := strings.TrimPrefix(filepath.Join(dir, "log0"), "/")
	rel1 := strings.TrimPrefix(filepath.Join(dir, "log1"), "/")
	if err := os.WriteFile("/"+rel0, []byte("0123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/"+rel1, []byte(sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	tailWrapper(t, ": > /"+rel0)

	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	lw.pollCycle(context.Background(), []string{rel0, rel1}, states, 0)
	if len(threats) != 1 {
		t.Fatalf("threats = %d after the first cycle, want log 1 answered at once", len(threats))
	}
	lw.pollCycle(context.Background(), []string{rel0, rel1}, states, 0)

	if len(threats) != 1 {
		t.Fatalf("threats = %d, want log 1's line exactly once", len(threats))
	}
	if !strings.Contains(threats[0].Description, "2.2.2.2") {
		t.Errorf("threat = %v, want log 1's line", threats[0].Description)
	}
}

// A log that cannot be opened loses only its own section: the other logs in
// the cycle are answered, and the unreadable log gets one skip notice.
func TestPollCycle_UnreadableLogOthersAnswered(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores file modes")
	}
	fallbackLog(t)
	dir := t.TempDir()
	rels := make([]string, 3)
	for i, addr := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		rels[i] = strings.TrimPrefix(filepath.Join(dir, "log"+string(rune('0'+i))), "/")
		if err := os.WriteFile("/"+rels[i], []byte(sshLine(addr)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod("/"+rels[0], 0); err != nil {
		t.Fatal(err)
	}

	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	for i := 0; i < 5; i++ {
		lw.pollCycle(context.Background(), rels, states, 0)
	}
	if len(threats) != 2 {
		t.Errorf("threats = %d, want the two readable logs answered", len(threats))
	}
	if n := countContains(errs, "skipping"); n != 1 {
		t.Errorf("skip notices = %d, want one for the unreadable log", n)
	}
	if n := countContains(errs, "falling back"); n != 3 {
		t.Errorf("transition notices = %d, want one per log", n)
	}
}

// countContains counts the errors whose text contains s.
func countContains(errs []error, s string) (n int) {
	for _, e := range errs {
		if strings.Contains(e.Error(), s) {
			n++
		}
	}
	return n
}

// The transition into fallback mode is said once per log even when the log
// never gets an answer that applies (absent, symlink, timeout).
func TestPollCycle_TransitionNoticeOnce(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "dir"} {
		t.Run(kind, func(t *testing.T) {
			fallbackLog(t)
			dir := t.TempDir()
			rel := strings.TrimPrefix(filepath.Join(dir, "auth.log"), "/")
			switch kind {
			case "symlink":
				if err := os.WriteFile(filepath.Join(dir, "t"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, "t"), "/"+rel); err != nil {
					t.Fatal(err)
				}
			case "dir":
				if err := os.Mkdir("/"+rel, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var errs []error
			lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
			states := map[string]logState{}
			for i := 0; i < 5; i++ {
				lw.pollCycle(context.Background(), []string{rel}, states, 0)
			}
			if n := countContains(errs, "falling back"); n != 1 {
				t.Errorf("transition notices = %d, want one in 5 polls", n)
			}
		})
	}
}

// An exec that times out on every poll is a gap in the log: it must be said
// once per log, not stay invisible and not repeat every poll.
func TestPollCycle_TimeoutNoticeOnce(t *testing.T) {
	old := logReadTimeout
	t.Cleanup(func() { logReadTimeout = old })
	logReadTimeout = 100 * time.Millisecond
	fakePauseIncus(t, statusListing("Running"), `*"exec c1 -- sh -c"*) exec sleep 30 ;;`)
	rels := []string{"var/log/auth.log", "var/log/syslog"}

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	for i := 0; i < 5; i++ {
		lw.pollCycle(context.Background(), rels, states, 0)
	}
	if n := countContains(errs, "gave no answer"); n != 2 {
		t.Errorf("no-answer notices = %d, want one per log in 5 polls", n)
	}
}

// The cut notice must be true on the first read of a log that was already
// over the limit: there was no earlier read for it to have "grown since".
func TestPollFile_FirstReadCutWording(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.WriteFile(logPath, []byte(strings.Repeat("a\n", maxLogRead)), 0o644); err != nil {
		t.Fatal(err)
	}
	var errs []error
	lw := NewLogWatcher("unused", nil, func(e error) { errs = append(errs, e) })
	lw.pollFile(context.Background(), rel, map[string]logState{}, os.Getpid())
	if len(errs) != 1 {
		t.Fatalf("errs = %v, want one cut notice", errs)
	}
	if !strings.Contains(errs[0].Error(), "only the newest") || strings.Contains(errs[0].Error(), "since the last read") {
		t.Errorf("cut notice = %v, want wording that is true on a first read", errs[0])
	}
}

// The polling fallback path reads every log through one exec per tick: the
// tick is the hot loop of a non-root coi with monitoring on.
func TestRunPolling_OneExecPerCycle(t *testing.T) {
	old := logPollInterval
	t.Cleanup(func() { logPollInterval = old })
	logPollInterval = 50 * time.Millisecond
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 missing"; echo "log 1 missing"; echo "log 2 missing" ;;`)

	ctx, cancel := context.WithCancel(context.Background())
	lw := NewLogWatcher("c1", nil, nil)
	done := make(chan struct{})
	go func() { lw.runPolling(ctx, map[string]logState{}); close(done) }()
	time.Sleep(180 * time.Millisecond)
	cancel()
	<-done

	b, _ := os.ReadFile(logPath)
	calls := strings.Split(strings.TrimSpace(string(b)), "\n")
	var execs int
	for _, c := range calls {
		if !strings.Contains(c, "coi-log-tail") {
			continue
		}
		execs++
		for _, rel := range logCandidates {
			if !strings.Contains(c, "/"+rel) {
				t.Errorf("exec call is missing %s: %s", rel, c)
			}
		}
	}
	if execs < 2 {
		t.Fatalf("exec calls = %d, want one batched exec per tick", execs)
	}
}

// The watcher's initial read batches all logs into one exec too.
func TestRun_InitialReadBatches(t *testing.T) {
	logPath := fakePauseIncus(t, `*"exec c1 -- sh -c"*) echo "log 0 missing"; echo "log 1 missing"; echo "log 2 missing" ;;`)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	defer func() { cancel(); <-done }()

	lw := NewLogWatcher("c1", nil, nil)
	go func() { lw.Run(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	var b []byte
	for time.Now().Before(deadline) {
		b, _ = os.ReadFile(logPath)
		if strings.Contains(string(b), "coi-log-tail") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(string(b), "coi-log-tail") {
		t.Fatal("no tail exec seen: the initial read did not run")
	}
	for _, rel := range logCandidates {
		if !strings.Contains(string(b), "/"+rel) {
			t.Errorf("the initial exec is missing %s: %s", rel, b)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := execCalls(t, logPath); n != 1 {
		t.Errorf("incus execs = %d, want one for all logs of the initial read", n)
	}
}

// fakeInotifyPipe replaces newInotifyReader with a reader that forwards the
// events sent on the returned channel and closes it when ctx is cancelled.
func fakeInotifyPipe() (func(context.Context, int) <-chan inotifyRawEvent, chan<- inotifyRawEvent) {
	in := make(chan inotifyRawEvent, 8)
	rdr := func(ctx context.Context, _ int) <-chan inotifyRawEvent {
		out := make(chan inotifyRawEvent, 8)
		go func() {
			defer close(out)
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-in:
					out <- ev
				}
			}
		}()
		return out
	}
	return rdr, in
}

// The IN_CREATE handler reads every log through one exec: the event fires on
// a change in the log directory and the cycle it runs must batch, not exec
// per log.
func TestRun_INCREATE_OneExec(t *testing.T) {
	logPath := fallbackLog(t)
	dir := t.TempDir()
	rels := make([]string, 2)
	for i, addr := range []string{"1.1.1.1", "2.2.2.2"} {
		rels[i] = strings.TrimPrefix(filepath.Join(dir, "log"+string(rune('0'+i))), "/")
		if err := os.WriteFile("/"+rels[i], []byte(sshLine(addr)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	oldCandidates, oldBackstop, oldReader := logCandidates, logBackstopInterval, newInotifyReader
	t.Cleanup(func() {
		logCandidates, logBackstopInterval, newInotifyReader = oldCandidates, oldBackstop, oldReader
	})
	logCandidates = rels
	logBackstopInterval = time.Hour
	reader, events := fakeInotifyPipe()
	newInotifyReader = reader

	threats := make(chan ThreatEvent, 4)
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats <- e }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lw.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	for i := 0; i < 2; i++ {
		select {
		case <-threats:
		case <-time.After(5 * time.Second):
			t.Fatalf("threats = %d, want one per log from the initial read", i)
		}
	}
	if n := execCalls(t, logPath); n != 1 {
		t.Fatalf("incus execs = %d, want one for the initial read", n)
	}

	// The directory watch fires with a new line in each log: the cycle it
	// runs is one exec for both. The count is taken the moment both lines
	// arrived, before a second exec could add one.
	for i, addr := range []string{"3.3.3.3", "4.4.4.4"} {
		f, err := os.OpenFile("/"+rels[i], os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(sshLine(addr)); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	events <- inotifyRawEvent{wd: -1, mask: unix.IN_CREATE}
	for i := 0; i < 2; i++ {
		select {
		case <-threats:
		case <-time.After(5 * time.Second):
			t.Fatal("the IN_CREATE cycle found neither new line")
		}
	}
	if n := execCalls(t, logPath); n != 2 {
		t.Errorf("incus execs = %d, want one more batched exec for the IN_CREATE cycle", n)
	}
}

// The backstop tick is the loop a non-root coi uses for the whole session:
// lines that arrive between inotify events must be found, and each tick must
// read every log through one exec.
func TestRun_Backstop_OneExec(t *testing.T) {
	logPath := fallbackLog(t)
	dir := t.TempDir()
	rels := make([]string, 2)
	for i, addr := range []string{"1.1.1.1", "2.2.2.2"} {
		rels[i] = strings.TrimPrefix(filepath.Join(dir, "log"+string(rune('0'+i))), "/")
		if err := os.WriteFile("/"+rels[i], []byte(sshLine(addr)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	oldCandidates, oldBackstop, oldReader := logCandidates, logBackstopInterval, newInotifyReader
	t.Cleanup(func() {
		logCandidates, logBackstopInterval, newInotifyReader = oldCandidates, oldBackstop, oldReader
	})
	logCandidates = rels
	logBackstopInterval = time.Second
	reader, _ := fakeInotifyPipe()
	newInotifyReader = reader

	threats := make(chan ThreatEvent, 8)
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats <- e }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { lw.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	for i := 0; i < 2; i++ {
		select {
		case <-threats:
		case <-time.After(5 * time.Second):
			t.Fatal("the initial read found no threats")
		}
	}
	if n := execCalls(t, logPath); n != 1 {
		t.Fatalf("incus execs = %d, want one for the initial read", n)
	}

	// Lines written without any inotify event: only the backstop can find
	// them. The count is taken the moment they arrive, one backstop period
	// before the next tick could add an exec.
	for i, addr := range []string{"3.3.3.3", "4.4.4.4"} {
		f, err := os.OpenFile("/"+rels[i], os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(sshLine(addr)); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-threats:
		case <-time.After(5 * time.Second):
			t.Fatal("lines written between events were not found by the backstop")
		}
	}
	if n := execCalls(t, logPath); n != 2 {
		t.Errorf("incus execs = %d, want one batched exec for the backstop cycle", n)
	}
}

// A container that cannot answer at all is no gap in a log: it writes no
// logs. Incus not listing it (deleted) or listing it not running (stopped,
// frozen) keeps the watcher quiet, whatever the exec answered.
func TestPollFallback_QuietWhenContainerCannotAnswer(t *testing.T) {
	for _, tc := range []struct{ name, status string }{
		{"stopped", "Stopped"},
		{"frozen", "Frozen"},
		{"deleted", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakePauseIncus(t, statusListing(tc.status),
				`*"exec c1 -- sh -c"*) echo "Error: cannot exec into the container" >&2; exit 1 ;;`)
			var errs []error
			lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
			lw.pollCycle(context.Background(), logCandidates, map[string]logState{}, 0)
			if n := countContains(errs, "no answer"); n != 0 {
				t.Errorf("no-answer notices = %d, want none for a %s container: %v", n, tc.name, errs)
			}
		})
	}
}

// A container that dies mid-exec still gives the answers that arrived: they
// are applied, and the logs left without one stay quiet.
func TestPollFallback_QuietStillAppliesArrivedAnswers(t *testing.T) {
	old := logReadTimeout
	t.Cleanup(func() { logReadTimeout = old })
	logReadTimeout = 200 * time.Millisecond
	fakePauseIncus(t, statusListing(""),
		`*"exec c1 -- sh -c"*) printf 'log 0 file 6 1 0 0\nhello\nlog 0 end\n'; exec sleep 30 ;;`)
	rel0, rel1 := "var/log/auth.log", "var/log/syslog"

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{rel1: {offset: 7, inode: 3}}
	lw.pollCycle(context.Background(), []string{rel0, rel1}, states, 0)

	if st := states[rel0]; st.offset != 6 {
		t.Errorf("log 0 state = %+v, want the section that arrived applied", st)
	}
	if n := countContains(errs, "no answer"); n != 0 {
		t.Errorf("no-answer notices = %d, want none for a container that cannot answer: %v", n, errs)
	}
}

// A hung incus daemon must not stall the poll: the status lookup after the
// failed exec takes the tail's own limit, and the gap is still said.
func TestPollFallback_HungDaemonStillReports(t *testing.T) {
	old := logReadTimeout
	t.Cleanup(func() { logReadTimeout = old })
	logReadTimeout = 100 * time.Millisecond
	fakePauseIncus(t,
		`*"--columns=ns"*) exec sleep 30 ;;`,
		`*"exec c1 -- sh -c"*) exec sleep 30 ;;`)

	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	start := time.Now()
	for i := 0; i < 2; i++ {
		lw.pollCycle(context.Background(), logCandidates, states, 0)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %v, want each hung lookup stopped near logReadTimeout", elapsed)
	}
	if n := countContains(errs, "no answer"); n != len(logCandidates) {
		t.Errorf("no-answer notices = %d, want one per log: %v", n, errs)
	}
}

// One cycle without an answer is no gap: the offset is kept, so the next
// answer carries those lines too. The notice waits for a second cycle in a
// row without one, and an answer starts the count again.
func TestPollFallback_OneMissIsNoGap(t *testing.T) {
	failing := `*"exec c1 -- sh -c"*) echo "Error: agent disconnected" >&2; exit 1 ;;`
	answering := `*"exec c1 -- sh -c"*) printf 'log 0 missing\n' ;;`
	rel := "var/log/auth.log"

	fakePauseIncus(t, statusListing("Running"), failing)
	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	lw.pollCycle(context.Background(), []string{rel}, states, 0)
	if n := countContains(errs, "no answer"); n != 0 {
		t.Fatalf("no-answer notices = %d, want none for the first missed cycle: %v", n, errs)
	}

	fakePauseIncus(t, statusListing("Running"), answering)
	lw.pollCycle(context.Background(), []string{rel}, states, 0)
	fakePauseIncus(t, statusListing("Running"), failing)
	lw.pollCycle(context.Background(), []string{rel}, states, 0)
	if n := countContains(errs, "no answer"); n != 0 {
		t.Errorf("no-answer notices = %d, want none: the answer in between cleared the miss: %v", n, errs)
	}
}

// A cycle the host path answers ends a run of missed cycles, whatever the
// answer is: a miss before it and a miss after it are not two in a row.
func TestPollCycle_HostAnswerClearsMiss(t *testing.T) {
	const rel = "var/log/syslog"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"read", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("a\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"not regular", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"absent", func(*testing.T, string) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fakeProcRootPID(t, os.Getpid())
			if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, filepath.Join(root, rel))
			calls := fakePauseIncus(t, statusListing("Running"),
				`*"exec c1 -- sh -c"*) echo "Error: agent disconnected" >&2; exit 1 ;;`)
			var errs []error
			lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
			states := map[string]logState{}
			for _, pid := range []int{0, os.Getpid(), 0} {
				lw.pollCycle(context.Background(), []string{rel}, states, pid)
			}
			if n := execCalls(t, calls); n != 2 {
				t.Fatalf("tail execs = %d, want one for each cycle without the host path", n)
			}
			if n := countContains(errs, "no answer"); n != 0 {
				t.Errorf("no-answer notices = %d, want none: the host answered in between: %v", n, errs)
			}
		})
	}
}

// A cycle in which the container cannot answer starts the count again: a miss
// before a pause and a miss after it are not two in a row.
func TestPollFallback_PausedClearsMiss(t *testing.T) {
	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	for _, status := range []string{"Running", "Frozen", "Running"} {
		fakePauseIncus(t, statusListing(status),
			`*"exec c1 -- sh -c"*) echo "Error: agent disconnected" >&2; exit 1 ;;`)
		lw.pollCycle(context.Background(), logCandidates, states, 0)
	}
	if n := countContains(errs, "no answer"); n != 0 {
		t.Errorf("no-answer notices = %d, want none: the pause came in between: %v", n, errs)
	}
}

// The session can end while the status lookup runs: that failure says nothing
// about the container, so no log of the cycle is a gap even where the log
// already missed the cycle before.
func TestPollFallback_CancelDuringLookupQuiet(t *testing.T) {
	failing := `*"exec c1 -- sh -c"*) echo "Error: agent disconnected" >&2; exit 1 ;;`
	fakePauseIncus(t, statusListing("Running"), failing)
	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	states := map[string]logState{}
	lw.pollCycle(context.Background(), logCandidates, states, 0)

	fakePauseIncus(t, `*"--columns=ns"*) exec sleep 5 ;;`, failing)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(500 * time.Millisecond)
		cancel()
	}()
	lw.pollCycle(ctx, logCandidates, states, 0)
	if n := countContains(errs, "no answer"); n != 0 {
		t.Errorf("no-answer notices = %d, want none when the session ends: %v", n, errs)
	}
}

// A session end cancels the exec mid-flight: the logs keep their state and
// no gap is reported.
func TestPollFallback_CancelledQuiet(t *testing.T) {
	fakePauseIncus(t, `*"exec c1 -- sh -c"*) exec sleep 5 ;;`)
	var errs []error
	lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	lw.pollCycle(ctx, logCandidates, map[string]logState{}, 0)
	if n := countContains(errs, "no answer"); n != 0 {
		t.Errorf("no-answer notices = %d, want none when the session ends: %v", n, errs)
	}
}

// A tail exec that fails in a running container is a gap in every log of the
// cycle: the notice stays, once per log.
func TestPollCycle_ExecFailureNoticeOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		pid  int
	}{
		{"no pid", 0},
		{"root does not open", 1 << 30}, // above any pid the kernel hands out
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakePauseIncus(t, statusListing("Running"), `*"exec c1 -- sh -c"*) echo "Error: agent disconnected" >&2; exit 1 ;;`)
			rels := []string{"var/log/auth.log", "var/log/syslog"}

			var errs []error
			lw := NewLogWatcher("c1", nil, func(e error) { errs = append(errs, e) })
			states := map[string]logState{}
			for i := 0; i < 5; i++ {
				lw.pollCycle(context.Background(), rels, states, tc.pid)
			}
			if n := countContains(errs, "gave no answer"); n != 2 {
				t.Errorf("no-answer notices = %d, want one per log in 5 polls", n)
			}
		})
	}
}

// A log that shrinks on the fallback path restarts at 0, as on the host path.
func TestPollFile_Fallback_Shrink(t *testing.T) {
	fallbackLog(t)
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")+fillerOf(100)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var threats []ThreatEvent
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) }, nil)
	states := map[string]logState{}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 1 {
		t.Fatalf("threats = %d, want the first line", len(threats))
	}
	if err := os.WriteFile(logPath, []byte(sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 0)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "2.2.2.2") {
		t.Fatalf("threats = %d, want the shorter file read from 0", len(threats))
	}
}

// A log that grows while the host path reads it cannot make the read exceed
// the per-poll limit: the LimitReader is what bounds it.
func TestReadFileChunk_GrowthDuringRead(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(logPath, []byte(strings.Repeat("a\n", maxLogRead/2)), 0o644); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	go func() {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		chunk := strings.Repeat("b\n", 1<<19)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := f.WriteString(chunk); err != nil {
				return
			}
		}
	}()
	defer close(stop)

	for i := 0; i < 50; i++ {
		c, err := readFileChunk(logPath, logState{})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.data) > maxLogRead {
			t.Fatalf("read %d bytes, want at most %d", len(c.data), maxLogRead)
		}
	}
}

// fakeRecordingIncus puts an incus on PATH that fails every call and appends
// each call's arguments to a file; the returned path exists once incus has
// been called at all.
func fakeRecordingIncus(t *testing.T) string {
	t.Helper()
	calls := filepath.Join(t.TempDir(), "incus-calls")
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"$*\" >> " + calls + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return calls
}

// TestAddInotifyWatchesResolvesInsideContainerRoot checks the log watches
// land on the inode the container sees: a write to the resolved target
// fires, a write to a same-named file beside the fake root does not.
func TestAddInotifyWatchesResolvesInsideContainerRoot(t *testing.T) {
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Skipf("inotify unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := inotifyReader(ctx, ifd)
	t.Cleanup(func() {
		cancel()
		for range events {
		}
		unix.Close(ifd)
	})

	oldCandidates := logCandidates
	t.Cleanup(func() { logCandidates = oldCandidates })
	logCandidates = []string{"var/log/auth.log"}

	t.Run("log file behind a symlink", func(t *testing.T) {
		root := fakeProcRoot(t)
		dir := filepath.Dir(root)
		if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "var", "log"), 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, "var", "log", "real.log")
		if err := os.WriteFile(target, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		beside := filepath.Join(dir, "var", "log", "auth.log")
		if err := os.WriteFile(beside, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/log/real.log", filepath.Join(root, "var", "log", "auth.log")); err != nil {
			t.Fatal(err)
		}

		wdToRel, _ := addInotifyWatches(ifd, 1)
		if len(wdToRel) == 0 {
			t.Fatal("no log watch was added")
		}

		if err := os.WriteFile(beside, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		select {
		case ev := <-events:
			t.Fatalf("a write beside the container root fired an event: %+v", ev)
		case <-time.After(300 * time.Millisecond):
		}

		if err := os.WriteFile(target, []byte("y\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		select {
		case ev, ok := <-events:
			if !ok || ev.mask&unix.IN_MODIFY == 0 {
				t.Fatalf("want IN_MODIFY for the in-root write, got %+v (open %v)", ev, ok)
			}
			if wdToRel[ev.wd] != "var/log/auth.log" {
				t.Errorf("event wd %d maps to %q, want var/log/auth.log", ev.wd, wdToRel[ev.wd])
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no event for the write to the in-root target")
		}
	})

	t.Run("var/log behind a symlink", func(t *testing.T) {
		root := fakeProcRoot(t)
		if err := os.MkdirAll(filepath.Join(root, "var"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "log-data"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "log-data", "auth.log"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/log-data", filepath.Join(root, "var", "log")); err != nil {
			t.Fatal(err)
		}

		wdToRel, dirWd := addInotifyWatches(ifd, 1)
		if dirWd < 0 {
			t.Fatal("the directory watch was not added")
		}
		found := false
		for _, rel := range wdToRel {
			if rel == "var/log/auth.log" {
				found = true
			}
		}
		if !found {
			t.Fatalf("the log behind the symlinked directory was not watched: %v", wdToRel)
		}

		if err := os.WriteFile(filepath.Join(root, "log-data", "new.log"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			select {
			case ev, ok := <-events:
				if !ok {
					t.Fatal("the inotify reader stopped")
				}
				if ev.wd == dirWd && ev.mask&unix.IN_CREATE != 0 {
					return
				}
			case <-time.After(time.Until(deadline)):
				t.Fatal("no IN_CREATE for a file created in the resolved log directory")
			}
		}
	})

	t.Run("log on its own mount", func(t *testing.T) {
		dir := ownMountDir(t, "coi-watchtest")
		target := filepath.Join(dir, "auth.log")
		if err := os.WriteFile(target, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		rel := "dev/shm/" + filepath.Base(dir) + "/auth.log"
		oldCandidates := logCandidates
		t.Cleanup(func() { logCandidates = oldCandidates })
		logCandidates = []string{rel}

		wdToRel, _ := addInotifyWatches(ifd, os.Getpid())
		if len(wdToRel) == 0 {
			t.Fatal("the own-mount log was not watched")
		}

		if err := os.WriteFile(target, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			select {
			case ev, ok := <-events:
				if !ok {
					t.Fatal("the inotify reader stopped")
				}
				if ev.mask&unix.IN_MODIFY != 0 && wdToRel[ev.wd] == rel {
					return
				}
			case <-time.After(time.Until(deadline)):
				t.Fatal("no IN_MODIFY for a write to the own-mount log")
			}
		}
	})
}

// TestPollFile_ResolvesInsideContainerRoot checks pollFile reads the log the
// container sees: a threat line in the resolved target is found, the same
// line in a same-named file beside the fake root is not. The failing fake
// incus keeps the tail fallback from adding anything.
func TestPollFile_ResolvesInsideContainerRoot(t *testing.T) {
	root := fakeProcRoot(t)
	dir := filepath.Dir(root)
	fakeRecordingIncus(t)

	if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "var", "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "var", "log", "real.log")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/log/real.log", filepath.Join(root, "var", "log", "auth.log")); err != nil {
		t.Fatal(err)
	}
	beside := filepath.Join(dir, "var", "log", "auth.log")
	if err := os.WriteFile(beside, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	const line = "Jun  5 12:00:00 coi sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
	var got []ThreatEvent
	lw := NewLogWatcher("unused", func(e ThreatEvent) { got = append(got, e) }, nil)
	states := map[string]logState{}
	const rel = "var/log/auth.log"

	lw.pollFile(context.Background(), rel, states, 1)
	if len(got) != 0 {
		t.Fatalf("threats before any line: %v", got)
	}

	if err := os.WriteFile(beside, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 1)
	if len(got) != 0 {
		t.Errorf("a line in a file beside the container root was read: %v", got)
	}

	if err := os.WriteFile(target, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	lw.pollFile(context.Background(), rel, states, 1)
	if len(got) != 1 || got[0].Evidence.AuthLog.Pattern != "ssh_failed_password" {
		t.Errorf("the line in the resolved target was not read: %v", got)
	}
}

// TestPollFile_SymlinkReadAtTarget_Host checks the host path reads a symlinked
// log at its target and keeps following it: the lookup resolved the symlink
// inside the container root, so the target is the file the container writes.
func TestPollFile_SymlinkReadAtTarget_Host(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.log")
	logPath := filepath.Join(dir, "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.WriteFile(target, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, logPath); err != nil {
		t.Fatal(err)
	}

	calls := fakePauseIncus(t)
	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	pollHost(lw, rel, states)
	if len(threats) != 1 || !strings.Contains(threats[0].Description, "1.1.1.1") {
		t.Fatalf("threats = %v, want the target's line", threats)
	}
	if err := os.WriteFile(target, []byte(sshLine("1.1.1.1")+sshLine("2.2.2.2")), 0o644); err != nil {
		t.Fatal(err)
	}
	pollHost(lw, rel, states)
	if len(threats) != 2 || !strings.Contains(threats[1].Description, "2.2.2.2") {
		t.Fatalf("threats = %v, want the second line of the target", threats)
	}
	if len(errs) != 0 {
		t.Errorf("onError calls: %v", errs)
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Errorf("incus calls = %q, want none: the host path read the target", b)
	}
}

// A dangling symlink is not a log. The resolving lookup cannot follow it, so
// the path is looked up again with the link left alone: it is there, so it
// dangles, and the skip notice comes from the host path with no exec.
func TestPollFile_DanglingSymlinkSkip(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.Symlink(filepath.Join(dir, "gone.log"), logPath); err != nil {
		t.Fatal(err)
	}

	calls := fakePauseIncus(t)
	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	pollHost(lw, rel, states)
	pollHost(lw, rel, states)
	if len(threats) != 0 {
		t.Fatalf("threats = %d, want none", len(threats))
	}
	if n := countContains(errs, "skipping"); n != 1 {
		t.Errorf("skip notices = %d, want one for two polls: %v", n, errs)
	}
	if st := states[rel]; st.offset != 0 || st.inode != 0 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
	if n := execCalls(t, calls); n != 0 {
		t.Errorf("tail execs = %d, want none: the host sees the dangling link", n)
	}
}

// A log created between the two host lookups, as a rotation does, is no
// dangling symlink: that poll says nothing and runs no exec, and the next one
// reads the log.
func TestPollFile_CreatedBetweenLookups(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	old := openat2
	t.Cleanup(func() { openat2 = old })
	lookups := 0
	openat2 = func(dirfd int, path string, how *unix.OpenHow) (int, error) {
		lookups++
		fd, err := old(dirfd, path, how)
		if lookups == 1 {
			if werr := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); werr != nil {
				t.Error(werr)
			}
		}
		return fd, err
	}

	calls := fakePauseIncus(t)
	var threats []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { threats = append(threats, e) },
		func(e error) { errs = append(errs, e) })
	states := map[string]logState{}

	pollHost(lw, rel, states)
	if len(threats) != 0 || lookups != 2 {
		t.Fatalf("threats = %d, lookups = %d, want the log to appear only for the second lookup", len(threats), lookups)
	}
	pollHost(lw, rel, states)
	if len(threats) != 1 {
		t.Errorf("threats = %d, want the new log read by the next poll", len(threats))
	}
	if len(errs) != 0 {
		t.Errorf("onError calls: %v, want none for a log that just appeared", errs)
	}
	if n := execCalls(t, calls); n != 0 {
		t.Errorf("tail execs = %d, want none", n)
	}
}

// TestPollFile_SkipsNonRegularFile checks a log path that resolved to a FIFO,
// a directory or a dangling symlink returns at once and says so once: it is
// not read on the host, where a FIFO can block the poll, and the tail exec
// would answer the same "other", so no exec runs either.
func TestPollFile_SkipsNonRegularFile(t *testing.T) {
	for _, kind := range []string{"fifo", "directory", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			root := fakeProcRoot(t)
			if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
				t.Fatal(err)
			}
			const rel = "var/log/auth.log"
			target := filepath.Join(root, "var", "log", kind)
			switch kind {
			case "fifo":
				if err := unix.Mkfifo(target, 0o644); err != nil {
					t.Skipf("mkfifo: %v", err)
				}
			case "directory":
				if err := os.MkdirAll(target, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("/var/log/"+kind, filepath.Join(root, "var", "log", "auth.log")); err != nil {
				t.Fatal(err)
			}

			calls := fakeRecordingIncus(t)
			var errs []error
			lw := NewLogWatcher("unused",
				func(ThreatEvent) { t.Error("a threat was raised for a non-regular log") },
				func(err error) { errs = append(errs, err) })
			states := map[string]logState{}

			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := 0; i < 2; i++ {
					lw.pollFile(context.Background(), rel, states, 1)
				}
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("pollFile did not return from a %s", kind)
			}
			if n := countContains(errs, "skipping"); n != 1 {
				t.Errorf("skip notices = %d, want one for two polls: %v", n, errs)
			}
			if _, err := os.Stat(calls); err == nil {
				t.Error("the tail exec ran for a non-regular log")
			}
			if st := states[rel]; st.offset != 0 || st.inode != 0 {
				t.Errorf("state = %+v, want offset and inode kept", st)
			}
		})
	}
}

// TestPollFile_FallsBackWithoutOpenat2 checks a kernel without openat2 keeps
// the tail-exec fallback: the transition is reported once and the line
// arrives through the exec.
func TestPollFile_FallsBackWithoutOpenat2(t *testing.T) {
	old := openat2
	t.Cleanup(func() { openat2 = old })
	openat2 = func(int, string, *unix.OpenHow) (int, error) { return -1, unix.ENOSYS }
	calls := fallbackLog(t)

	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	rel := strings.TrimPrefix(logPath, "/")
	if err := os.WriteFile(logPath, []byte(sshLine("1.1.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}

	var got []ThreatEvent
	var errs []error
	lw := NewLogWatcher("c1", func(e ThreatEvent) { got = append(got, e) },
		func(err error) { errs = append(errs, err) })
	states := map[string]logState{}

	lw.pollFile(context.Background(), rel, states, 1)
	if len(got) != 1 || got[0].Evidence.AuthLog.Pattern != "ssh_failed_password" {
		t.Fatalf("the line did not arrive through the tail exec: %v", got)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "host-side read unavailable") {
		t.Errorf("fallback messages: %v", errs)
	}
	lw.pollFile(context.Background(), rel, states, 1)
	if len(errs) != 1 {
		t.Errorf("the fallback message repeated: %v", errs)
	}
	if n := execCalls(t, calls); n != 2 {
		t.Errorf("tail execs = %d, want one per poll", n)
	}
}

// TestPollFile_OwnMountNoExec checks a log on its own mount is read on the
// host: the poll raises the threat and never calls incus, which would tail
// the log through the daemon on every poll.
func TestPollFile_OwnMountNoExec(t *testing.T) {
	dir := ownMountDir(t, "coi-polltest")
	calls := fakeRecordingIncus(t)

	rel, err := filepath.Rel("/", dir)
	if err != nil {
		t.Fatal(err)
	}
	rel = rel + "/auth.log"
	const line = "Jun  5 12:00:00 coi sshd[1]: Failed password for a from 1.1.1.1 port 22 ssh2\n"
	if err := os.WriteFile(filepath.Join(dir, "auth.log"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}

	var got []ThreatEvent
	var errs []error
	lw := NewLogWatcher("unused", func(e ThreatEvent) { got = append(got, e) }, func(err error) { errs = append(errs, err) })
	states := map[string]logState{}
	lw.pollFile(context.Background(), rel, states, os.Getpid())

	if len(got) != 1 || got[0].Evidence.AuthLog.Pattern != "ssh_failed_password" {
		t.Fatalf("the own-mount line was not read: %v", got)
	}
	if len(errs) != 0 {
		t.Errorf("onError calls: %v", errs)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Error("incus ran for a log on its own mount")
	}
}

// TestPollFile_RefusesPseudoFS checks a log path that resolves onto procfs is
// skipped once: it is not read on the host, and the tail exec would meet the
// same unreadable file, so no exec runs.
func TestPollFile_RefusesPseudoFS(t *testing.T) {
	calls := fakeRecordingIncus(t)
	var errs []error
	lw := NewLogWatcher("unused",
		func(ThreatEvent) { t.Error("a threat was raised for a procfs log") },
		func(err error) { errs = append(errs, err) })
	states := map[string]logState{}
	for i := 0; i < 2; i++ {
		lw.pollFile(context.Background(), "proc/version", states, os.Getpid())
	}

	if n := countContains(errs, "skipping"); n != 1 {
		t.Errorf("skip notices = %d, want one for two polls: %v", n, errs)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Error("the tail exec ran for a procfs log")
	}
	if st := states["proc/version"]; st.offset != 0 || st.inode != 0 {
		t.Errorf("state = %+v, want offset and inode kept", st)
	}
}

// TestLogWatcherCloseFds checks the log watch pass and the host read close
// every descriptor they open, on success and on the refused-target paths.
func TestLogWatcherCloseFds(t *testing.T) {
	t.Run("watch pass and log read", func(t *testing.T) {
		root := fakeProcRoot(t)
		if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "var", "log", "auth.log"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		oldCandidates := logCandidates
		t.Cleanup(func() { logCandidates = oldCandidates })
		logCandidates = []string{"var/log/auth.log", "var/log/syslog"} // syslog missing

		ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			t.Skipf("inotify unavailable: %v", err)
		}
		defer unix.Close(ifd)
		before := countOpenFds(t)
		addInotifyWatches(ifd, 1)
		if after := countOpenFds(t); after != before {
			t.Errorf("the watch pass left fds behind: %d before, %d after", before, after)
		}

		lw := NewLogWatcher("test", nil, nil)
		states := map[string]logState{}
		before = countOpenFds(t)
		lw.pollFile(context.Background(), "var/log/auth.log", states, 1)
		if after := countOpenFds(t); after != before {
			t.Errorf("a log poll left fds behind: %d before, %d after", before, after)
		}
	})

	t.Run("procfs poll", func(t *testing.T) {
		lw := NewLogWatcher("test", nil, nil)
		states := map[string]logState{}
		before := countOpenFds(t)
		lw.pollFile(context.Background(), "proc/version", states, os.Getpid())
		if after := countOpenFds(t); after != before {
			t.Errorf("a procfs poll left fds behind: %d before, %d after", before, after)
		}
	})

	t.Run("dangling link poll", func(t *testing.T) {
		root := fakeProcRoot(t)
		if err := os.MkdirAll(filepath.Join(root, "var", "log"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/log/gone.log", filepath.Join(root, "var", "log", "auth.log")); err != nil {
			t.Fatal(err)
		}
		lw := NewLogWatcher("test", nil, nil)
		states := map[string]logState{}
		before := countOpenFds(t)
		lw.pollFile(context.Background(), "var/log/auth.log", states, 1)
		if after := countOpenFds(t); after != before {
			t.Errorf("a dangling-link poll left fds behind: %d before, %d after", before, after)
		}
	})
}
