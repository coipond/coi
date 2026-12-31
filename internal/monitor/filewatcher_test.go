package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestSensitiveFilesTable verifies the sensitiveFiles table is self-consistent:
// every entry has a non-empty rel path, at least one level set, and the correct
// category for its type.
func TestSensitiveFilesTable(t *testing.T) {
	for _, sf := range sensitiveFiles {
		if sf.rel == "" {
			t.Errorf("sensitiveFile with empty rel path")
		}
		if sf.openLevel == "" && sf.writeLevel == "" {
			t.Errorf("sensitiveFile %q has neither openLevel nor writeLevel set", sf.rel)
		}
		if sf.openLevel != "" && sf.openTitle == "" {
			t.Errorf("sensitiveFile %q has openLevel but no openTitle", sf.rel)
		}
		if sf.writeLevel != "" && sf.writeTitle == "" {
			t.Errorf("sensitiveFile %q has writeLevel but no writeTitle", sf.rel)
		}
		if sf.category == "" {
			t.Errorf("sensitiveFile %q has no category", sf.rel)
		}
	}
}

// TestSensitiveFilesThreatLevels checks specific files have the expected levels.
func TestSensitiveFilesThreatLevels(t *testing.T) {
	fileMap := make(map[string]*monitoredFile)
	for i := range sensitiveFiles {
		fileMap[sensitiveFiles[i].rel] = &sensitiveFiles[i]
	}

	cases := []struct {
		rel        string
		openLevel  ThreatLevel
		writeLevel ThreatLevel
	}{
		{"etc/shadow", ThreatLevelHigh, ThreatLevelCritical},
		{"etc/sudoers", "", ThreatLevelCritical},
		{"root/.ssh/authorized_keys", "", ThreatLevelCritical},
		{"etc/passwd", "", ThreatLevelHigh},
		{"etc/gshadow", ThreatLevelHigh, ThreatLevelHigh},
	}

	for _, tc := range cases {
		sf, ok := fileMap[tc.rel]
		if !ok {
			t.Errorf("expected %q in sensitiveFiles, not found", tc.rel)
			continue
		}
		if sf.openLevel != tc.openLevel {
			t.Errorf("%q openLevel: got %q, want %q", tc.rel, sf.openLevel, tc.openLevel)
		}
		if sf.writeLevel != tc.writeLevel {
			t.Errorf("%q writeLevel: got %q, want %q", tc.rel, sf.writeLevel, tc.writeLevel)
		}
	}
}

// TestMarkMaskOnlyFdEvents checks every mark mask holds only events that
// carry an fd: fanotify_mark refuses any other event with EINVAL in a group
// without FAN_REPORT_FID, so the file would never be watched.
func TestMarkMaskOnlyFdEvents(t *testing.T) {
	for _, perm := range []bool{false, true} {
		for i := range sensitiveFiles {
			sf := &sensitiveFiles[i]
			mask := sf.markMask(perm)
			if extra := mask &^ (unix.FAN_OPEN | unix.FAN_OPEN_PERM | unix.FAN_CLOSE_WRITE); extra != 0 {
				t.Errorf("%q mark mask has events without an fd: %#x", sf.rel, extra)
			}
			open := uint64(unix.FAN_OPEN)
			if perm && sf.authRead {
				open = unix.FAN_OPEN_PERM
			}
			if sf.openLevel != "" && mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM) != open {
				t.Errorf("%q (perm %v) open mask %#x, want %#x", sf.rel, perm, mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM), open)
			}
			if sf.writeLevel != "" && mask&unix.FAN_CLOSE_WRITE == 0 {
				t.Errorf("%q has writeLevel but no FAN_CLOSE_WRITE", sf.rel)
			}
		}
	}
}

// TestSensitiveFileThreatEvidence verifies that Evidence.String() formats the
// SensitiveFile evidence correctly for deduplication.
func TestSensitiveFileThreatEvidence(t *testing.T) {
	ev := Evidence{
		SensitiveFile: &SensitiveFileThreat{
			Path:   "etc/shadow",
			Access: "read",
			Pid:    12345,
		},
	}
	got := ev.String()
	want := "file:etc/shadow:read"
	if got != want {
		t.Errorf("Evidence.String() = %q, want %q", got, want)
	}
}

// TestSensitiveFileThreatEvidenceWrite verifies write access formats correctly.
func TestSensitiveFileThreatEvidenceWrite(t *testing.T) {
	ev := Evidence{
		SensitiveFile: &SensitiveFileThreat{
			Path:   "etc/sudoers",
			Access: "write",
			Pid:    99,
		},
	}
	got := ev.String()
	want := "file:etc/sudoers:write"
	if got != want {
		t.Errorf("Evidence.String() = %q, want %q", got, want)
	}
}

// TestFileWatcherFireEmitsThreatEvent verifies that FileWatcher.fire() constructs
// a properly-formed ThreatEvent and delivers it via onThreat.
func TestFileWatcherFireEmitsThreatEvent(t *testing.T) {
	var got ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = e }, nil)

	w.fire(ThreatLevelHigh, "credential_access",
		"Shadow read", "A process opened /etc/shadow",
		"etc/shadow", "read", 42)

	if got.Level != ThreatLevelHigh {
		t.Errorf("level: got %q, want %q", got.Level, ThreatLevelHigh)
	}
	if got.Category != "credential_access" {
		t.Errorf("category: got %q", got.Category)
	}
	if got.Title != "Shadow read" {
		t.Errorf("title: got %q", got.Title)
	}
	if got.Evidence.SensitiveFile == nil {
		t.Fatal("Evidence.SensitiveFile is nil")
	}
	sf := got.Evidence.SensitiveFile
	if sf.Path != "etc/shadow" {
		t.Errorf("path: got %q", sf.Path)
	}
	if sf.Access != "read" {
		t.Errorf("access: got %q", sf.Access)
	}
	if sf.Pid != 42 {
		t.Errorf("pid: got %d", sf.Pid)
	}
	if got.ID == "" {
		t.Error("ID should not be empty")
	}
	if got.Timestamp.IsZero() {
		t.Error("Timestamp should not be zero")
	}
}

// TestFileWatcherFireNilCallback verifies fire() is a no-op when onThreat is nil.
func TestFileWatcherFireNilCallback(t *testing.T) {
	w := NewFileWatcher("test-container", nil, nil)
	// Must not panic.
	w.fire(ThreatLevelHigh, "credential_access", "title", "desc", "etc/shadow", "read", 1)
}

// fakeProcRoot points procRootPattern at a temp dir and returns the root of
// pid 1 in it.
func fakeProcRoot(t *testing.T) string {
	t.Helper()
	return fakeProcRootPID(t, 1)
}

// fakeProcRootPID points procRootPattern at a temp dir and returns the root
// of pid in it.
func fakeProcRootPID(t *testing.T, pid int) string {
	t.Helper()
	dir := t.TempDir()
	old := procRootPattern
	procRootPattern = dir + "/%d"
	t.Cleanup(func() { procRootPattern = old })
	root := filepath.Join(dir, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

// fidGroup returns a fanotify group an unprivileged process may create.
func fidGroup(t *testing.T) int {
	t.Helper()
	ifd, err := unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_REPORT_FID, unix.O_RDONLY)
	if err != nil {
		t.Skipf("unprivileged fanotify unavailable: %v", err)
	}
	t.Cleanup(func() { unix.Close(ifd) })
	return ifd
}

func inodeOf(t *testing.T, path string) inodeKey {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return inodeKey{dev: st.Dev, ino: st.Ino}
}

// TestMarkReplacesInodeMap checks a mark pass drops a moved file's inode:
// without FAN_REPORT_FID the watcher is not told about the move, and a merged
// map would keep flagging the file under its old name.
func TestMarkReplacesInodeMap(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	sudoers := filepath.Join(root, "etc", "sudoers")
	if err := os.WriteFile(sudoers, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := inodeOf(t, sudoers)

	w := NewFileWatcher("test-container", nil, nil)
	st := watchState{}
	w.mark(ifd, 1, &st)
	if st.inodes[old].file == nil || st.inodes[old].file.rel != "etc/sudoers" {
		t.Fatalf("first pass did not mark etc/sudoers: %v", st.inodes)
	}
	grace := st.graceUntil
	if grace.IsZero() {
		t.Fatal("first pass did not start the grace period")
	}

	if err := os.Rename(sudoers, filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sudoers, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.mark(ifd, 1, &st)
	if _, ok := st.inodes[old]; ok {
		t.Error("the moved file's inode is still in the map")
	}
	if st.inodes[inodeOf(t, sudoers)].file == nil {
		t.Error("the new etc/sudoers is not in the map")
	}
	if !st.graceUntil.Equal(grace) {
		t.Error("a pass with the same PID restarted the grace period")
	}
}

// TestMarkFilesResolvesInsideContainerRoot checks a mark pass marks the
// inode the container sees: a watched path resolved through symlinks stays
// inside the container root, and a file that exists only beside the fake
// root is not marked. Retargeting a symlink between passes moves the mark.
func TestMarkFilesResolvesInsideContainerRoot(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	dir := filepath.Dir(root)

	for _, d := range []string{
		filepath.Join(root, "data"),
		filepath.Join(root, "ssh-data"),
		filepath.Join(root, "root"),
		filepath.Join(dir, "outside"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "etc", "real"), "in")
	write(filepath.Join(root, "data", "sudoers"), "in")
	write(filepath.Join(root, "ssh-data", "authorized_keys"), "in\n")
	write(filepath.Join(dir, "outside", "crontab"), "out")
	link("/etc/real", filepath.Join(root, "etc", "shadow"))
	link("../data/sudoers", filepath.Join(root, "etc", "sudoers"))
	link("/ssh-data", filepath.Join(root, "root", ".ssh"))
	link(filepath.Join(dir, "outside", "crontab"), filepath.Join(root, "etc", "crontab"))

	w := NewFileWatcher("test-container", nil, nil)
	st := watchState{}
	w.mark(ifd, 1, &st)

	for _, tc := range []struct{ rel, want string }{
		{"etc/shadow", filepath.Join(root, "etc", "real")},
		{"etc/sudoers", filepath.Join(root, "data", "sudoers")},
		{"root/.ssh/authorized_keys", filepath.Join(root, "ssh-data", "authorized_keys")},
	} {
		if got := st.inodes[inodeOf(t, tc.want)]; got.file == nil || got.file.rel != tc.rel {
			t.Errorf("%s: the in-root inode of %s is not marked", tc.rel, tc.want)
		}
	}
	if _, ok := st.inodes[inodeOf(t, filepath.Join(dir, "outside", "crontab"))]; ok {
		t.Error("the file beside the container root that the crontab symlink names was marked")
	}

	// Retarget the shadow symlink: the next pass marks the new target and
	// drops the old inode.
	write(filepath.Join(root, "etc", "real2"), "in2")
	if err := os.Remove(filepath.Join(root, "etc", "shadow")); err != nil {
		t.Fatal(err)
	}
	link("/etc/real2", filepath.Join(root, "etc", "shadow"))
	w.mark(ifd, 1, &st)
	if _, ok := st.inodes[inodeOf(t, filepath.Join(root, "etc", "real"))]; ok {
		t.Error("the retargeted-away inode is still in the map")
	}
	if got := st.inodes[inodeOf(t, filepath.Join(root, "etc", "real2"))]; got.file == nil || got.file.rel != "etc/shadow" {
		t.Error("the retargeted inode is not marked")
	}
}

// TestMarkReportsNoFileMarked checks a pass that marks nothing (e.g. coi has
// CAP_SYS_ADMIN but cannot reach /proc/<pid>/root) is reported, once.
func TestMarkReportsNoFileMarked(t *testing.T) {
	fakeProcRoot(t)
	ifd := fidGroup(t)
	var errs []error
	w := NewFileWatcher("test-container", nil, func(err error) { errs = append(errs, err) })
	st := watchState{}
	w.mark(ifd, 1, &st)
	w.mark(ifd, 1, &st)
	if len(errs) != 1 {
		t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
	}
	if !strings.Contains(errs[0].Error(), "CAP_SYS_PTRACE") {
		t.Errorf("error does not name the missing capabilities: %v", errs[0])
	}
}

// TestHandleIgnoresAuthHelperReads checks a read of /etc/shadow by sudo, su
// or unix_chkpwd raises nothing, while a read by any other program, by
// sudoedit, by an unreadable process, a read of another file by sudo and a
// write by sudo do.
func TestHandleIgnoresAuthHelperReads(t *testing.T) {
	dir := t.TempDir()
	old := procPidPattern
	procPidPattern = dir + "/%d"
	t.Cleanup(func() { procPidPattern = old })
	procs := map[int]struct{ exe, cmdline string }{
		10: {"/usr/bin/sudo", "sudo\x00true"},
		11: {"/usr/lib/cargo/bin/sudo", "sudo\x00-u\x00root\x00grep\x00-e\x00x\x00f"},
		12: {"/usr/sbin/unix_chkpwd", "/usr/sbin/unix_chkpwd\x00code\x00chkexpiry"},
		13: {"/usr/bin/su", "su\x00-"},
		14: {"/usr/lib/cargo/bin/sudo", "sudoedit\x00/etc/shadow"},
		15: {"/usr/bin/sudo", "sudo\x00-u\x00root\x00-e\x00/etc/shadow"},
		20: {"/usr/bin/cat", "cat\x00/etc/shadow"},
		21: {"/tmp/sudo", "/tmp/sudo\x00true"},
		22: {"/usr/bin/sudo", ""},
	}
	for pid, p := range procs {
		pdir := filepath.Join(dir, strconv.Itoa(pid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p.exe, filepath.Join(pdir, "exe")); err != nil {
			t.Fatal(err)
		}
		if p.cmdline == "" {
			continue // no cmdline: the process is gone
		}
		if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(p.cmdline+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]*monitoredFile{}
	for i := range sensitiveFiles {
		files[sensitiveFiles[i].rel] = &sensitiveFiles[i]
	}

	var got []ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	for _, tc := range []struct {
		pid  int
		rel  string
		mask uint64
		want bool
	}{
		{10, "etc/shadow", unix.FAN_OPEN, false},
		{11, "etc/shadow", unix.FAN_OPEN, false},
		{12, "etc/shadow", unix.FAN_OPEN, false},
		{13, "etc/shadow", unix.FAN_OPEN, false},
		{14, "etc/shadow", unix.FAN_OPEN, true},
		{15, "etc/shadow", unix.FAN_OPEN, true},
		{14, "root/.ssh/id_rsa", unix.FAN_OPEN, true},
		{10, "root/.ssh/id_rsa", unix.FAN_OPEN, true},
		{20, "etc/shadow", unix.FAN_OPEN, true},
		{21, "etc/shadow", unix.FAN_OPEN, true},
		{22, "etc/shadow", unix.FAN_OPEN, true},
		{30, "etc/shadow", unix.FAN_OPEN, true},
		{10, "etc/shadow", unix.FAN_CLOSE_WRITE, true},
	} {
		got = nil
		w.handle(inodeEntry{file: files[tc.rel]}, rawFanEvent{mask: tc.mask, pid: tc.pid})
		if (len(got) > 0) != tc.want {
			t.Errorf("pid %d (%q) %s mask %#x: threats %v, want threat %v",
				tc.pid, procs[tc.pid].cmdline, tc.rel, tc.mask, got, tc.want)
		}
	}
}

// TestHandlePermEventUsesEarlyCheck checks a FAN_OPEN_PERM read of
// /etc/shadow is judged by the check made while the opener waited, not by a
// late /proc lookup: sudo has exited by then (pid 30 has no /proc entry).
func TestHandlePermEventUsesEarlyCheck(t *testing.T) {
	old := procPidPattern
	procPidPattern = t.TempDir() + "/%d"
	t.Cleanup(func() { procPidPattern = old })
	var shadow *monitoredFile
	for i := range sensitiveFiles {
		if sensitiveFiles[i].rel == "etc/shadow" {
			shadow = &sensitiveFiles[i]
		}
	}

	var got []ThreatEvent
	w := NewFileWatcher("test-container", func(e ThreatEvent) { got = append(got, e) }, nil)
	for _, tc := range []struct {
		ev   rawFanEvent
		want bool
	}{
		{rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30, authHelper: true}, false},
		{rawFanEvent{mask: unix.FAN_OPEN_PERM, pid: 30}, true},
		{rawFanEvent{mask: unix.FAN_OPEN, pid: 30}, true},
	} {
		got = nil
		w.handle(inodeEntry{file: shadow}, tc.ev)
		if (len(got) > 0) != tc.want {
			t.Errorf("%+v: threats %v, want threat %v", tc.ev, got, tc.want)
		}
	}
}

// TestSudoEdits checks edit mode is found among sudo's own options only.
func TestSudoEdits(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{[]string{"sudoedit", "/etc/shadow"}, true},
		{[]string{"/usr/bin/sudoedit", "f"}, true},
		{[]string{"sudo", "-e", "f"}, true},
		{[]string{"sudo", "--edit", "f"}, true},
		{[]string{"sudo", "-nE", "-e", "f"}, true},
		{[]string{"sudo", "-ne", "f"}, true},
		{[]string{"sudo", "-u", "root", "-e", "f"}, true},
		{[]string{"sudo", "-uroot", "-e", "f"}, true},
		{[]string{"sudo", "--user", "root", "--edit", "f"}, true},
		{[]string{"sudo", "--ed", "/etc/shadow"}, true},
		{[]string{"sudo", "--edi", "/etc/shadow"}, true},
		{[]string{"sudo", "--us", "root", "-e", "/etc/shadow"}, true},
		{[]string{"sudo", "--user=root", "-e", "f"}, true},
		{[]string{"sudo", "--bogus", "f"}, true},
		{[]string{"sudo", "--re", "true"}, true},
		{[]string{"sudo", "--us", "root", "true"}, false},
		{[]string{"sudo", "--user=e", "true"}, false},
		{[]string{"sudo", "--preserve-env=PATH", "true"}, false},
		{[]string{"sudo", "--no-update", "true"}, false},
		{[]string{"sudo", "--no-u", "true"}, false},
		{[]string{"sudo", "--n", "true"}, true},
		{[]string{"sudo", "--non-interactive", "true"}, false},
		{[]string{"sudo", "--auth-type", "e", "true"}, false},
		{[]string{"sudo", "--login-class", "e", "true"}, false},
		{[]string{"sudo", "-a", "x", "-e", "f"}, true},
		{[]string{"sudo", "-c", "x", "-e", "f"}, true},
		{[]string{"sudo", "-h", "-e", "f"}, true},
		{[]string{"sudo", "-hhost", "true"}, false},
		{[]string{"sudo", "-hexample", "true"}, false},
		{[]string{"sudo", "-N", "true"}, false},
		{[]string{"sudo", "true"}, false},
		{[]string{"sudo", "-E", "env"}, false},
		{[]string{"sudo", "-u", "e", "true"}, false},
		{[]string{"sudo", "grep", "-e", "x", "f"}, false},
		{[]string{"sudo", "--", "-e"}, false},
		{[]string{"su", "-"}, false},
		{nil, false},
	} {
		if got := sudoEdits(tc.argv); got != tc.want {
			t.Errorf("sudoEdits(%q) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}

// openFD opens file read-only and returns its raw fd.
func openFD(t *testing.T, file string) int {
	t.Helper()
	fd, err := unix.Open(file, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// TestFileWatcherHandleEventDropsHostOpens checks the event path drops
// opens by host processes (coi's own file pushes and pulls through Incus)
// and keeps every opener it cannot positively place on the host: a gone
// process, an unresolved container cgroup and a cache left stale by a
// restart keep their events. A dropped event gets its fd closed.
func TestFileWatcherHandleEventDropsHostOpens(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })

	// The init PID the cached cgroup was resolved for: alive inside it, so
	// a host opener is positively on the host.
	const initPID = 4240
	// An init PID that has moved out of the cached cgroup: the container
	// restarted and the next mark pass has not caught up.
	const movedPID = 4241
	// An init PID whose process is gone: the same stale cache, no cgroup file.
	const gonePID = 4249
	writeCgroup := func(pid int, cgroup string) {
		if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, pid), []byte(cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeCgroup(initPID, "0::/lxc.payload.coi-1/init.scope\n")
	writeCgroup(movedPID, "0::/lxc.payload.coi-1-2/init.scope\n")

	file := filepath.Join(dir, "watched")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(file, &stat); err != nil {
		t.Fatal(err)
	}
	sf := &monitoredFile{
		rel: "etc/shadow", openLevel: ThreatLevelHigh, category: "credential_access",
		openTitle: "Shadow password file read", openDesc: "A process opened /etc/shadow",
	}

	for _, tc := range []struct {
		name      string
		pid       int
		cgroup    string // contents of the opener's cgroup file; "" means no file
		lastPID   int    // init PID the cached cgroup was resolved for
		relCgroup string
		want      bool
	}{
		{"container opener", 4242, "0::/lxc.payload.coi-1/init.scope\n", initPID, "/lxc.payload.coi-1", true},
		{"host opener", 4243, "0::/system.slice/incus.service\n", initPID, "/lxc.payload.coi-1", false},
		{"sibling container", 4244, "0::/lxc.payload.coi-12\n", initPID, "/lxc.payload.coi-1", false},
		{"gone opener", 4245, "", initPID, "/lxc.payload.coi-1", true},
		{"unresolved cgroup", 4246, "0::/system.slice/incus.service\n", initPID, "", true},
		{"restarted container, init moved", 4247, "0::/lxc.payload.coi-1-2/x\n", movedPID, "/lxc.payload.coi-1", true},
		{"restarted container, init gone", 4248, "0::/lxc.payload.coi-1-2/x\n", gonePID, "/lxc.payload.coi-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cgroup != "" {
				writeCgroup(tc.pid, tc.cgroup)
			}
			var got []ThreatEvent
			w := NewFileWatcher("coi-1", func(e ThreatEvent) { got = append(got, e) }, nil)
			st := &watchState{
				lastPID:   tc.lastPID,
				relCgroup: tc.relCgroup,
				inodes:    map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}},
			}
			fd := openFD(t, file)
			w.handleEvent(rawFanEvent{mask: unix.FAN_OPEN, fd: fd, pid: tc.pid}, st, os.Getpid()+1)
			if (len(got) > 0) != tc.want {
				t.Errorf("threats %v, want threat %v", got, tc.want)
			}
			if len(got) > 0 && got[0].Evidence.SensitiveFile.Access != "read" {
				t.Errorf("threat access %q, want read", got[0].Evidence.SensitiveFile.Access)
			}
			var st2 unix.Stat_t
			if err := unix.Fstat(fd, &st2); err == nil {
				t.Error("event fd left open")
			}
		})
	}
}

// TestFileWatcherMarkResolvesContainerCgroup checks the mark pass resolves
// the container cgroup from the init PID: the wiring the event path needs
// to tell host openers from container ones.
func TestFileWatcherMarkResolvesContainerCgroup(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })
	if err := os.WriteFile(filepath.Join(dir, "cgroup-42"), []byte("0::/lxc.payload.coi-1/init.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := NewFileWatcher("coi-1", nil, nil)
	st := watchState{}
	w.mark(-1, 42, &st)
	if st.relCgroup != "/lxc.payload.coi-1" {
		t.Errorf("relCgroup = %q, want /lxc.payload.coi-1", st.relCgroup)
	}
}

// TestFileWatcherContainerReadFromAnyPIDPosition flags a container read
// wherever the PID the mark pass resolved sits in the container's cgroup: a
// service with a PID below PID 1, a PID 1 moved into a sub-cgroup, or a
// leftover empty lxc.payload.<name> of an earlier run that pushed the live
// container to lxc.payload.<name>-1. Narrowing the subtree to the part around
// that PID would drop every other read of the container.
func TestFileWatcherContainerReadFromAnyPIDPosition(t *testing.T) {
	root := fakeProcRoot(t)
	ifd := fidGroup(t)
	shadow := filepath.Join(root, "etc", "shadow")
	if err := os.WriteFile(shadow, []byte("root:!:19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })
	write := func(pid int, cgroup string) {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("cgroup-%d", pid)), []byte("0::"+cgroup+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct{ name, initPID, opener, want string }{
		{"root", "/lxc.payload.probe", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"init.scope", "/lxc.payload.probe/init.scope", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"service PID below PID 1", "/lxc.payload.probe/system.slice/cron.service", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"PID 1 in a sub-cgroup", "/lxc.payload.probe/evil", "/lxc.payload.probe/.lxc", "/lxc.payload.probe"},
		{"leftover cgroup, service PID", "/lxc.payload.probe-1/system.slice/cron.service", "/lxc.payload.probe-1/.lxc", "/lxc.payload.probe-1"},
		{"leftover cgroup, PID 1 in a sub-cgroup", "/lxc.payload.probe-1/evil", "/lxc.payload.probe-1/.lxc", "/lxc.payload.probe-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(1, tc.initPID)
			write(7, tc.opener)
			var got []ThreatEvent
			w := NewFileWatcher("probe", func(e ThreatEvent) { got = append(got, e) }, nil)
			st := watchState{}
			w.mark(ifd, 1, &st)
			if st.relCgroup != tc.want {
				t.Fatalf("relCgroup = %q, want %q", st.relCgroup, tc.want)
			}
			st.graceUntil = time.Time{} // past boot: this test is about the cgroup
			fd := openFD(t, shadow)
			w.handleEvent(rawFanEvent{mask: unix.FAN_OPEN, fd: fd, pid: 7}, &st, os.Getpid()+1)
			if len(got) == 0 {
				t.Error("a read by a process of the container was dropped")
			}
		})
	}
}

// TestFileWatcherHandleEventDropsOwnAndGrace checks the event path still
// drops coi's own opens and events inside the boot grace period.
func TestFileWatcherHandleEventDropsOwnAndGrace(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })

	file := filepath.Join(dir, "watched")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(file, &stat); err != nil {
		t.Fatal(err)
	}
	sf := &monitoredFile{
		rel: "etc/shadow", openLevel: ThreatLevelHigh, category: "credential_access",
		openTitle: "Shadow password file read", openDesc: "A process opened /etc/shadow",
	}
	if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, os.Getpid()), []byte("0::/lxc.payload.coi-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		ev   func() rawFanEvent
		st   func() *watchState
	}{
		{
			"own pid", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: openFD(t, file), pid: os.Getpid()} },
			func() *watchState {
				return &watchState{relCgroup: "/lxc.payload.coi-1", inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}}}
			},
		},
		{
			"grace period", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: openFD(t, file), pid: 4247} },
			func() *watchState {
				if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, 4247), []byte("0::/lxc.payload.coi-1\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return &watchState{
					relCgroup: "/lxc.payload.coi-1", graceUntil: time.Now().Add(time.Minute),
					inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}},
				}
			},
		},
		{
			"no fd", func() rawFanEvent { return rawFanEvent{mask: unix.FAN_OPEN, fd: -1, pid: 4248} },
			func() *watchState {
				return &watchState{relCgroup: "/lxc.payload.coi-1", inodes: map[inodeKey]inodeEntry{{dev: stat.Dev, ino: stat.Ino}: {file: sf}}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []ThreatEvent
			w := NewFileWatcher("coi-1", func(e ThreatEvent) { got = append(got, e) }, nil)
			ev := tc.ev()
			w.handleEvent(ev, tc.st(), os.Getpid())
			if len(got) > 0 {
				t.Errorf("threats %v, want none", got)
			}
			if ev.fd >= 0 {
				var st2 unix.Stat_t
				if err := unix.Fstat(ev.fd, &st2); err == nil {
					t.Error("event fd left open")
				}
			}
		})
	}
}

// TestMarkFilesClosesFds checks a mark pass leaves no descriptors behind:
// every resolved file fd is closed, whether the file gets marked or skipped.
func TestMarkFilesClosesFds(t *testing.T) {
	ifd := fidGroup(t)
	root := fakeProcRoot(t)
	for i := range sensitiveFiles {
		p := filepath.Join(root, sensitiveFiles[i].rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, "etc", "gshadow")); err != nil {
		t.Fatal(err) // one watched file missing: the skip path
	}

	w := NewFileWatcher("test", nil, nil)
	before := countOpenFds(t)
	if len(w.markFiles(ifd, 1)) != len(sensitiveFiles)-1 {
		t.Fatal("not every present file was marked")
	}
	if after := countOpenFds(t); after != before {
		t.Errorf("a mark pass left fds behind: %d before, %d after", before, after)
	}
}
