package monitor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/container"
)

func TestGetContainerInitPID_SingleProc(t *testing.T) {
	root := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("1234\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pid, err := GetContainerInitPID(t.Context(), "c1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 1234 {
		t.Errorf("want 1234 got %d", pid)
	}
}

func TestGetContainerInitPID_ReturnsMinimum(t *testing.T) {
	// Simulate a systemd container: PID 1 is in init.scope, other processes
	// are in sub-cgroups with higher PIDs.
	root := fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	dir := filepath.Join(root, "lxc.payload.c1")

	initScope := filepath.Join(dir, "init.scope")
	if err := os.MkdirAll(initScope, 0o755); err != nil {
		t.Fatal(err)
	}
	// Root cgroup.procs is empty (systemd moves all procs to sub-cgroups).
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initScope, "cgroup.procs"), []byte("500\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svcSlice := filepath.Join(dir, "system.slice", "ssh.service")
	if err := os.MkdirAll(svcSlice, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svcSlice, "cgroup.procs"), []byte("800\n900\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pid, err := GetContainerInitPID(t.Context(), "c1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 500 {
		t.Errorf("want 500 (minimum) got %d", pid)
	}
}

func TestGetContainerInitPID_NoCgroupAndIncusFails(t *testing.T) {
	fakeCgroupRoot(t)
	fakeDfIncus(t, "exit 1")
	if _, err := GetContainerInitPID(t.Context(), "c1"); err == nil {
		t.Error("expected error with no cgroup tree and a failing incus info, got nil")
	}
}

func TestParseInitPIDFromIncusInfo_Valid(t *testing.T) {
	output := `Name: mycontainer
Status: Running
Type: container
Architecture: x86_64
PID: 42317
Created: 2026/06/01 12:00 UTC`
	pid, err := parseInitPIDFromIncusInfo(output)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 42317 {
		t.Errorf("want 42317 got %d", pid)
	}
}

func TestParseInitPIDFromIncusInfo_CaseInsensitive(t *testing.T) {
	output := "Pid: 99\n"
	pid, err := parseInitPIDFromIncusInfo(output)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pid != 99 {
		t.Errorf("want 99 got %d", pid)
	}
}

func TestParseInitPIDFromIncusInfo_Missing(t *testing.T) {
	output := "Name: mycontainer\nStatus: Stopped\n"
	_, err := parseInitPIDFromIncusInfo(output)
	if err == nil {
		t.Error("expected error when PID line absent, got nil")
	}
}

// wellKnownCgroupPaths must probe the container's payload cgroup before its
// monitor cgroup: on a monitor/payload-split layout the monitor holds only the
// host-side forkstart process, so preferring it would make GetCgroupPath
// under-report resources and GetContainerInitPID return the monitor's PID. Each
// payload candidate must appear at a lower index than every monitor candidate.
func TestWellKnownCgroupPaths_PayloadBeforeMonitor(t *testing.T) {
	paths := wellKnownCgroupPaths("coi-abc-1")

	indexOf := func(substr string) int {
		for i, p := range paths {
			if strings.Contains(p, substr) {
				return i
			}
		}
		return -1
	}

	payloadIdx := indexOf(".payload")
	monitorIdx := indexOf(".monitor/")
	if payloadIdx == -1 {
		t.Fatalf("expected a .payload candidate in %v", paths)
	}
	if monitorIdx == -1 {
		t.Fatalf("expected a .monitor candidate in %v", paths)
	}
	if payloadIdx >= monitorIdx {
		t.Errorf("payload cgroup (idx %d) must be probed before monitor cgroup (idx %d): %v",
			payloadIdx, monitorIdx, paths)
	}
	// Every candidate must be under the container's own name (no cross-container match).
	for _, p := range paths {
		if !strings.HasSuffix(p, "/coi-abc-1") && !strings.HasSuffix(p, ".payload.coi-abc-1") {
			t.Errorf("candidate %q is not scoped to the container name", p)
		}
	}
}

// stripSystemdScopeSuffix must strip the init.scope (or any systemd
// scope/service) leaf that GetCgroupPath's incus-info fallback returns, so
// resource stats read the container root whose v2 counters aggregate the whole
// tree — not init.scope, which only accounts for systemd PID 1. It strips a
// single leaf (the ≤1-level contract), so a deeper path yields its parent, not
// the container root; a path whose leaf is neither .scope nor .service is
// returned unchanged.
func TestStripSystemdScopeSuffix(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"init.scope stripped", "/sys/fs/cgroup/incus.payload/coi-abc-1/init.scope", "/sys/fs/cgroup/incus.payload/coi-abc-1"},
		{"single leaf only (deeper path not fully resolved)", "/sys/fs/cgroup/lxc.payload/coi-abc-1/system.slice/foo.service", "/sys/fs/cgroup/lxc.payload/coi-abc-1/system.slice"},
		{"already root unchanged", "/sys/fs/cgroup/incus.payload/coi-abc-1", "/sys/fs/cgroup/incus.payload/coi-abc-1"},
		{"monitor root unchanged", "/sys/fs/cgroup/incus.monitor/coi-abc-1", "/sys/fs/cgroup/incus.monitor/coi-abc-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripSystemdScopeSuffix(tc.in); got != tc.want {
				t.Errorf("stripSystemdScopeSuffix(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Incus 7.5 on cgroup2 names the payload cgroup lxc.payload.<name> (a dot, not
// a directory). It must be probed, and before the slash forms, or every lookup
// on such a host falls back to one incus info per container.
func TestWellKnownCgroupPaths_DotPayloadFirst(t *testing.T) {
	paths := wellKnownCgroupPaths("coi-abc-1")
	if want := "/sys/fs/cgroup/lxc.payload.coi-abc-1"; len(paths) == 0 || paths[0] != want {
		t.Fatalf("first candidate: want %q (all: %v)", want, paths)
	}
}

// Outside the default project, Incus names the LXC container
// <project>_<name>: every candidate must use that name, or a same-named
// container in the default project is found instead.
func TestWellKnownCgroupPaths_Project(t *testing.T) {
	old := container.IncusProject
	t.Cleanup(func() { container.IncusProject = old })

	container.IncusProject = "p1"
	paths := wellKnownCgroupPaths("coi-abc-1")
	if want := "/sys/fs/cgroup/lxc.payload.p1_coi-abc-1"; paths[0] != want {
		t.Errorf("first candidate: want %q (all: %v)", want, paths)
	}
	for _, p := range paths {
		if !strings.HasSuffix(p, "p1_coi-abc-1") {
			t.Errorf("candidate %q does not use the project's LXC name", p)
		}
	}

	container.IncusProject = "default"
	if got := wellKnownCgroupPaths("coi-abc-1")[0]; got != "/sys/fs/cgroup/lxc.payload.coi-abc-1" {
		t.Errorf("default project: first candidate %q", got)
	}
}

func TestGetInitPIDViaIncusTimesOut(t *testing.T) {
	fakeDfIncus(t, `exec sleep 30`)
	old := initPIDInfoTimeout
	initPIDInfoTimeout = 200 * time.Millisecond
	t.Cleanup(func() { initPIDInfoTimeout = old })

	start := time.Now()
	_, err := getInitPIDViaIncus(t.Context(), "c1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want context.DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("incus info fallback took %v, want it bounded by the timeout", elapsed)
	}
}

func TestCgroupTaskIDs_WalksNestedCgroups(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "system.slice", "docker-abc.scope")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("100\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "cgroup.procs"), []byte("300\n301\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pids, err := cgroupTaskIDs(dir, cgroupProcs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	slices.Sort(pids)
	if !slices.Equal(pids, []int{100, 300, 301}) {
		t.Errorf("got %v, want [100 300 301]", pids)
	}
}

func TestCgroupTaskIDs_ReadsThreadList(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("100\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.threads"), []byte("100\n101\n102\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tids, err := cgroupTaskIDs(dir, cgroupThreads)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	slices.Sort(tids)
	if !slices.Equal(tids, []int{100, 101, 102}) {
		t.Errorf("got %v, want [100 101 102]", tids)
	}
}

// fakeCgroupRoot points the well-known cgroup paths at an empty temp dir.
func fakeCgroupRoot(t *testing.T) string {
	t.Helper()
	old := cgroupRoot
	t.Cleanup(func() { cgroupRoot = old })
	cgroupRoot = t.TempDir()
	return cgroupRoot
}

func TestContainerTaskIDs_InitPIDFromWalk(t *testing.T) {
	root := fakeCgroupRoot(t)
	called := filepath.Join(t.TempDir(), "called")
	fakeDfIncus(t, "touch "+called+"; exit 1")
	initScope := filepath.Join(root, "lxc.payload.c1", "init.scope")
	if err := os.MkdirAll(initScope, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lxc.payload.c1", "cgroup.procs"), []byte("300\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(initScope, "cgroup.procs"), []byte("120\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	initPID, pids, err := containerTaskIDs(t.Context(), "c1", cgroupProcs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	slices.Sort(pids)
	if initPID != 120 || !slices.Equal(pids, []int{120, 300}) {
		t.Errorf("got init %d, pids %v, want 120 and [120 300]", initPID, pids)
	}
	if _, err := os.Stat(called); err == nil {
		t.Error("incus called although the cgroup walk found PIDs")
	}
}

func TestContainerTaskIDs_IncusFallbackWhenWalkFindsNone(t *testing.T) {
	root := fakeCgroupRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "lxc.payload.c1"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeDfIncus(t, `echo "PID: 4242"`)

	initPID, pids, err := containerTaskIDs(t.Context(), "c1", cgroupProcs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if initPID != 4242 || pids != nil {
		t.Errorf("got init %d, pids %v, want 4242 from incus info and no pids", initPID, pids)
	}
}

// A failed io.stat read must surface as an error, not as zero counters.
func TestCollectIOStatsUnreadableIsError(t *testing.T) {
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := collectIOStats(t.Context(), "c1", ""); err == nil || !strings.Contains(err.Error(), "io.stat") {
		t.Errorf("missing io.stat: got %v, want an error naming io.stat", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "io.stat"), []byte("259:0 rbytes=100 wbytes=200 rios=1 wios=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := collectIOStats(t.Context(), "c1", "")
	if err != nil {
		t.Fatalf("readable io.stat: %v", err)
	}
	if !maps.Equal(got, map[string]IOCounters{"259:0": {Read: 100, Write: 200}}) {
		t.Errorf("got %+v, want one 259:0 line with read=100 write=200", got)
	}
}

// The snapshot reports the container's cumulative I/O with a stack of loop and
// dm lines counted once, not once per layer. The sample coi top takes carries
// only the per-device counters, so it does not pay for walking the stack.
func TestCollectorResourcesCountStackOnce(t *testing.T) {
	fakeDfIncus(t, `exit 1`)
	root := fakeCgroupRoot(t)
	dir := filepath.Join(root, "lxc.payload.c1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cpu := "usage_usec 1000000\nuser_usec 600000\nsystem_usec 400000\n"
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte(cpu), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.current"), []byte("1048576\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := newLoopFixture(t)
	low1, low2 := f.dev(1), f.dev(2)
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.pool): {slaves: []string{deviceName(low1), deviceName(low2)}},
		deviceName(f.loop): {backingFile: f.image},
		deviceName(low1):   {},
		deviceName(low2):   {},
	})
	const mb = 1024 * 1024
	writeIOStat(t, filepath.Join(dir, "io.stat"), map[string]IOCounters{
		deviceName(f.loop): {Read: 30 * mb, Write: 10 * mb},
		deviceName(f.pool): {Read: 32 * mb, Write: 10 * mb},
		deviceName(low1):   {Read: 30 * mb, Write: 10 * mb},
		deviceName(low2):   {Read: 2 * mb},
	})

	stats, err := CollectResourceStats(t.Context(), "c1")
	if err != nil {
		t.Fatalf("CollectResourceStats: %v", err)
	}
	if stats.IOReadMB != 0 || stats.IOWriteMB != 0 {
		t.Errorf("sample I/O totals = %v MB read, %v MB write, want them left unset",
			stats.IOReadMB, stats.IOWriteMB)
	}
	if len(stats.IODevices) != 4 {
		t.Errorf("IODevices = %d entries, want 4 (the per-device counters a caller differences)",
			len(stats.IODevices))
	}

	snapshot, err := NewCollector("c1", "", "", nil).Collect(t.Context())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got := snapshot.Resources; got.IOReadMB != 32 || got.IOWriteMB != 10 {
		t.Errorf("snapshot I/O = %v MB read, %v MB write, want 32 and 10 (the stack counted once)",
			got.IOReadMB, got.IOWriteMB)
	}
}

// Comparing two samples takes the delta per device and combines the stacks
// after it, so new I/O on a device whose counter is behind is not hidden by a
// larger device above it, and a topology that turns unreadable between the
// samples cannot invent I/O.
func TestIODeltaMBPerDeviceDelta(t *testing.T) {
	f := newLoopFixture(t)
	const mb = 1024 * 1024
	fakeSysDevBlock(t, map[string]fakeBlockDev{
		deviceName(f.loop): {backingFile: f.image},
		deviceName(f.pool): {},
	})
	behind := ResourceStats{IODevices: map[string]IOCounters{
		deviceName(f.loop): {Read: 1000 * mb, Write: 10 * mb},
		deviceName(f.pool): {Read: 100 * mb, Write: 20 * mb},
	}}
	ahead := ResourceStats{IODevices: map[string]IOCounters{
		deviceName(f.loop): {Read: 1000 * mb, Write: 40 * mb},
		deviceName(f.pool): {Read: 500 * mb, Write: 50 * mb},
	}}
	read, write := IODeltaMB(behind, ahead)
	if read != 400 {
		t.Errorf("IODeltaMB = %v MB read, want 400 (the lower device's new I/O shows)", read)
	}
	if write != 30 {
		t.Errorf("IODeltaMB = %v MB written, want 30 (a write on both layers counts once)", write)
	}
	if read, _ := IODeltaMB(ahead, behind); read != 0 {
		t.Errorf("IODeltaMB backwards = %v MB read, want 0", read)
	}

	// With the loop's backing file unreadable, its line stands on its own beside
	// the disk under it. Nothing was read between the samples, so the delta is
	// 0, where the difference of the two combined totals jumps by 1000 MB.
	same := map[string]IOCounters{
		deviceName(f.loop): {Read: 1000 * mb},
		deviceName(f.pool): {Read: 1000 * mb},
	}
	before := ResourceStats{IODevices: same}
	before.IOReadMB = countStackedOnce(same).Read / mb
	fakeSysDevBlock(t, map[string]fakeBlockDev{deviceName(f.pool): {}})
	after := ResourceStats{IODevices: same}
	after.IOReadMB = countStackedOnce(same).Read / mb
	if read, write := IODeltaMB(before, after); read != 0 || write != 0 {
		t.Errorf("IODeltaMB over a topology change = %v, %v, want 0 and 0", read, write)
	}
	if after.IOReadMB-before.IOReadMB == 0 {
		t.Error("the combined totals did not move: the test no longer covers the difference of totals")
	}

	// A sample without per-device counters (io.stat unreadable) reports none.
	if read, write := IODeltaMB(ResourceStats{}, after); read != 0 || write != 0 {
		t.Errorf("IODeltaMB without a baseline = %v, %v, want 0 and 0", read, write)
	}
}

// TestRelCgroupFor checks the container cgroup the watchers compare openers
// against: the container's own cgroup, wherever the PID they resolved for the
// container sits inside it, so a service with a lower PID than PID 1, a PID 1
// moved into a sub-cgroup, or a leftover empty lxc.payload.<name> of an
// earlier run never narrows or shadows the subtree. A path that is not the
// container's is unresolved rather than guessed, and the resolved value is
// kept while the PID does not change and re-resolved for a new PID.
func TestRelCgroupFor(t *testing.T) {
	dir := t.TempDir()
	old := procCgroupFmt
	procCgroupFmt = dir + "/cgroup-%d"
	t.Cleanup(func() { procCgroupFmt = old })
	write := func(pid int, cgroup string) {
		if err := os.WriteFile(fmt.Sprintf(procCgroupFmt, pid), []byte(cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []string{
		"/lxc.payload.probe",
		"/lxc.payload.probe/init.scope",
		// A service with a PID below PID 1, and PID 1 moved into a
		// sub-cgroup: neither position is the container's root.
		"/lxc.payload.probe/system.slice/cron.service",
		"/lxc.payload.probe/.lxc",
		"/lxc.payload.probe/a/b",
		// liblxc 7.0 starts over a leftover empty lxc.payload.probe.
		"/lxc.payload.probe-1/system.slice/cron.service",
		"/lxc.payload.probe-1/.lxc",
		// Not the container's cgroup: a host path, a sibling container,
		// and two names that only start alike.
		"/system.slice/incus.service",
		"/lxc.payload.other/a",
		"/lxc.payload.probeX/a",
		"/lxc.payload.probe-x/a",
	} {
		write(10+i, "0::"+c+"\n")
	}
	// A restart into a fresh cgroup re-resolves.
	write(30, "0::/lxc.payload.probe-2\n")

	for _, tc := range []struct {
		pid  int
		want string
	}{
		{10, "/lxc.payload.probe"},
		{11, "/lxc.payload.probe"},
		{12, "/lxc.payload.probe"},
		{13, "/lxc.payload.probe"},
		{14, "/lxc.payload.probe"},
		{15, "/lxc.payload.probe-1"},
		{16, "/lxc.payload.probe-1"},
		{17, ""},
		{18, ""},
		{19, ""},
		{20, ""},
		{21, ""}, // no such PID
	} {
		if got := relCgroupFor("probe", tc.pid, 0, ""); got != tc.want {
			t.Errorf("relCgroupFor(pid %d) = %q, want %q", tc.pid, got, tc.want)
		}
	}

	// A container name that ends in a number keeps its own cgroup: the -<N>
	// suffix liblxc adds is a restart, not part of the name.
	write(40, "0::/lxc.payload.coi-1/system.slice/x.service\n")
	if got := relCgroupFor("coi-1", 40, 0, ""); got != "/lxc.payload.coi-1" {
		t.Errorf("container named coi-1 = %q, want /lxc.payload.coi-1", got)
	}

	if got := relCgroupFor("probe", 10, 10, "/kept"); got != "/kept" {
		t.Errorf("unchanged PID = %q, want the kept /kept", got)
	}
	if got := relCgroupFor("probe", 30, 10, "/lxc.payload.probe"); got != "/lxc.payload.probe-2" {
		t.Errorf("restarted container = %q, want /lxc.payload.probe-2", got)
	}
}

// TestRelContainerRoot checks the leaf strip containerRelCgroup does on the
// cgroup GetCgroupPath found in cgroupfs: exactly one systemd scope or service
// segment goes, and a leaf under the root stays, because an empty subtree
// matches every process. The file watchers do not use it; they resolve the
// container's own cgroup (TestRelCgroupFor).
func TestRelContainerRoot(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/lxc.payload.c1/init.scope", "/lxc.payload.c1"},
		{"/lxc.payload.c1/init.service", "/lxc.payload.c1"},
		{"/lxc.payload.c1-2", "/lxc.payload.c1-2"},
		{"/lxc.payload.c1/system.slice/x.service", "/lxc.payload.c1/system.slice"},
		{"/init.scope", "/init.scope"},
		{"", ""},
	} {
		if got := relContainerRoot(tc.in); got != tc.want {
			t.Errorf("relContainerRoot(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
