package monitor

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
)

// GetCgroupPath returns the cgroup v2 path for a container.
func GetCgroupPath(ctx context.Context, containerName string) (string, error) {
	for _, path := range wellKnownCgroupPaths(containerName) {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	// Fallback: derive path from the init PID via incus info.
	return findCgroupPathViaIncus(ctx, containerName)
}

// GetContainerInitPID returns the host PID of the container's init process.
// It takes the lowest PID of the container's cgroup tree (containerTaskIDs),
// which requires no subprocess, and falls back to parsing `incus info` output
// only when the tree holds no PIDs.
//
// The incus fallback calls incus info directly rather than going through
// GetCgroupPath to avoid the mutual recursion that would occur if
// GetCgroupPath's own fallback (findCgroupPathViaIncus) called back into
// GetContainerInitPID.
func GetContainerInitPID(ctx context.Context, containerName string) (int, error) {
	pid, _, err := containerTaskIDs(ctx, containerName, cgroupProcs)
	return pid, err
}

// initPIDInfoTimeout bounds the incus info fallback: the collector waits for
// every source, so a hung incus info would stall all detection for the
// container.
var initPIDInfoTimeout = 10 * time.Second

// getInitPIDViaIncus calls incus info and parses the PID line. Kept separate
// from GetContainerInitPID so findCgroupPathViaIncus can call it without
// creating a call cycle through GetCgroupPath.
func getInitPIDViaIncus(ctx context.Context, containerName string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, initPIDInfoTimeout)
	defer cancel()
	output, err := container.IncusOutputContext(ctx, "info", containerName)
	if err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("incus info: %w", ctx.Err())
		}
		return 0, fmt.Errorf("failed to get container info: %w", err)
	}
	return parseInitPIDFromIncusInfo(output)
}

// cgroupRoot is the cgroup v2 mount; tests point it at a fake tree.
var cgroupRoot = "/sys/fs/cgroup"

// cgroupLayouts are the places a container's own cgroup sits under cgroupRoot,
// relative to it, in the order GetCgroupPath probes them. A container's cgroup
// is the layout plus the container's cgroup name.
var cgroupLayouts = []string{
	"/lxc.payload.",
	"/incus.payload/",
	"/lxc.payload/",
	"/lxc/",
	"/incus/",
	"/incus.monitor/",
	"/lxc.monitor/",
}

// cgroupContainerName is the name the container's cgroup carries. Outside the
// default Incus project the LXC name is <project>_<name>; the bare name would
// find a same-named container of the default project.
func cgroupContainerName(containerName string) string {
	if container.IncusProject != "" && container.IncusProject != "default" {
		return container.IncusProject + "_" + containerName
	}
	return containerName
}

// wellKnownCgroupPaths returns the candidate cgroup v2 paths for a container
// in the order they should be probed. Shared with GetCgroupPath so both
// functions check exactly the same list without duplicating it.
//
// The .payload paths come FIRST: on an Incus/LXC layout that splits the
// instance into a monitor cgroup (the host-side forkstart process) and a
// payload cgroup (the container's own process tree), only the payload holds
// the container's processes. Probing .monitor first there would make
// GetCgroupPath read the monitor's tiny memory/IO (under-reporting the whole
// container) and make GetContainerInitPID return the monitor's PID instead of
// the container init. The .monitor paths stay in the list as a fallback for
// layouts where the monitor cgroup is itself the combined instance root, but
// after payload and the legacy single-hierarchy roots. The dot form
// (lxc.payload.<name>) comes first: Incus 7.5 on cgroup2 names the payload
// cgroup that way, and missing it sends every lookup to the incus info
// fallback. Non-existent candidates are Stat-probed and skipped, so listing
// extra forms is always safe.
func wellKnownCgroupPaths(containerName string) []string {
	name := cgroupContainerName(containerName)
	paths := make([]string, 0, len(cgroupLayouts))
	for _, layout := range cgroupLayouts {
		paths = append(paths, cgroupRoot+layout+name)
	}
	return paths
}

// cgroupTaskList names the file of a cgroup that lists its tasks.
type cgroupTaskList string

const (
	// cgroupProcs lists the PIDs of the processes in a cgroup.
	cgroupProcs cgroupTaskList = "cgroup.procs"
	// cgroupThreads lists the TIDs of all threads in a cgroup; the TID of
	// a thread group leader is its PID.
	cgroupThreads cgroupTaskList = "cgroup.threads"
)

// containerTaskIDs returns the container's init PID and the host task IDs in
// list (PIDs or TIDs) of its cgroup tree from one walk of the first
// well-known cgroup path that holds any. In cgroup v2 the container init
// process is started first and therefore has the lowest host PID in the tree.
// Systemd-based containers move PID 1 into init.scope, so the walk covers the
// full tree rather than only the root cgroup. With no IDs there, ids is nil
// and the init PID comes from incus info.
func containerTaskIDs(ctx context.Context, containerName string, list cgroupTaskList) (initPID int, ids []int, err error) {
	for _, cgroupPath := range wellKnownCgroupPaths(containerName) {
		if found, err := cgroupTaskIDs(cgroupPath, list); err == nil && len(found) > 0 {
			return slices.Min(found), found, nil
		}
	}
	initPID, err = getInitPIDViaIncus(ctx, containerName)
	return initPID, nil, err
}

// pidCgroupTaskIDs returns the task IDs in list (PIDs or TIDs) of the cgroup
// tree of host pid (its systemd scope stripped), for a container outside the
// well-known cgroup paths. nil when the cgroup cannot be read.
func pidCgroupTaskIDs(pid int, list cgroupTaskList) []int {
	path, err := cgroupPathOfPID(pid)
	if err != nil {
		return nil
	}
	ids, _ := cgroupTaskIDs(stripSystemdScopeSuffix(path), list)
	return ids
}

// cgroupTaskIDs returns the task IDs in every list file under cgroupPath.
func cgroupTaskIDs(cgroupPath string, list cgroupTaskList) ([]int, error) {
	var ids []int
	err := filepath.WalkDir(cgroupPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != string(list) {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // path is under /sys/fs/cgroup, a kernel-managed vfs where symlink TOCTOU is not possible
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			id, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || id <= 0 {
				continue
			}
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

// parseInitPIDFromIncusInfo extracts the container init PID from `incus info`
// output. Kept as a separate function so it can be unit-tested without a live
// Incus daemon; production callers use GetContainerInitPID.
func parseInitPIDFromIncusInfo(output string) (int, error) {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PID:") || strings.HasPrefix(trimmed, "Pid:") {
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				pid, err := strconv.Atoi(parts[1])
				if err == nil && pid > 0 {
					return pid, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("could not find container PID in incus info output")
}

// findCgroupPathViaIncus derives the cgroup path from the init PID returned by
// incus info. It calls getInitPIDViaIncus directly to avoid the mutual
// recursion that would arise if it called GetContainerInitPID (which itself
// calls GetCgroupPath).
func findCgroupPathViaIncus(ctx context.Context, containerName string) (string, error) {
	pid, err := getInitPIDViaIncus(ctx, containerName)
	if err != nil {
		return "", err
	}
	return cgroupPathOfPID(pid)
}

// cgroupPathOfPID returns the cgroup v2 directory of host pid, read from
// /proc/<pid>/cgroup.
func cgroupPathOfPID(pid int) (string, error) {
	cgroupFile := fmt.Sprintf("%s/%d/cgroup", procRoot, pid)
	data, err := os.ReadFile(cgroupFile)
	if err != nil {
		return "", fmt.Errorf("failed to read cgroup file: %w", err)
	}

	// Parse cgroup v2 format: 0::/path/to/cgroup
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cgroupPath := strings.TrimPrefix(line, "0::")
			cgroupPath = strings.TrimSpace(cgroupPath)
			return filepath.Join(cgroupRoot, cgroupPath), nil
		}
	}

	return "", fmt.Errorf("could not parse cgroup path from %s", cgroupFile)
}

// procCgroupFmt is the host path of a process's cgroup file; tests point it
// at a temp dir.
var procCgroupFmt = "/proc/%d/cgroup"

// procRelCgroup returns the cgroup v2 subtree of host pid, relative to
// /sys/fs/cgroup, read from /proc/<pid>/cgroup. It reports false for a gone
// process, an unreadable file and a file without a v2 line.
func procRelCgroup(pid int) (string, bool) {
	data, err := os.ReadFile(fmt.Sprintf(procCgroupFmt, pid))
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			return strings.TrimSpace(rel), true
		}
	}
	return "", false
}

// inCgroupSubtree reports whether the cgroup path rel is relRoot itself or
// below it. The slash on the prefix keeps coi-1 from matching coi-11.
func inCgroupSubtree(rel, relRoot string) bool {
	return rel == relRoot || strings.HasPrefix(rel, relRoot+"/")
}

// relContainerRoot strips a trailing systemd scope or service leaf from a
// cgroup path relative to /sys/fs/cgroup, so the subtree covers every
// container process and not only those under the init slice. Exactly one leaf
// goes. A leaf directly under the root is kept: an empty subtree would match
// every process on the host.
func relContainerRoot(rel string) string {
	idx := strings.LastIndex(rel, "/")
	if idx <= 0 {
		return rel
	}
	if last := rel[idx+1:]; strings.HasSuffix(last, ".scope") || strings.HasSuffix(last, ".service") {
		return rel[:idx]
	}
	return rel
}

// fromHost reports whether host process pid runs outside the container's
// cgroup subtree relCgroup, as Incus does for coi's file pushes. A process
// that is gone counts as in the container.
func fromHost(pid int, relCgroup string) bool {
	rel, ok := procRelCgroup(pid)
	if !ok {
		return false
	}
	return !inCgroupSubtree(rel, relCgroup)
}

// containerCgroupIn returns the container's own cgroup inside rel, the cgroup
// path of one of its processes relative to /sys/fs/cgroup: a layout prefix and
// the container's cgroup name, with the -<N> suffix liblxc gives a container
// started while an earlier run left an empty cgroup under the plain name. It
// returns "" when rel is not inside that cgroup. Nothing is guessed from where
// the PID sits: taking a part of the container's subtree as its root would make
// every other container process look like a host one.
func containerCgroupIn(containerName, rel string) string {
	name := cgroupContainerName(containerName)
	for _, layout := range cgroupLayouts {
		root := layout + name
		if !strings.HasPrefix(rel, root) {
			continue
		}
		rest := rel[len(root):]
		if rest == "" || strings.HasPrefix(rest, "/") {
			return root
		}
		if !strings.HasPrefix(rest, "-") {
			continue
		}
		// <name>-<N>: the digits end the container-name segment.
		tail := rest[1:]
		if i := strings.Index(tail, "/"); i >= 0 {
			tail = tail[:i]
		}
		if tail != "" && strings.Trim(tail, "0123456789") == "" {
			return root + "-" + tail
		}
	}
	return ""
}

// relCgroupFor returns the container's cgroup subtree, relative to
// /sys/fs/cgroup, that the file watchers compare an opener's cgroup against:
// the container's own cgroup, read out of the cgroup path of pid, the PID the
// caller resolved for the container (GetContainerInitPID gives the lowest PID
// of its tree, which is not always PID 1). The cgroup resolved for lastPID is
// kept while that PID does not change; a new PID (first pass, container
// restart) re-resolves it. An unresolved cgroup counts every process as in the
// container. The path comes from the PID, not from a cgroupfs lookup by
// container name: liblxc 7.0 starts a container in lxc.payload.<name>-1 when a
// leftover empty lxc.payload.<name> of an earlier run is still there, and the
// name would resolve to the leftover and make every container process look
// like a host one.
func relCgroupFor(containerName string, pid, lastPID int, resolved string) string {
	if pid == lastPID && resolved != "" {
		return resolved
	}
	rel, ok := procRelCgroup(pid)
	if !ok {
		return ""
	}
	return containerCgroupIn(containerName, rel)
}

// hostOpener reports whether the process pid is positively on the host: it
// runs outside the container's cgroup subtree relCgroup, and lastPID, the PID
// that subtree was resolved for, is still inside it. A gone opener, an
// unresolved subtree and a subtree a container restart has left stale all
// count as not on the host, so their events are kept; the next mark pass
// re-resolves it.
func hostOpener(pid int, relCgroup string, lastPID int) bool {
	if !fromHost(pid, relCgroup) {
		return false
	}
	initRel, ok := procRelCgroup(lastPID)
	return ok && inCgroupSubtree(initRel, relCgroup)
}

// stripSystemdScopeSuffix removes a single trailing systemd scope/service
// segment (e.g. "/init.scope") from a cgroup path, so reads hit the container's
// top-level cgroup, whose cgroup v2 counters (memory.current, cpu.stat,
// io.stat) aggregate the whole process tree. GetCgroupPath's incus-info
// fallback returns the init process's own sub-scope, which accounts for only
// systemd PID 1 — reading resource stats there under-reports the container by
// orders of magnitude (#top-mem).
//
// It strips exactly ONE leaf, which is all GetCgroupPath ever produces: either
// the container root itself, or "<root>/init.scope". It is NOT a general
// container-root resolver — a deeper path like "<root>/system.slice/foo.service"
// yields "<root>/system.slice", not the root. Callers rely on the ≤1-level
// contract. A path whose leaf is neither .scope nor .service is returned
// unchanged. collectProcessesViaHostProc uses the same strip so both views
// agree on the container root.
func stripSystemdScopeSuffix(cgroupPath string) string {
	base := filepath.Base(cgroupPath)
	if strings.HasSuffix(base, ".scope") || strings.HasSuffix(base, ".service") {
		return filepath.Dir(cgroupPath)
	}
	return cgroupPath
}

// CollectResourceStats reads resource usage from cgroup. It leaves IOReadMB and
// IOWriteMB to fillIOTotals: combining the device stacks reads sysfs, and coi
// top, which samples every running container twice per refresh, needs only
// IODevices.
func CollectResourceStats(ctx context.Context, containerName string) (ResourceStats, error) {
	rawPath, err := GetCgroupPath(ctx, containerName)
	if err != nil {
		return ResourceStats{}, fmt.Errorf("failed to get cgroup path: %w", err)
	}
	// Read from the container's top-level cgroup, not init.scope, so the v2
	// counters aggregate every process in the container (#top-mem).
	cgroupPath := stripSystemdScopeSuffix(rawPath)

	stats := ResourceStats{}

	// Read CPU stats
	cpuStats, err := readCPUStats(filepath.Join(cgroupPath, "cpu.stat"))
	if err != nil {
		return stats, fmt.Errorf("failed to read CPU stats: %w", err)
	}
	stats.CPUTimeSeconds = cpuStats.total / 1000000.0 // microseconds to seconds
	stats.UserCPUSeconds = cpuStats.user / 1000000.0
	stats.SysCPUSeconds = cpuStats.system / 1000000.0

	// Read memory stats
	memStats, err := readMemoryStats(filepath.Join(cgroupPath, "memory.current"), filepath.Join(cgroupPath, "memory.max"))
	if err != nil {
		return stats, fmt.Errorf("failed to read memory stats: %w", err)
	}
	stats.MemoryMB = memStats.current / 1024.0 / 1024.0
	if memStats.max > 0 && memStats.max != 9223372036854771712 { // max value indicates no limit
		stats.MemoryLimitMB = memStats.max / 1024.0 / 1024.0
	}

	// Read I/O stats from the container root, whose io.stat aggregates the
	// whole tree. (This previously read init.scope, which tracks no I/O, and
	// climbed one level to compensate — no longer needed now that cgroupPath is
	// already the container root. Climbing further would reach the grouping
	// cgroup shared by every container and over-count.)
	devices, err := readIOStats(filepath.Join(cgroupPath, "io.stat"), "")
	if err == nil { // I/O stats might not be available, don't fail
		stats.IODevices = devices
	}

	return stats, nil
}

// fillIOTotals sets IOReadMB and IOWriteMB from the per-device counters,
// counting each device stack once.
func (s *ResourceStats) fillIOTotals() {
	total := countStackedOnce(s.IODevices)
	s.IOReadMB = total.Read / 1024.0 / 1024.0
	s.IOWriteMB = total.Write / 1024.0 / 1024.0
}

// IODeltaMB reports the I/O between two cumulative samples of one container, in
// read and write MB, counting each device stack once. The delta is taken per
// device and the stacks combined after it, exactly as the monitor's poll does:
// subtracting two combined totals would hide new I/O on a device whose counter
// is behind until it caught up, and a topology that turns unreadable between
// the samples would report I/O that never happened. A sample without per-device
// counters (io.stat unreadable) reports nothing.
func IODeltaMB(previous, current ResourceStats) (readMB, writeMB float64) {
	if previous.IODevices == nil || current.IODevices == nil {
		return 0, 0
	}
	combined := countStackedOnce(deviceDeltas(previous.IODevices, current.IODevices))
	return combined.Read / 1024.0 / 1024.0, combined.Write / 1024.0 / 1024.0
}

// collectIOStats reads the container's cgroup io.stat into per-device
// counters, counting only the device ("major:minor") when it is set. A failed
// read is an error, not zero counters: a zero sample would re-baseline the
// caller's delta, so the next readable sample would report the whole cumulative
// counter as one interval.
func collectIOStats(ctx context.Context, containerName, device string) (map[string]IOCounters, error) {
	rawPath, err := GetCgroupPath(ctx, containerName)
	if err != nil {
		return nil, fmt.Errorf("failed to get cgroup path: %w", err)
	}
	return readIOStats(filepath.Join(stripSystemdScopeSuffix(rawPath), "io.stat"), device)
}

type cpuStats struct {
	total  float64
	user   float64
	system float64
}

func readCPUStats(path string) (cpuStats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return cpuStats{}, err
	}

	var stats cpuStats
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}

		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}

		switch fields[0] {
		case "usage_usec":
			stats.total = value
		case "user_usec":
			stats.user = value
		case "system_usec":
			stats.system = value
		}
	}

	return stats, nil
}

type memoryStats struct {
	current float64
	max     float64
}

func readMemoryStats(currentPath, maxPath string) (memoryStats, error) {
	var stats memoryStats

	// Read current memory usage
	data, err := os.ReadFile(currentPath)
	if err != nil {
		return stats, err
	}
	current, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
	if err != nil {
		return stats, err
	}
	stats.current = current

	// Read memory limit (optional)
	data, err = os.ReadFile(maxPath)
	if err == nil {
		if strings.TrimSpace(string(data)) != "max" {
			maxValue, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
			if err == nil {
				stats.max = maxValue
			}
		}
	}

	return stats, nil
}

// readIOStats reads io.stat into per-device counters keyed by "major:minor",
// or only the line of the device when it is set.
func readIOStats(path, device string) (map[string]IOCounters, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	stats := map[string]IOCounters{}
	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 || (device != "" && fields[0] != device) {
			continue
		}

		// Format: <major>:<minor> rbytes=X wbytes=Y ...
		counters := stats[fields[0]]
		for i := 1; i < len(fields); i++ {
			parts := strings.Split(fields[i], "=")
			if len(parts) != 2 {
				continue
			}

			value, err := strconv.ParseFloat(parts[1], 64)
			if err != nil {
				continue
			}

			switch parts[0] {
			case "rbytes":
				counters.Read += value
			case "wbytes":
				counters.Write += value
			}
		}
		stats[fields[0]] = counters
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return stats, nil
}
