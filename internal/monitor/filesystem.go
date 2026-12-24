package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/container"
	"golang.org/x/sys/unix"
)

// FilesystemMonitor tracks filesystem I/O statistics with delta calculation
type FilesystemMonitor struct {
	mu           sync.Mutex
	previousTime time.Time
	// previousDevices is the last good io.stat sample, one entry per device
	// line; the next sample's delta is taken per device.
	previousDevices  map[string]IOCounters
	diskSpaceFailing bool
	ioFailing        bool
	// ioMisses counts the consecutive polls whose io.stat read failed; the
	// next good sample's delta covers ioMisses+1 poll intervals.
	ioMisses      int
	workspacePath string
	// ioDevice is the io.stat device counted; "" counts the whole container.
	ioDevice         string
	ioDeviceResolved bool
}

// Collect's sources, replaced by tests.
var (
	filesystemIOStats   = collectIOStats
	collectDiskSpace    = CollectDiskSpace
	containerRootDevice = collectContainerRootDevice
	collectNow          = time.Now
)

// sysDevBlock links each block device's "major:minor" to its sysfs directory.
var sysDevBlock = "/sys/dev/block"

// rootDeviceExecTimeout bounds the stat of the container rootfs.
const rootDeviceExecTimeout = 10 * time.Second

// NewFilesystemMonitor creates a filesystem monitor for the workspace at
// workspacePath ("" counts the whole container's I/O).
func NewFilesystemMonitor(workspacePath string) *FilesystemMonitor {
	return &FilesystemMonitor{workspacePath: workspacePath}
}

// Collect gathers filesystem statistics and calculates read/write rates. A
// failed io.stat read is a missed I/O sample: the poll keeps its disk-space
// data, the last good baseline is kept, and the next readable sample counts
// the I/O since then.
func (fm *FilesystemMonitor) Collect(ctx context.Context, containerName string) FilesystemStats {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	first := fm.previousTime.IsZero()

	if !fm.ioDeviceResolved {
		fm.ioDevice = workspaceIODevice(ctx, containerName, fm.workspacePath)
		fm.ioDeviceResolved = true
	}

	ioStat, ioStatErr := filesystemIOStats(ctx, containerName, fm.ioDevice)
	// Stamp the interval at the io.stat read: the disk-space exec below
	// varies in duration, and a slow one on the previous poll would shrink
	// the next interval and inflate the rate (a benign 6 MB/s read reported
	// at 31 MB/s).
	ioTime := collectNow()

	// Collect disk space stats (non-fatal if fails)
	tmpUsed, tmpTotal, tmpPercent, diskErr := collectDiskSpace(ctx, containerName)
	diskSpaceErr := fm.diskSpaceTransition(diskErr)
	// ioTransition runs on every poll: a good poll clears the state, so a
	// later failure is reported again.
	ioErr := fm.ioTransition(ioStatErr)

	if ioStatErr != nil {
		fm.ioMisses++
		return FilesystemStats{
			Available:       false,
			WorkspaceDevice: fm.ioDevice,
			TmpUsedMB:       tmpUsed,
			TmpTotalMB:      tmpTotal,
			TmpUsedPercent:  tmpPercent,
			diskSpaceErr:    diskSpaceErr,
			ioErr:           ioErr,
		}
	}
	intervals := fm.ioMisses + 1
	fm.ioMisses = 0

	// Calculate delta and rate
	if !fm.previousTime.IsZero() {
		elapsed := ioTime.Sub(fm.previousTime)
		// The delta is per device and the stacked devices are combined after
		// it, so a line that appears or disappears between polls cannot make
		// the total jump or go negative.
		combined := countStackedOnce(deviceDeltas(fm.previousDevices, ioStat))

		if elapsed.Seconds() > 0 {
			readRateMBPerSec := combined.Read / 1024 / 1024 / elapsed.Seconds()
			writeRateMBPerSec := combined.Write / 1024 / 1024 / elapsed.Seconds()

			stats := FilesystemStats{
				Available:         true,
				WorkspaceDevice:   fm.ioDevice,
				TotalReadMB:       combined.Read / 1024 / 1024,
				ReadRateMBPerSec:  readRateMBPerSec,
				TotalWriteMB:      combined.Write / 1024 / 1024,
				WriteRateMBPerSec: writeRateMBPerSec,
				TmpUsedMB:         tmpUsed,
				TmpTotalMB:        tmpTotal,
				TmpUsedPercent:    tmpPercent,
				diskSpaceErr:      diskSpaceErr,
				intervals:         intervals,
			}

			fm.previousDevices = ioStat
			fm.previousTime = ioTime

			return stats
		}
	}

	// First collection, just store baseline
	fm.previousDevices = ioStat
	fm.previousTime = ioTime

	return FilesystemStats{
		Available:         true,
		baseline:          first,
		WorkspaceDevice:   fm.ioDevice,
		TotalReadMB:       0,
		ReadRateMBPerSec:  0,
		TotalWriteMB:      0,
		WriteRateMBPerSec: 0,
		TmpUsedMB:         tmpUsed,
		TmpTotalMB:        tmpTotal,
		TmpUsedPercent:    tmpPercent,
		diskSpaceErr:      diskSpaceErr,
		intervals:         intervals,
	}
}

// workspaceIODevice returns the io.stat device ("major:minor") of the block
// device backing workspacePath, or "" to count the whole container: when the
// workspace shares the container rootfs device, has no block device of its own
// (major 0: zfs, btrfs, tmpfs) or a device cannot be read.
func workspaceIODevice(ctx context.Context, containerName, workspacePath string) string {
	if workspacePath == "" {
		return ""
	}
	var st unix.Stat_t
	if err := unix.Stat(workspacePath, &st); err != nil {
		return ""
	}
	rootDev, err := containerRootDevice(ctx, containerName)
	if err != nil {
		return ""
	}
	return ioDevice(st.Dev, rootDev)
}

// maxDeviceDepth bounds the walk down a device stack (dm, md, loop).
const maxDeviceDepth = 8

// ioDevice returns the io.stat disk of workspaceDev, or "" when the two
// devices' stacks share a lowest disk (I/O on a stacked device is charged
// again on each disk below it) or a level of either stack is unknown, as for
// a zfs or btrfs pool (major 0).
func ioDevice(workspaceDev, rootDev uint64) string {
	disk, _, ok := diskOf(workspaceDev)
	levels := &stackLevels{backing: fileDevice, levels: map[uint64]stackLevel{}}
	workspaceDisks, rootDisks := map[uint64]bool{}, map[uint64]bool{}
	if !ok || !levels.collectDisks(workspaceDev, workspaceDisks, false, 0) ||
		!levels.collectDisks(rootDev, rootDisks, false, 0) {
		return ""
	}
	for d, lowest := range workspaceDisks {
		if lowest && rootDisks[d] {
			return ""
		}
	}
	return deviceName(disk)
}

// deviceName formats dev as io.stat and sysfs name it: "major:minor".
func deviceName(dev uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
}

// parseDevice reads a "major:minor" device number, as sysfs writes its "dev"
// file and io.stat names its lines.
func parseDevice(text string) (uint64, bool) {
	majorText, minorText, found := strings.Cut(strings.TrimSpace(text), ":")
	major, majorErr := strconv.ParseUint(majorText, 10, 32)
	minor, minorErr := strconv.ParseUint(minorText, 10, 32)
	if !found || majorErr != nil || minorErr != nil {
		return 0, false
	}
	return unix.Mkdev(uint32(major), uint32(minor)), true
}

// readDevice reads a sysfs "dev" file ("major:minor").
func readDevice(path string) (uint64, bool) {
	data, err := os.ReadFile(path) //nolint:gosec // G703: sysfs path built from a "major:minor" number and a sysfs entry name, never a path from outside sysfs
	if err != nil {
		return 0, false
	}
	return parseDevice(string(data))
}

// diskOf returns the disk holding dev and its sysfs directory; false when
// sysfs does not know dev. io.stat names whole disks, never partitions.
func diskOf(dev uint64) (uint64, string, bool) {
	dir, err := filepath.EvalSymlinks(filepath.Join(sysDevBlock, deviceName(dev)))
	if err != nil {
		return 0, "", false
	}
	if _, err := os.Stat(filepath.Join(dir, "partition")); err != nil {
		return dev, dir, true
	}
	dir = filepath.Dir(dir)
	disk, ok := readDevice(filepath.Join(dir, "dev"))
	return disk, dir, ok
}

// stackLevel is one level of a device stack: the disk sysfs says holds the
// device, the devices sysfs puts directly below it, and whether sysfs described
// the level at all. below is empty for a device with nothing below it.
type stackLevel struct {
	disk  uint64
	below []uint64
	known bool
	// writesSplit marks a device whose writes the kernel re-issues in its own
	// worker, so they are charged on it and not again on the devices below.
	writesSplit bool
}

// minParityImages is the fewest images LVM gives a raid4/5/6 volume; a two-way
// mirror has two.
const minParityImages = 3

// writesSplitBelow reports whether a write charged on the device in dir is not
// charged again on its slaves. dm-crypt and md raid4/5/6 build the outgoing bio
// in their own kernel thread, off the writing process, so the container's
// cgroup sees the write on the device and not on the disk under it: those
// writes are two amounts, not one charged twice. LVM raid runs the same md code
// but shows only a dm device without its level, so an LVM volume with
// minParityImages images or more counts as raid4/5/6. The writes of a raid0,
// raid10 or three-way mirror volume that large, and of dm-crypt with
// no_write_workqueue, do reach the disks and then count again there, which is
// the safe side for a threat detector. A degraded raid4/5/6 also serves reads
// from that thread; those still fold with the disks below.
func writesSplitBelow(dir string, slaves []os.DirEntry) bool {
	if uuid, err := os.ReadFile(filepath.Join(dir, "dm", "uuid")); err == nil {
		return strings.HasPrefix(string(uuid), "CRYPT-") ||
			len(slaves) >= minParityImages && lvmRaidImages(dir, slaves) >= minParityImages
	}
	level, err := os.ReadFile(filepath.Join(dir, "md", "level"))
	if err != nil {
		return false
	}
	name := strings.TrimSpace(string(level))
	return strings.HasPrefix(name, "raid4") || strings.HasPrefix(name, "raid5") || strings.HasPrefix(name, "raid6")
}

// lvmRaidImages counts the slaves of the device in dir that LVM names as raid
// images ("<volume>_rimage_<n>"); the "_rmeta_" slaves hold no data.
func lvmRaidImages(dir string, slaves []os.DirEntry) int {
	images := 0
	for _, slave := range slaves {
		name, err := os.ReadFile(filepath.Join(dir, "slaves", slave.Name(), "dm", "name"))
		if err == nil && strings.Contains(string(name), "_rimage_") {
			images++
		}
	}
	return images
}

// stackLevels walks device stacks, resolving each device it meets once: the
// walk costs sysfs reads, and a lower device is met again on every path that
// reaches it, as an LVM-thin pool reaches the disk under its data and metadata
// volumes twice. One walk of one sample: device numbers are reused, so a
// resolved topology must not outlive the sample it was read for. backing
// resolves a loop backing file to the device holding it.
type stackLevels struct {
	backing func(string) (uint64, bool)
	levels  map[uint64]stackLevel
}

// resolve returns dev's stack level, reading sysfs the first time dev is met.
func (s *stackLevels) resolve(dev uint64) stackLevel {
	if level, met := s.levels[dev]; met {
		return level
	}
	level := stackLevel{}
	if disk, dir, ok := diskOf(dev); ok {
		level = s.readBelow(disk, dir)
	}
	s.levels[dev] = level
	return level
}

// readBelow reads what sysfs puts below the device in dir: the device of a
// loop device's backing file, else a dm or md device's slaves, else nothing.
func (s *stackLevels) readBelow(disk uint64, dir string) stackLevel {
	if backingPath, err := os.ReadFile(filepath.Join(dir, "loop", "backing_file")); err == nil {
		below, known := s.backing(strings.TrimSpace(string(backingPath)))
		if !known {
			return stackLevel{}
		}
		return stackLevel{disk: disk, below: []uint64{below}, known: true}
	}
	slaves, err := os.ReadDir(filepath.Join(dir, "slaves"))
	if err != nil || len(slaves) == 0 {
		return stackLevel{disk: disk, known: true}
	}
	below := make([]uint64, 0, len(slaves))
	for _, slave := range slaves {
		slaveDev, ok := readDevice(filepath.Join(dir, "slaves", slave.Name(), "dev"))
		if !ok {
			return stackLevel{}
		}
		below = append(below, slaveDev)
	}
	return stackLevel{disk: disk, below: below, known: true, writesSplit: writesSplitBelow(dir, slaves)}
}

// collectDisks adds every disk of dev's stack to disks, marking the ones with
// nothing below them true and the disks above them false. It returns false when
// a level is unknown. For writes (writes true) the walk stops at a device that
// splits its writes, because what is below it is a different amount of I/O.
func (s *stackLevels) collectDisks(dev uint64, disks map[uint64]bool, writes bool, depth int) bool {
	if depth > maxDeviceDepth {
		return false
	}
	level := s.resolve(dev)
	if !level.known {
		return false
	}
	split := writes && level.writesSplit
	disks[level.disk] = len(level.below) == 0 || split
	if split {
		return true
	}
	for _, below := range level.below {
		if !s.collectDisks(below, disks, writes, depth+1) {
			return false
		}
	}
	return true
}

// fileDevice returns the device holding path.
func fileDevice(path string) (uint64, bool) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, false
	}
	return st.Dev, true
}

// readableFileDevice returns the device holding path, falling back to the
// device of its parent directory when the file itself cannot be read. Incus
// creates /var/lib/incus/disks mode 0700, so a non-root coi cannot stat a loop
// backing file there, but /var/lib/incus is 0711, so its directory is readable
// and sits on the same device. Only one level: higher could cross a mount and
// merge unrelated disks.
func readableFileDevice(path string) (uint64, bool) {
	var st unix.Stat_t
	err := unix.Stat(path, &st)
	if err == nil {
		return st.Dev, true
	}
	if !errors.Is(err, syscall.EACCES) || unix.Stat(filepath.Dir(path), &st) != nil {
		return 0, false
	}
	return st.Dev, true
}

// countStackedOnce combines one sample's per-device counters into the
// container's total. The kernel usually charges a stacked I/O again on every
// disk below the device it was issued on, so within one stack of loop, dm or
// md lines it counts once: the larger of the sum over the stack's top lines and
// the sum over its lowest ones, per counter, and never less than the stack's
// heaviest line, which can hold I/O that stops there. The top alone would miss
// I/O that never reaches a lower line, the lowest alone would miss I/O written
// straight to the lower disk. dm-crypt and md raid4/5/6 split their writes
// instead of passing them down, so those writes count on their own line and not
// as a repeat of the disk below (writesSplitBelow). A RAID1 mirror's writes
// stay counted once per mirror disk, as the kernel charges them there:
// subtracting them could hide real I/O. A line whose stack sysfs does not
// describe counts on its own, so an unknown topology over-counts rather than
// under-counts. Some samples stay ambiguous: a loop line of 50 and a disk line
// of 50 look the same whether the loop read 50 that the disk read again or the
// two did 50 each. A line that saw no I/O takes no part, so an all-zero delta
// sample costs no sysfs read; cumulative counters are walked on every call.
func countStackedOnce(devices map[string]IOCounters) IOCounters {
	// One line has no stack to fold, so neither it nor an all-zero sample needs
	// sysfs at all.
	if len(devices) < 2 {
		return sumCounters(devices)
	}
	lines := make(map[string]IOCounters, len(devices))
	for name, stats := range devices {
		if stats.Read > 0 || stats.Write > 0 {
			lines[name] = stats
		}
	}
	if len(lines) < 2 {
		return sumCounters(lines)
	}

	// Reads and writes fold over different stacks: a device that splits its
	// writes passes only its reads down.
	stacksRead := make(map[uint64]map[uint64]bool, len(lines))
	stacksWrite := make(map[uint64]map[uint64]bool, len(lines))
	reads := make(map[uint64]float64, len(lines))
	writes := make(map[uint64]float64, len(lines))
	levels := &stackLevels{backing: readableFileDevice, levels: make(map[uint64]stackLevel, len(lines))}
	var unknown IOCounters
	for name, stats := range lines {
		dev, ok := parseDevice(name)
		disksRead, disksWrite := make(map[uint64]bool, 4), make(map[uint64]bool, 4)
		known := ok && levels.collectDisks(dev, disksRead, false, 0) &&
			levels.collectDisks(dev, disksWrite, true, 0)
		if !known {
			unknown.Read += stats.Read
			unknown.Write += stats.Write
			continue
		}
		stacksRead[dev] = disksRead
		stacksWrite[dev] = disksWrite
		reads[dev] = stats.Read
		writes[dev] = stats.Write
	}
	return IOCounters{
		Read:  stackedTotal(stacksRead, reads) + unknown.Read,
		Write: stackedTotal(stacksWrite, writes) + unknown.Write,
	}
}

// sumCounters adds the counters of per-device samples.
func sumCounters(devices map[string]IOCounters) IOCounters {
	var total IOCounters
	for _, stats := range devices {
		total.Read += stats.Read
		total.Write += stats.Write
	}
	return total
}

// deviceDeltas takes the difference of two cumulative per-device samples per
// device: the larger of two combined totals would hide new I/O on the smaller
// counter until it caught up. A device new to either side counts from or to
// zero, and a counter that went backwards (a reset) counts zero.
func deviceDeltas(previous, current map[string]IOCounters) map[string]IOCounters {
	deltas := make(map[string]IOCounters, len(current))
	for device, now := range current {
		before := previous[device]
		deltas[device] = IOCounters{
			Read:  float64(counterDelta(uint64(now.Read), uint64(before.Read))),
			Write: float64(counterDelta(uint64(now.Write), uint64(before.Write))),
		}
	}
	return deltas
}

// stackedTotal sums values over the device stacks, each stack counted once:
// within a stack, the larger of the sum over its top lines and the sum over its
// lowest ones, and never less than its heaviest line, which can hold I/O that
// stops at that layer. A device whose value is zero takes no part, so a zero
// lowest line does not hide I/O seen only on a middle device.
func stackedTotal(stacks map[uint64]map[uint64]bool, values map[uint64]float64) float64 {
	present := make(map[uint64]bool, len(values))
	for dev, value := range values {
		if value > 0 {
			present[dev] = true
		}
	}

	var sum float64
	counted := make(map[uint64]bool, len(present))
	for dev := range present {
		if counted[dev] {
			continue
		}
		var group []uint64
		queue := []uint64{dev}
		for len(queue) > 0 {
			line := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if counted[line] {
				continue
			}
			counted[line] = true
			group = append(group, line)
			for other := range present {
				if !counted[other] && (onStack(stacks[line], other) || onStack(stacks[other], line)) {
					queue = append(queue, other)
				}
			}
		}
		var top, lowest, heaviest float64
		for _, line := range group {
			heaviest = max(heaviest, values[line])
			if !stackedAbove(stacks, present, line) {
				top += values[line]
			}
			if !stackHasBelow(stacks, present, line) {
				lowest += values[line]
			}
		}
		sum += max(top, lowest, heaviest)
	}
	return sum
}

// onStack reports whether disk is a level of stack. The value says whether the
// level is at the bottom, so membership needs the two-value lookup.
func onStack(stack map[uint64]bool, disk uint64) bool {
	_, ok := stack[disk]
	return ok
}

// stackedAbove reports whether another counted line is stacked on dev.
func stackedAbove(stacks map[uint64]map[uint64]bool, present map[uint64]bool, dev uint64) bool {
	for other := range present {
		if other != dev && onStack(stacks[other], dev) {
			return true
		}
	}
	return false
}

// stackHasBelow reports whether another counted line is below dev in its stack.
func stackHasBelow(stacks map[uint64]map[uint64]bool, present map[uint64]bool, dev uint64) bool {
	for other := range stacks[dev] {
		if other != dev && present[other] {
			return true
		}
	}
	return false
}

// collectContainerRootDevice returns the device number of the container's
// rootfs. Device numbers are not namespaced, so it compares to a host stat.
func collectContainerRootDevice(ctx context.Context, containerName string) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, rootDeviceExecTimeout)
	defer cancel()
	output, err := container.IncusOutputContext(ctx, "exec", containerName, "--", "stat", "-c", "%d", "/")
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(output), 10, 64)
}

// transitionFailing returns err only when a source starts failing, so a
// persistent failure is reported once, not on every poll. It tracks the
// state in failing.
func transitionFailing(failing *bool, err error) error {
	wasFailing := *failing
	*failing = err != nil
	if err == nil || wasFailing {
		return nil
	}
	return err
}

// diskSpaceTransition returns err only when disk space collection starts
// failing, so a persistent failure is reported once, not on every poll.
func (fm *FilesystemMonitor) diskSpaceTransition(err error) error {
	return transitionFailing(&fm.diskSpaceFailing, err)
}

// ioTransition returns err only when I/O collection starts failing.
func (fm *FilesystemMonitor) ioTransition(err error) error {
	return transitionFailing(&fm.ioFailing, err)
}

// counterDelta returns current - previous for a monotonic cumulative counter,
// clamped to 0 when the counter appears to have gone backwards. A container's
// cgroup I/O counters restart at 0 when it restarts, below the monitor's last
// sample. Without this clamp the unsigned subtraction underflows to ~2^64,
// yielding a spurious multi-terabyte "read"/"write" in a single interval that
// trips DetectLargeReads and freezes a perfectly healthy container. Mirrors
// the negative-delta clamp used for the `coi top` rate counters.
func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}

// ioIntervalLabel names the span a read or write delta covers, for the
// threat text.
func ioIntervalLabel(intervals int) string {
	if intervals > 1 {
		return fmt.Sprintf("%d poll intervals", intervals)
	}
	return "current interval"
}

// DetectLargeReads checks if filesystem read activity exceeds thresholds
func DetectLargeReads(stats FilesystemStats, thresholdMB float64, rateThresholdMBPerSec float64) *FilesystemThreat {
	// The amount threshold is per poll interval; after a missed sample the
	// delta spans several intervals, so judge it against the threshold
	// scaled to that span.
	intervals := max(1, stats.intervals)
	if stats.TotalReadMB > thresholdMB*float64(intervals) {
		return &FilesystemThreat{
			ReadBytesMB: stats.TotalReadMB,
			ReadRate:    stats.ReadRateMBPerSec,
			Threshold:   thresholdMB,
			Duration:    ioIntervalLabel(intervals),
		}
	}

	// Check if sustained read rate exceeds threshold
	if rateThresholdMBPerSec > 0 && stats.ReadRateMBPerSec > rateThresholdMBPerSec {
		return &FilesystemThreat{
			ReadBytesMB: stats.TotalReadMB,
			ReadRate:    stats.ReadRateMBPerSec,
			Threshold:   rateThresholdMBPerSec,
			Duration:    "sustained",
		}
	}

	return nil
}

// FilesystemWriteThreat represents suspicious write activity (potential data exfiltration)
type FilesystemWriteThreat struct {
	WriteBytesMB float64 `json:"write_bytes_mb"`
	WriteRate    float64 `json:"write_rate_mb_per_sec"`
	Threshold    float64 `json:"threshold_mb"`
	Duration     string  `json:"duration"`
}

// DetectLargeWrites checks if filesystem write activity exceeds thresholds
// Large writes can indicate data exfiltration (tar, dd, cp of sensitive data)
func DetectLargeWrites(stats FilesystemStats, thresholdMB float64, rateThresholdMBPerSec float64) *FilesystemWriteThreat {
	// The amount threshold is per poll interval; after a missed sample the
	// delta spans several intervals, so judge it against the threshold
	// scaled to that span.
	intervals := max(1, stats.intervals)
	if stats.TotalWriteMB > thresholdMB*float64(intervals) {
		return &FilesystemWriteThreat{
			WriteBytesMB: stats.TotalWriteMB,
			WriteRate:    stats.WriteRateMBPerSec,
			Threshold:    thresholdMB,
			Duration:     ioIntervalLabel(intervals),
		}
	}

	// Check if sustained write rate exceeds threshold
	if rateThresholdMBPerSec > 0 && stats.WriteRateMBPerSec > rateThresholdMBPerSec {
		return &FilesystemWriteThreat{
			WriteBytesMB: stats.TotalWriteMB,
			WriteRate:    stats.WriteRateMBPerSec,
			Threshold:    rateThresholdMBPerSec,
			Duration:     "sustained",
		}
	}

	return nil
}

// CollectDiskSpace gathers disk space stats for /tmp in the container.
// It first attempts a host-side syscall.Statfs via /proc/<initPID>/root/tmp,
// which avoids running code inside the container but requires the monitor to
// have read access to the container's root fs (typically root or same UID).
// If that fails, it falls back to incus exec df -BM /tmp.
func CollectDiskSpace(ctx context.Context, containerName string) (tmpUsedMB, tmpTotalMB, tmpUsedPercent float64, err error) {
	if used, total, pct, statErr := collectDiskSpaceViaStatfs(ctx, containerName); statErr == nil {
		return used, total, pct, nil
	}
	return collectDiskSpaceViaIncusExec(ctx, containerName)
}

// collectDiskSpaceViaStatfs reads /tmp disk usage from the host side using
// /proc/<initPID>/root/tmp. This requires the monitor process to have
// dereference permission on the container's /proc/<pid>/root (root or same UID).
func collectDiskSpaceViaStatfs(ctx context.Context, containerName string) (tmpUsedMB, tmpTotalMB, tmpUsedPercent float64, err error) {
	initPID, err := GetContainerInitPID(ctx, containerName)
	if err != nil {
		return 0, 0, 0, err
	}

	var stat syscall.Statfs_t
	if err := syscall.Statfs(fmt.Sprintf("/proc/%d/root/tmp", initPID), &stat); err != nil {
		return 0, 0, 0, err
	}

	if stat.Bsize <= 0 {
		return 0, 0, 0, fmt.Errorf("statfs returned unexpected Bsize %d", stat.Bsize)
	}
	bsize := uint64(stat.Bsize) //nolint:gosec // checked positive above
	totalBytes := stat.Blocks * bsize
	freeBytes := stat.Bfree * bsize
	if freeBytes > totalBytes {
		// Should not happen on a well-formed filesystem, but guard against
		// uint underflow producing a wildly incorrect used-space value.
		return 0, 0, 0, fmt.Errorf("statfs: freeBytes (%d) > totalBytes (%d)", freeBytes, totalBytes)
	}
	usedBytes := totalBytes - freeBytes

	total := float64(totalBytes) / 1024 / 1024
	used := float64(usedBytes) / 1024 / 1024
	var pct float64
	if totalBytes > 0 {
		pct = float64(usedBytes) / float64(totalBytes) * 100
	}
	return used, total, pct, nil
}

// diskSpaceExecTimeout bounds the df fallback: the collector waits for every
// source, so a hung incus exec would stall all detection for the container.
var diskSpaceExecTimeout = 10 * time.Second

// collectDiskSpaceViaIncusExec falls back to running df inside the container.
func collectDiskSpaceViaIncusExec(ctx context.Context, containerName string) (tmpUsedMB, tmpTotalMB, tmpUsedPercent float64, err error) {
	ctx, cancel := context.WithTimeout(ctx, diskSpaceExecTimeout)
	defer cancel()
	output, err := container.IncusOutputContext(ctx, "exec", containerName, "--", "df", "-BM", "/tmp")
	if err != nil {
		if ctx.Err() != nil {
			return 0, 0, 0, fmt.Errorf("df /tmp: %w", ctx.Err())
		}
		return 0, 0, 0, err
	}
	used, total, pct := parseDfBMOutput(output)
	if total <= 0 {
		return 0, 0, 0, fmt.Errorf("df /tmp: unexpected output %q", output)
	}
	return used, total, pct, nil
}

// parseDfBMOutput parses the output of `df -BM <path>`.
// Format: Filesystem 1M-blocks Used Available Use% Mounted on
// Example: tmpfs        2048M  100M   1948M   5% /tmp
// Kept separate so it can be unit-tested without a live container.
func parseDfBMOutput(output string) (usedMB, totalMB, usedPercent float64) {
	lines := strings.Split(output, "\n")
	if len(lines) < 2 {
		return
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 5 {
		return
	}
	totalStr := strings.TrimSuffix(fields[1], "M")
	usedStr := strings.TrimSuffix(fields[2], "M")
	pctStr := strings.TrimSuffix(fields[4], "%")
	totalMB, _ = strconv.ParseFloat(totalStr, 64)
	usedMB, _ = strconv.ParseFloat(usedStr, 64)
	usedPercent, _ = strconv.ParseFloat(pctStr, 64)
	return
}
