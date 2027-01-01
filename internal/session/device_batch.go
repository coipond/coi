package session

import (
	"fmt"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/container"
)

// deviceBatch defers the disk device changes of a container that is not
// running (a stopped reused one, or a fresh one before its first start) and
// applies them in one Incus update at Flush, instead of one `incus config
// device remove`/`add` per device. A reuse with a new workspace source (every
// CoiPond run gets its own workspace directory) replaces the workspace, every
// protect-* device and every pin: 16 sequential calls at ~0.2-0.3 s each, now
// one PATCH.
//
// A PATCH merges the devices map, and a device it names replaces the existing
// device of that name completely, so a remove followed by an add of the same
// name is one PATCH entry. A device removed and not re-added cannot be
// expressed in a PATCH, so Flush removes those first, one by one (rare: a
// protected path the config dropped).
//
// Reads (GetWorkspaceSource, ListDevices, ...) pass through to the real
// container and see the state before the batch. Only use it where nothing
// between the queued changes and Flush reads back the devices it changed.
type deviceBatch struct {
	container.ContainerManager
	mounter diskBatchMounter
	logger  func(string)

	removed map[string]bool
	mounts  map[string]container.DiskMount
	order   []string
	// gcFolded is set by Flush when the PATCH carried the git gc env
	// decision to completion (set, already-set, or a deliberate refusal).
	gcFolded bool
}

// configPatchMounter is the optional Manager method that folds config into
// the device PATCH (container.Manager.MountDisksWithConfig); a mounter
// without it just gets the devices.
type configPatchMounter interface {
	MountDisksWithConfig(mounts []container.DiskMount, decide func(*container.PatchConfigInfo) map[string]string) error
}

var _ configPatchMounter = (*container.Manager)(nil)

// newDeviceBatch wraps mgr. It needs mgr's MountDisks (one PATCH per batch);
// without it the changes are applied one call each, as before.
func newDeviceBatch(mgr container.ContainerManager, logger func(string)) *deviceBatch {
	b := &deviceBatch{
		ContainerManager: mgr,
		logger:           logger,
		removed:          map[string]bool{},
		mounts:           map[string]container.DiskMount{},
	}
	b.mounter, _ = mgr.(diskBatchMounter)
	return b
}

// MountBatched runs mount against a deviceBatch over mgr, then applies the
// devices it queued with Flush. mgr's container must not be running. The
// bool reports whether the batch's PATCH folded the git reflog-expiry env
// decision (worktreeGCEnvPatchConfig): the caller then has nothing left to
// reconcile after the start.
func MountBatched(mgr container.ContainerManager, logger func(string), mount func(container.ContainerManager) error) (bool, error) {
	batch := newDeviceBatch(mgr, logger)
	if err := mount(batch); err != nil {
		return false, err
	}
	if err := batch.Flush(); err != nil {
		return false, err
	}
	return batch.gcFolded, nil
}

// deviceFlusher is a device API that queues disk device changes until Flush
// (deviceBatch).
type deviceFlusher interface {
	Flush() error
}

// FlushDevices applies the disk device changes mgr queued, when mgr queues
// them; otherwise it does nothing.
func FlushDevices(mgr container.ContainerDevices) error {
	if f, ok := mgr.(deviceFlusher); ok {
		return f.Flush()
	}
	return nil
}

// MountDisk queues a disk device; a queued device of the same name is
// replaced.
func (b *deviceBatch) MountDisk(name, source, path string, shift, readonly bool) error {
	if b.mounter == nil {
		return b.ContainerManager.MountDisk(name, source, path, shift, readonly)
	}
	b.queue(container.DiskMount{Name: name, Source: source, Path: path, Shift: shift, Readonly: readonly})
	return nil
}

// MountDisks queues several disk devices (the pin batch path).
func (b *deviceBatch) MountDisks(mounts []container.DiskMount) error {
	if b.mounter == nil {
		return fmt.Errorf("batch mounting not supported")
	}
	for _, d := range mounts {
		b.queue(d)
	}
	return nil
}

// RemoveDevice queues a removal. A later MountDisk of the same name turns it
// into a replacement.
func (b *deviceBatch) RemoveDevice(name string) error {
	if b.mounter == nil {
		return b.ContainerManager.RemoveDevice(name)
	}
	b.removed[name] = true
	if _, ok := b.mounts[name]; ok {
		delete(b.mounts, name)
		b.dropFromOrder(name)
	}
	return nil
}

func (b *deviceBatch) queue(d container.DiskMount) {
	if _, ok := b.mounts[d.Name]; !ok {
		b.order = append(b.order, d.Name)
	}
	b.mounts[d.Name] = d
}

func (b *deviceBatch) dropFromOrder(name string) {
	for i, n := range b.order {
		if n == name {
			b.order = append(b.order[:i], b.order[i+1:]...)
			return
		}
	}
}

// Flush applies the queued changes: pure removals first (each only if the
// device exists), then every added or replaced device in one PATCH. When the
// PATCH fails it retries device by device so one bad device does not cost the
// others: a parent pin that fails is a warning (as in mountNestedAndPins),
// anything else is an error that names the container path of every device
// that failed, wrapping ErrProtectFailed when a protect device is among them.
// Must run before the container starts.
func (b *deviceBatch) Flush() error {
	if b.mounter == nil {
		return nil
	}
	if err := b.flushRemovals(); err != nil {
		return err
	}
	mounts := make([]container.DiskMount, 0, len(b.order))
	for _, name := range b.order {
		mounts = append(mounts, b.mounts[name])
	}
	b.removed, b.mounts, b.order = map[string]bool{}, map[string]container.DiskMount{}, nil
	if len(mounts) == 0 {
		return nil
	}
	// The git gc env rides on the same PATCH: the decision reads the GET's
	// state (inside MountDisksWithConfig) and the full set of devices the
	// container will have, so a fresh launch costs no extra Incus call.
	adding := make(map[string]container.DiskMount, len(mounts))
	for _, d := range mounts {
		adding[d.Name] = d
	}
	handled, sentCfg := false, false
	decide := func(info *container.PatchConfigInfo) map[string]string {
		cfg, done := worktreeGCEnvPatchConfig(info, adding, b.logger)
		handled, sentCfg = done, len(cfg) > 0
		return cfg
	}
	// retryPlain: without folded config the plain batch body is exactly the
	// one that just failed, so repeating it cannot help; with config the
	// failure may be the config's fault and the plain retry can still land
	// the devices (the reconciler then writes the config).
	retryPlain := true
	if cpm, ok := b.mounter.(configPatchMounter); ok {
		if err := cpm.MountDisksWithConfig(mounts, decide); err == nil {
			b.gcFolded = b.gcFolded || handled
			return nil
		}
		retryPlain = sentCfg
	}
	if retryPlain && b.mounter.MountDisks(mounts) == nil {
		return nil
	}
	var failed []string
	protectFailed := false
	for _, d := range mounts {
		if err := b.mounter.MountDisks([]container.DiskMount{d}); err != nil {
			if strings.HasPrefix(d.Name, pinDevicePrefix) {
				b.logger(fmt.Sprintf("Warning: parent dir %s not pinned: %v", d.Path, err))
				continue
			}
			failed = append(failed, fmt.Sprintf("%s: %v", d.Path, err))
			protectFailed = protectFailed || strings.HasPrefix(d.Name, protectDevicePrefix) || strings.HasPrefix(d.Name, gitcDevicePrefix)
		}
	}
	if len(failed) == 0 {
		return nil
	}
	if protectFailed {
		return fmt.Errorf("%w: %s", ErrProtectFailed, strings.Join(failed, "; "))
	}
	return fmt.Errorf("failed to mount devices: %s", strings.Join(failed, "; "))
}

// flushRemovals removes the queued devices that are not re-added.
func (b *deviceBatch) flushRemovals() error {
	var gone []string
	for name := range b.removed {
		if _, readded := b.mounts[name]; !readded {
			gone = append(gone, name)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	sort.Strings(gone)
	existing, err := b.ListDevices()
	if err != nil {
		return fmt.Errorf("failed to list devices: %w", err)
	}
	have := map[string]bool{}
	for _, name := range existing {
		have[name] = true
	}
	for _, name := range gone {
		if !have[name] {
			continue
		}
		if err := b.ContainerManager.RemoveDevice(name); err != nil {
			b.logger(fmt.Sprintf("Warning: could not remove device %s: %v", name, err))
		}
	}
	return nil
}
