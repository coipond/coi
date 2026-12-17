package session

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
	"github.com/coipond/coi/internal/limits"
)

// checkImageKind is container.CheckImageKind, replaceable in tests.
var checkImageKind = container.CheckImageKind

// vmUnsupported returns one entry per configured key a VM session cannot honour
// yet, or nil when there is none. It is pure (it only reads the config and
// stats the workspace and the mount sources): nothing is created, dropped or
// ignored, and every offending key is listed so one run shows them all.
// ws is the workspace path ("" skips the checks that need one).
func vmUnsupported(cfg *config.Config, ws string) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	const vm = `[container] backend = "vm"`

	out = append(out, limits.UnsupportedLimits(instance.VM(), LimitsApplyOptions("", "", &cfg.Limits))...)

	if cfg.Container.Docker != nil && !*cfg.Container.Docker {
		add("[container] docker = false is not supported with %s: a VM's guest always has Docker (docker-ce, and the code user is in its docker socket group), so it cannot be turned off in phase 1", vm)
	}

	sec := &cfg.Security
	if !sec.IsPasswordlessSudoEnabled() {
		add("[security] passwordless_sudo = false is not supported with %s: a VM's guest always has Docker, whose socket gives root to the code user, so sudo cannot be turned off in phase 1", vm)
	}
	if len(sec.SecretPaths) > 0 {
		add("[security] secret_paths is not supported with %s: a VM cannot mask a path of the workspace share", vm)
	}
	if len(sec.GetEffectiveProtectedPaths()) > 0 && !sec.IsHostImmutableEnabled() {
		add("[security] protected_paths is not supported with %s unless host_immutable = true: the share is read-write in the guest, so only the host-side immutable attribute protects them", vm)
	}
	if sec.IsReduceKernelSurfaceBaseEnabled() {
		add("[security] reduce_kernel_surface is not supported with %s: a VM has its own guest kernel", vm)
	}
	if sec.IsReduceKernelSurfaceStrictEnabled() {
		add("[security] reduce_kernel_surface_strict is not supported with %s: a VM has its own guest kernel", vm)
	}
	if cfg.Git.IsReadonlyEnabled() {
		add("[git] readonly is not supported with %s: the read-only identity is a read-only bind mount of ~/.gitconfig", vm)
	}
	if config.BoolVal(cfg.SSH.ForwardAgent) {
		add("[ssh] forward_agent is not supported with %s: the agent socket is forwarded by an Incus proxy device a VM does not have", vm)
	}
	if len(cfg.Sockets) > 0 {
		add("[[sockets]] is not supported with %s: sockets are forwarded by Incus proxy devices a VM does not have", vm)
	}
	if cfg.Ports.Pool > 0 || len(cfg.Ports.Map) > 0 {
		add("[ports] is not supported with %s: ports are published by Incus proxy devices a VM does not have", vm)
	}
	if config.BoolVal(cfg.Monitoring.Enabled) {
		add("[monitoring] enabled is not supported with %s: the monitor reads the container's cgroups and processes from the host", vm)
	}
	if ws != "" {
		layout, err := ResolveGitWorktree(ws)
		switch {
		case err != nil:
			add("the git worktree layout of %s could not be read (%v); it is not supported with %s", ws, err, vm)
		case layout != nil:
			add("a git worktree workspace (%s) is not supported with %s: its git directory lies outside the workspace share", ws, vm)
		}
	}
	for i, m := range cfg.Mounts.Default {
		if fi, err := os.Stat(config.ExpandPath(m.Host)); err == nil && !fi.IsDir() {
			add("mounts.default[%d] (%s) is a file: a file mount is not supported with %s, only directories are shared", i, m.Host, vm)
		}
		if m.Shift != nil && *m.Shift {
			add("mounts.default[%d].shift is not supported with %s: virtiofs shares are mapped by raw.idmap (mount %s -> %s)", i, vm, m.Host, m.Container)
		}
	}
	return out
}

// CheckVMSupported refuses, before any side effect, a configuration a VM
// session cannot honour: every key vmUnsupported finds, plus an image that is
// not a VM image. The one exception to "no side effect": with protected_paths
// and host_immutable it runs immutableProbe, which creates and removes a
// .coi-immutable-probe-* file in the workspace, because the capability must be
// tested on the workspace's own filesystem. It returns nil for a container backend. The error lists all
// offending keys, one per line. imageName is the image the session will launch
// ("" skips the image check); a missing image is not an error here.
func CheckVMSupported(cfg *config.Config, ws, imageName string) error {
	if cfg.Container.Backend != string(instance.KindVM) {
		return nil
	}
	list := vmUnsupported(cfg, ws)
	if ws != "" && len(cfg.Security.GetEffectiveProtectedPaths()) > 0 && cfg.Security.IsHostImmutableEnabled() {
		if err := immutableProbe(ws); err != nil {
			list = append(list, fmt.Sprintf("[security] protected_paths need the host immutable bit with %s, and coi cannot set it in %s: %v (grant the capability: sudo setcap cap_linux_immutable=ep <path of coi>; or the filesystem does not support it)", `[container] backend = "vm"`, ws, err))
		}
	}
	if imageName != "" {
		if err := checkImageKind(imageName, instance.VM()); err != nil {
			list = append(list, err.Error())
		}
	}
	switch len(list) {
	case 0:
		return nil
	case 1:
		return errors.New(list[0])
	}
	return fmt.Errorf("%d settings are not supported with [container] backend = \"vm\":\n  - %s", len(list), strings.Join(list, "\n  - "))
}

// clearImmutableFile is clearImmutable, replaceable in tests.
var clearImmutableFile = clearImmutable

// immutableProbe is the gate's capability probe: it sets and clears the host
// immutable bit on a scratch file in the workspace, so the capability
// (CAP_LINUX_IMMUTABLE) and the workspace filesystem are both tested before
// the launch. The file has an unpredictable name (os.CreateTemp, O_EXCL) and is
// removed on every path; the bit is cleared before the removal, and a file that
// stays immutable is named in the error. A variable so tests can replace it.
var immutableProbe = func(ws string) (err error) {
	f, err := os.CreateTemp(ws, ".coi-immutable-probe-*")
	if err != nil {
		return fmt.Errorf("create a probe file: %w", err)
	}
	path := f.Name()
	_ = f.Close()
	return probeImmutableOn(path, setImmutableFile, clearImmutableFile)
}

// probeImmutableOn sets then clears the bit on path and removes the file.
func probeImmutableOn(path string, set, unset func(string) error) error {
	setErr := set(path)
	if setErr != nil {
		// The bit may be set despite the error: try to clear it so the file goes.
		_ = unset(path)
	} else if clrErr := unset(path); clrErr != nil {
		_ = os.Remove(path) // fails while immutable; the error below names the file
		return fmt.Errorf("the probe file %s is still immutable, remove it with `chattr -i` as root: %w", path, clrErr)
	}
	if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		if setErr != nil {
			return fmt.Errorf("%w (the probe file %s could not be removed: %v)", setErr, path, rmErr)
		}
		return fmt.Errorf("the probe file %s could not be removed: %w", path, rmErr)
	}
	return setErr
}
