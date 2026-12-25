package session

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/network"
)

// Address wait.
//
// A container can start cleanly and still get no IPv4 address: the DHCP
// exchange is lost and systemd-networkd keeps waiting on the link that never
// answers. The wait here asks eth0 for a new lease once, restarts the
// container once where that is allowed, and then fails with
// container.ErrNoIPv4Address after logging the cause. It runs after the setup
// steps that write to disk or to the Incus config — they survive a restart
// and overlap with a slow-but-healthy DHCP — and before the forwarded
// sockets, published ports and timeout monitor, because a restart clears the
// guest's /tmp and /run, where the forwarded socket listeners live, so those
// steps must land on the final boot. The run path copies credentials before
// the wait, with the other overlapping steps, and repeats the copy after a
// restart for the same reason.

// AddressWaitOptions configures EnsureContainerAddress.
type AddressWaitOptions struct {
	// Network is the effective network config; nil means no network setup
	// runs, so no address is needed.
	Network *config.NetworkConfig
	// MayRestart allows the wait to restart the container once. Only a
	// container this command started may be restarted; one that was already
	// running must never be.
	MayRestart bool
	// Isolate re-installs the host-side boot block and bridge isolation for
	// the container's veth. A restart gives the container a new veth and the
	// old veth's chains stop every packet it is not bound to, so Isolate must
	// run on the new veth before the container can send traffic. It is called
	// after a restart and on no other path.
	Isolate func() error
	// ReadyTimeout bounds WaitForReady after the restart, in seconds
	// (0 means 30).
	ReadyTimeout int
	// Logger receives the progress lines and the failure diagnostics.
	Logger func(string)
}

// The address-wait timings are seams so tests do not sleep for seconds.
var (
	addressRenewAfter = 10 * time.Second // ask eth0 for a new lease after this
	addressWaitTotal  = 30 * time.Second // give up on this boot after this
	addressLockWait   = 30 * time.Second // wait for the restart locks
	addressLockPoll   = 250 * time.Millisecond
	addressExecWait   = 10 * time.Second // one in-container command
)

// ensureContainerAddress is the seam the callers go through; tests replace it.
var ensureContainerAddress = EnsureContainerAddress

// EnsureContainerAddress waits for the container's IPv4 address, asking for
// a new DHCP lease when the first window runs out and — when MayRestart —
// restarting the container once before giving up. It returns nil when no
// address is required (open mode without block_metadata_endpoint, or no
// network config) or when the address arrives; it returns the Incus error
// unchanged when Incus itself fails, and a container.ErrNoIPv4Address error
// when the address never arrives. A normal start (the lease lands at once)
// pays exactly one instance query here, and the network setup that follows
// reuses it from the lookup cache.
func EnsureContainerAddress(ctx context.Context, name string, opts AddressWaitOptions) error {
	logf := opts.Logger
	if logf == nil {
		logf = func(string) {}
	}
	if !addressRequired(opts.Network) {
		return nil
	}
	_, err := network.GetContainerIPContext(ctx, name, 0)
	if err == nil {
		return nil
	}
	if !errors.Is(err, container.ErrNoIPv4Address) {
		return err
	}
	// No lease yet. Without usable nft the network setup fails (or, in open
	// mode, warns) at once anyway: waiting here would only delay that verdict.
	if !network.NftUsable(opts.Network) {
		return nil
	}
	if m := opts.Network.Mode; m != "" && !m.IsOpen() {
		// Missing FORWARD rules for the container's bridge block DHCP itself,
		// and the network setup that normally adds them now runs after this
		// wait. A warning is enough: the setup repeats the call and fails
		// closed there if it is still needed.
		if _, _, err := network.EnsureContainerBridgeInTrustedZone(name); err != nil {
			logf(fmt.Sprintf("Warning: could not ensure bridge forwarding rules: %v", err))
		}
	}
	got, err := waitWithRenewal(ctx, name, logf)
	if err != nil {
		return err
	}
	if got {
		return nil
	}
	if !opts.MayRestart {
		logAddressFailure(ctx, name, logf)
		return container.SentinelError(container.ErrNoIPv4Address,
			fmt.Sprintf("container %s got no IPv4 address from DHCP after a lease renewal", name))
	}

	release, err := lockForAddressRestart(ctx, name, logf)
	if err != nil {
		return err
	}
	logf(fmt.Sprintf("Container %s still has no IPv4 address: restarting it once", name))
	restartErr := container.RestartContainer(name)
	// The restart is not bound to ctx (Incus has no cancellable restart): a
	// Ctrl+C during it lands here, on a container that may have come up with
	// no boot block on its new veth. Stop it before unwinding.
	if ctxErr := ctx.Err(); ctxErr != nil {
		release()
		_, _ = container.StopContainerQuiet(context.Background(), name, true)
		return ctxErr
	}
	if restartErr != nil {
		release()
		logAddressFailure(ctx, name, logf)
		return fmt.Errorf("%w: restarting container %s for a new DHCP lease failed: %w",
			container.ErrNoIPv4Address, name, restartErr)
	}
	isolateErr := opts.Isolate()
	release()
	if isolateErr != nil {
		return isolateErr
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 30
	}
	if err := WaitForReady(ctx, container.NewManager(name), readyTimeout, logf); err != nil {
		return err
	}
	got, err = waitWithRenewal(ctx, name, logf)
	if err != nil {
		return err
	}
	if got {
		return nil
	}
	logAddressFailure(ctx, name, logf)
	return container.SentinelError(container.ErrNoIPv4Address,
		fmt.Sprintf("container %s got no IPv4 address from DHCP after a lease renewal and one restart", name))
}

// addressRequired reports whether the launch needs the container's IPv4
// address: every non-open mode keys its rules by it, and open mode needs it
// only under block_metadata_endpoint. An unset mode counts as open, as coi
// run treats it.
func addressRequired(cfg *config.NetworkConfig) bool {
	if cfg == nil {
		return false
	}
	if cfg.Mode == "" || cfg.Mode.IsOpen() {
		return config.BoolVal(cfg.BlockMetadataEndpoint)
	}
	return true
}

// waitWithRenewal waits one boot's window for the lease: it polls to
// addressRenewAfter, asks eth0 for a new lease, and polls on to
// addressWaitTotal. It reports whether the address arrived; a non-nil error
// is an Incus failure or a cancelled ctx, returned unchanged — neither a
// renewal nor a restart can fix those.
func waitWithRenewal(ctx context.Context, name string, logf func(string)) (bool, error) {
	_, err := network.GetContainerIPContext(ctx, name, addressRenewAfter)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, container.ErrNoIPv4Address) {
		return false, err
	}
	renewGuestLease(ctx, name, addressRenewAfter, logf)
	_, err = network.GetContainerIPContext(ctx, name, addressWaitTotal-addressRenewAfter)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, container.ErrNoIPv4Address) {
		return false, err
	}
	return false, nil
}

// renewGuestLease asks systemd-networkd to re-run DHCP on eth0. reconfigure
// is the request that works: `networkctl renew` does nothing unless a lease
// is already bound (systemd dhcp4_renew), while reconfigure sends a fresh
// DISCOVER — a broadcast, which the boot block lets through. Without
// networkctl, or on any failure, the wait simply continues.
func renewGuestLease(ctx context.Context, name string, waited time.Duration, logf func(string)) {
	logf(fmt.Sprintf("Container %s has no IPv4 address after %s: asking eth0 for a new DHCP lease", name, waited))
	execCtx, cancel := context.WithTimeout(ctx, addressExecWait)
	defer cancel()
	if err := container.IncusExecQuietContext(execCtx, "exec", name, "--", "networkctl", "reconfigure", "eth0"); err != nil {
		logf(fmt.Sprintf("Warning: could not ask eth0 for a new DHCP lease: %v", err))
	}
}

// lockForAddressRestart holds the container's launch and cleanup locks across
// the restart: between the stop and the start the container is briefly
// STOPPED, and the address sweep could delete it, another launch could take
// its slot, or `coi clean` could delete it (clean takes the same lock pair
// before deleting a stopped container, for any name). A busy lock means
// another coi operation owns the container: wait for it up to
// addressLockWait, then give up on the restart — with the failure cause
// logged, because the container keeps running without an address and exit 7
// alone would not say why. A lock error that is not busy (an unwritable lock
// dir, say) ends the same way at once: no polling can fix it.
func lockForAddressRestart(ctx context.Context, name string, logf func(string)) (func(), error) {
	deadline := time.Now().Add(addressLockWait)
	for {
		release, err := TryLockForDelete(name)
		if err == nil {
			return release, nil
		}
		if !errors.Is(err, flock.ErrBusy) || !time.Now().Add(addressLockPoll).Before(deadline) {
			logAddressFailure(ctx, name, logf)
			return nil, container.SentinelError(container.ErrNoIPv4Address,
				fmt.Sprintf("container %s got no IPv4 address and cannot be restarted: %v", name, err))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(addressLockPoll):
		}
	}
}

// logAddressFailure logs the cause the old bare timeout left out: the
// guest's view of eth0 and the DHCP leases of the network it is attached to.
func logAddressFailure(ctx context.Context, name string, logf func(string)) {
	state, err := guestEth0State(ctx, name)
	switch {
	case strings.TrimSpace(state) != "":
		logf(fmt.Sprintf("Container %s eth0 state:\n%s", name, sanitizeGuestOutput(state)))
	case err != nil:
		logf(fmt.Sprintf("Warning: could not read the eth0 state of container %s: %v", name, err))
	}
	logAddressLeases(name, logf)
}

// guestEth0State reads eth0's state from inside the container: networkd's
// view when it manages the interface (it names the DHCP client state), ip's
// when it does not or networkctl is absent.
func guestEth0State(ctx context.Context, name string) (string, error) {
	execCtx, cancel := context.WithTimeout(ctx, addressExecWait)
	defer cancel()
	if out, err := container.IncusOutputContext(execCtx, "exec", name, "--", "networkctl", "status", "eth0"); err == nil {
		return out, nil
	}
	out, err := container.IncusOutputContext(execCtx, "exec", name, "--", "ip", "addr", "show", "eth0")
	if err != nil && strings.TrimSpace(out) == "" {
		return "", err
	}
	return out, nil
}

// sanitizeGuestOutput strips control characters from in-container output
// before it reaches the log: a reused container is not trusted and controls
// the `ip` and `networkctl` binaries. Newline is kept so the log stays
// line-based.
func sanitizeGuestOutput(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
}
