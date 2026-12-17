// Package instance names the kind of Incus instance coi runs a session in
// (an LXC container or a VM) and holds the per-kind behaviour the launch
// path needs. It imports nothing from container or session so both can depend
// on it. It is deliberately not vmhost: vmhost detects that coi itself runs
// inside a VM; this package says what coi creates.
package instance

import (
	"fmt"
	"time"
)

// Kind is the value of `[container] backend`.
type Kind string

const (
	// KindContainer is an LXC system container (the shared-kernel mode).
	KindContainer Kind = "container"
	// KindVM is an Incus VM (qemu). Its own hardening key
	// set replaces the LXC-only keys.
	KindVM Kind = "vm"
)

// Kinds lists the allowed values, in the order error messages show them.
func Kinds() []Kind { return []Kind{KindContainer, KindVM} }

// ParseKind validates s as an instance kind. There is no default: an empty or
// unknown value is an error naming the allowed values.
func ParseKind(s string) (Kind, error) {
	switch Kind(s) {
	case KindContainer, KindVM:
		return Kind(s), nil
	}
	return "", fmt.Errorf("[container] backend = %q is invalid: allowed values are %q and %q", s, KindContainer, KindVM)
}

// FromKind returns the Type for k.
func FromKind(k Kind) (Type, error) {
	switch k {
	case KindContainer:
		return Container(), nil
	case KindVM:
		return VM(), nil
	}
	return nil, fmt.Errorf("[container] backend = %q is invalid", string(k))
}

// Type is the per-kind behaviour of instance creation. It grows one method
// per concern as a concern needs a per-kind answer; it started with what the two
// `incus init` sites need.
type Type interface {
	// Kind is the kind this Type creates.
	Kind() Kind
	// InitFlags are the extra `incus init` flags the kind needs.
	InitFlags() []string
	// ImageAlias maps a configured image alias to the alias this kind's image
	// is stored under. The namespaces are disjoint (and not prefixes of one
	// another: image version listing matches by prefix), so a container image
	// is never launched as a VM or the reverse.
	ImageAlias(alias string) string
	// UsesContainerKeys reports whether the kind takes the LXC-only instance
	// config keys (kernel-surface policy, UID-namespace isolation, the
	// privileged check). A VM does not; it gets its own hardening key set.
	UsesContainerKeys() bool
	// IncusImageType is the `type` Incus reports for an image this kind can
	// launch ("container" or "virtual-machine"). An alias is checked against
	// it: the "-vm" suffix alone cannot tell a VM image from a container image
	// a user happened to name "foo-vm".
	IncusImageType() string
	// ReadyTimeoutSeconds is the default window a session waits for a started
	// instance to be ready (running, able to exec, out of early boot) when
	// `[container] ready_timeout` is not set. The one place per-kind boot time
	// is decided.
	ReadyTimeoutSeconds() int
	// StartSettleTimeout bounds the poll that checks whether an instance came
	// up although `incus start` reported an error.
	StartSettleTimeout() time.Duration
}

type containerType struct{}

// ImageAlias is the alias unchanged: container images keep their names.
func (containerType) ImageAlias(alias string) string { return alias }

// UsesContainerKeys is true: a container takes the LXC config keys.
func (containerType) UsesContainerKeys() bool { return true }

// IncusImageType is "container".
func (containerType) IncusImageType() string { return "container" }

// ReadyTimeoutSeconds is 30: a container is ready within a few seconds.
func (containerType) ReadyTimeoutSeconds() int { return 30 }

// StartSettleTimeout is 5 s.
func (containerType) StartSettleTimeout() time.Duration { return 5 * time.Second }

// Kind reports KindContainer.
func (containerType) Kind() Kind { return KindContainer }

// InitFlags adds no `incus init` flag: a container is the default instance.
func (containerType) InitFlags() []string { return nil }

type vmType struct{}

// IncusImageType is "virtual-machine".
func (vmType) IncusImageType() string { return "virtual-machine" }

// Kind reports KindVM.
func (vmType) Kind() Kind { return KindVM }

// InitFlags creates a virtual machine instead of a container.
func (vmType) InitFlags() []string { return []string{"--vm"} }

// ImageAlias puts VM images under a "-vm" suffix ("coi-default-vm").
func (vmType) ImageAlias(alias string) string { return alias + vmAliasSuffix }

// ReadyTimeoutSeconds is 300: a VM boots a guest kernel, systemd and
// incus-agent before it can run a command (about 12 s on an idle host, minutes
// on a loaded one).
func (vmType) ReadyTimeoutSeconds() int { return 300 }

// StartSettleTimeout is vmStartSettle: the longest a VM was measured to need
// between `incus start` and its first successful exec, with margin.
func (vmType) StartSettleTimeout() time.Duration { return vmStartSettle }

// vmStartSettle is the VM start-settle bound. See the commit that set it for
// the measurements.
const vmStartSettle = 120 * time.Second

// UsesContainerKeys is false: the LXC-only keys do not exist on a VM.
func (vmType) UsesContainerKeys() bool { return false }

// vmAliasSuffix ends every VM image alias ("coi-default-vm"), so a VM image
// sorts beside its container image and is never mistaken for it: the kind is
// read from Incus's image type, not from this name.
const vmAliasSuffix = "-vm"

// VM returns the VM Type.
func VM() Type { return vmType{} }

// Container returns the container Type.
func Container() Type { return containerType{} }
