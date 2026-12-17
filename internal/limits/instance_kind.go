package limits

import (
	"errors"
	"fmt"

	"github.com/coipond/coi/internal/instance"
)

// containerOnlyLimit is a limit key that only exists for a container, with the
// reason it is refused on a VM.
type containerOnlyLimit struct{ key, reason string }

// containerOnlyLimits lists, in the order they are reported, the limits a VM
// does not have: CPU weights, the memory cgroup knobs and
// the process cap are cgroup features of a shared-kernel container, while a VM
// has vCPUs, RAM and a disk.
var containerOnlyLimits = []containerOnlyLimit{
	{"limits.cpu.allowance", "a CPU allowance is a cgroup weight of a shared-kernel container; a VM has vCPUs (limits.cpu)"},
	{"limits.cpu.priority", "CPU priority is a cgroup scheduling hint of a shared-kernel container; a VM has vCPUs (limits.cpu)"},
	{"limits.memory.enforce", "soft/hard enforcement is a memory cgroup mode of a container; a VM's RAM is fixed by limits.memory"},
	{"limits.memory.swap", "swap control is a memory cgroup knob of a container; a VM manages its own swap"},
	{"limits.processes", "a process cap is a pids cgroup limit of a container; a VM's guest kernel has its own process table"},
}

// UnsupportedLimits returns, in the order of containerOnlyLimits, one
// `<key> is not supported with [container] backend = "vm": <reason>` entry for
// every limit opts sets that the instance kind does not have. A container
// supports every limit, so it returns nil.
func UnsupportedLimits(t instance.Type, opts ApplyOptions) []string {
	if t == nil || t.Kind() != instance.KindVM {
		return nil
	}
	desired := DesiredLimits(opts)
	var out []string
	for _, l := range containerOnlyLimits {
		if desired[l.key] != "" {
			out = append(out, fmt.Sprintf("%s is not supported with [container] backend = %q: %s", l.key, string(t.Kind()), l.reason))
		}
	}
	return out
}

// RefuseUnsupported returns an error naming the first limit UnsupportedLimits
// finds. It is a pure check, made before any Incus call; nothing is dropped or
// ignored.
func RefuseUnsupported(t instance.Type, opts ApplyOptions) error {
	if got := UnsupportedLimits(t, opts); len(got) > 0 {
		return errors.New(got[0])
	}
	return nil
}
