package limits

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

func TestRefuseUnsupported_VMRefusesContainerOnlyLimits(t *testing.T) {
	cases := []struct {
		key  string
		opts ApplyOptions
	}{
		{"limits.cpu.allowance", ApplyOptions{CPU: CPULimits{Allowance: "50%"}}},
		{"limits.cpu.priority", ApplyOptions{CPU: CPULimits{Priority: 3}}},
		{"limits.memory.enforce", ApplyOptions{Memory: MemoryLimits{Enforce: "soft"}}},
		{"limits.memory.swap", ApplyOptions{Memory: MemoryLimits{Swap: "true"}}},
		{"limits.processes", ApplyOptions{Runtime: RuntimeLimits{MaxProcesses: 10000}}},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			err := RefuseUnsupported(instance.VM(), tc.opts)
			want := tc.key + ` is not supported with [container] backend = "vm": `
			if err == nil || !strings.HasPrefix(err.Error(), want) || len(err.Error()) == len(want) {
				t.Fatalf("err = %v, want prefix %q and a reason", err, want)
			}
			if err := RefuseUnsupported(instance.Container(), tc.opts); err != nil {
				t.Errorf("container: %v, want nil", err)
			}
		})
	}
}

// The limits a VM has pass: vCPUs, RAM, disk size and block I/O.
func TestRefuseUnsupported_VMAllowsVMLimits(t *testing.T) {
	opts := ApplyOptions{
		CPU:    CPULimits{Count: "2"},
		Memory: MemoryLimits{Limit: "4GiB"},
		Disk:   DiskLimits{Read: "10MiB/s", Write: "5MiB/s", Max: "20MiB/s", Size: "20GiB", Priority: 2},
	}
	if err := RefuseUnsupported(instance.VM(), opts); err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	if err := RefuseUnsupported(instance.VM(), ApplyOptions{}); err != nil {
		t.Errorf("no limits: err = %v, want nil", err)
	}
}
