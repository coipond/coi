package session

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

func TestSetup_RequiresInstanceType(t *testing.T) {
	_, err := Setup(context.Background(), SetupOptions{})
	if err == nil || !strings.Contains(err.Error(), "no instance type") {
		t.Fatalf("err = %v, want the missing instance type error", err)
	}
}

// stubInstanceTypeCheck makes the reuse-time instance kind check pass for a
// test that drives phaseReconcileExisting without an Incus.
func stubInstanceTypeCheck(t *testing.T) {
	t.Helper()
	orig := checkInstanceType
	checkInstanceType = func(string, instance.Type) error { return nil }
	t.Cleanup(func() { checkInstanceType = orig })
}

// The reuse phase refuses an existing instance of another kind before it
// starts, stops or deletes it.
func TestPhaseReconcileExisting_RefusesOtherInstanceKind(t *testing.T) {
	orig := checkInstanceType
	checkInstanceType = func(name string, _ instance.Type) error {
		return errors.New(name + " is an Incus \"virtual-machine\" instance")
	}
	t.Cleanup(func() { checkInstanceType = orig })
	t.Setenv("HOME", t.TempDir())
	fakeLimitsIncusCases(t, "ik-1", "config: {}\ndevices: {}\n", "STOPPED", "")
	st := &setupState{
		opts:   SetupOptions{Instance: instance.Container(), Persistent: true, Logger: func(string) {}},
		result: &SetupResult{ContainerName: "ik-1", Manager: container.NewManager("ik-1")},
	}
	if _, err := st.phaseReconcileExisting(context.Background()); err == nil || !strings.Contains(err.Error(), `"virtual-machine" instance`) {
		t.Fatalf("err = %v, want the kind mismatch", err)
	}
	if st.skipLaunch {
		t.Error("skipLaunch set after a refusal")
	}
}
