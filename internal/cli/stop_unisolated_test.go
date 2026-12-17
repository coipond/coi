package cli

import (
	"errors"
	"strings"
	"testing"
)

func fakeStopUnisolated(t *testing.T, stopErr error, exists bool) *[]string {
	t.Helper()
	oStop, oExists, oClean, oIP := stopInstance, instanceExists, cleanupFirewall, containerIPFast
	t.Cleanup(func() { stopInstance, instanceExists, cleanupFirewall, containerIPFast = oStop, oExists, oClean, oIP })
	containerIPFast = func(string) (string, error) { return "", nil }
	var cleaned []string
	stopInstance = func(string) error { return stopErr }
	instanceExists = func(string) (bool, error) { return exists, nil }
	cleanupFirewall = func(name, _ string) { cleaned = append(cleaned, name) }
	return &cleaned
}

// An instance that died during boot is already gone (Incus deletes an
// ephemeral one when it stops): the stop fails, yet its boot block and rules
// are removed and the original error is what is reported.
func TestStopUnisolated_GoneInstanceStillCleansFirewall(t *testing.T) {
	cleaned := fakeStopUnisolated(t, errors.New("Instance not found"), false)
	err := stopUnisolated("coi-x-1", errors.New("container stopped during boot"))
	if len(*cleaned) != 1 || (*cleaned)[0] != "coi-x-1" {
		t.Fatalf("firewall cleanup calls = %v, want one for coi-x-1", *cleaned)
	}
	if err == nil || !strings.Contains(err.Error(), "container stopped during boot") {
		t.Errorf("err = %v, want the original error", err)
	}
}

// A stop that fails with the instance still there keeps the boot block: it is
// the only thing keeping the instance off the network.
func TestStopUnisolated_StillPresentKeepsBootBlock(t *testing.T) {
	cleaned := fakeStopUnisolated(t, errors.New("busy"), true)
	err := stopUnisolated("coi-x-2", errors.New("isolation failed"))
	if len(*cleaned) != 0 {
		t.Errorf("firewall cleaned although the instance still exists: %v", *cleaned)
	}
	if err == nil || !strings.Contains(err.Error(), "failed to stop the container") {
		t.Errorf("err = %v", err)
	}
}

func TestStopUnisolated_StoppedCleansFirewall(t *testing.T) {
	cleaned := fakeStopUnisolated(t, nil, true)
	_ = stopUnisolated("coi-x-3", errors.New("isolation failed"))
	if len(*cleaned) != 1 {
		t.Errorf("cleanup calls = %v", *cleaned)
	}
}
