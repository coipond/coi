package session

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

type bootBlockResult struct {
	err      error
	applied  []config.NetworkMode
	incusLog string
	logs     []string
}

func bootBlockCase(t *testing.T, typ instance.Type, mode config.NetworkMode, blockErr error) bootBlockResult {
	t.Helper()
	var r bootBlockResult
	logPath := fakeLimitsIncus(t, "bb-1", "")
	old := applyBootIsolation
	t.Cleanup(func() { applyBootIsolation = old })
	applyBootIsolation = func(name string, m config.NetworkMode) error {
		r.applied = append(r.applied, m)
		return blockErr
	}
	opts := SetupOptions{
		Instance: typ,
		Network:  NetworkOptions{Config: &config.NetworkConfig{Mode: mode}},
		Logger:   func(s string) { r.logs = append(r.logs, s) },
	}
	res := &SetupResult{ContainerName: "bb-1", Manager: container.NewManager("bb-1")}
	r.err = applyBootBlockAfterStart(opts, res)
	b, _ := os.ReadFile(logPath)
	r.incusLog = string(b)
	return r
}

// A VM gets the boot block in every mode, open included.
func TestBootBlock_VMOpenModeIsApplied(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeOpen, config.NetworkModeRestricted, config.NetworkModeAllowlist} {
		r := bootBlockCase(t, instance.VM(), mode, nil)
		if r.err != nil || len(r.applied) != 1 || r.applied[0] != mode {
			t.Errorf("vm %s: err=%v applied=%v", mode, r.err, r.applied)
		}
	}
}

// A VM in open mode fails the launch (and stops the VM) when the block fails.
func TestBootBlock_VMOpenModeErrorFailsLaunch(t *testing.T) {
	r := bootBlockCase(t, instance.VM(), config.NetworkModeOpen, errors.New("no nft"))
	if r.err == nil || !strings.Contains(r.err.Error(), "boot network block failed in open mode") || !strings.Contains(r.err.Error(), "no nft") {
		t.Fatalf("err = %v", r.err)
	}
	if !strings.Contains(r.incusLog, "stop") {
		t.Errorf("the VM was not stopped:\n%s", r.incusLog)
	}
}

// A container in open mode keeps the old behaviour: a failed block is a warning.
func TestBootBlock_ContainerOpenModeUnchanged(t *testing.T) {
	r := bootBlockCase(t, instance.Container(), config.NetworkModeOpen, errors.New("no nft"))
	if r.err != nil || len(r.applied) != 1 {
		t.Fatalf("err=%v applied=%v", r.err, r.applied)
	}
	if strings.Contains(r.incusLog, "stop") || len(r.logs) != 1 || !strings.Contains(r.logs[0], "boot block not applied (open mode)") {
		t.Errorf("incus:\n%s\nlogs: %v", r.incusLog, r.logs)
	}
	// Restricted still fails closed.
	if r := bootBlockCase(t, instance.Container(), config.NetworkModeRestricted, errors.New("no nft")); r.err == nil {
		t.Error("container restricted: no error")
	}
}
