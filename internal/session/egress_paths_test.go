package session

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// egressWriteCase makes the fake `incus` keep a limits.egress written with
// `config device set`: afterwards `config show` prints after, so the
// read-back shows the cap. refuseEgressCase refuses that write.
func egressWriteCase(rate, after string) string {
	return `  *"config device set "*"limits.egress=` + rate + `"*) printf '` +
		strings.ReplaceAll(after, "\n", "\\n") + `' > "$d/config.yaml" ;;
`
}

const refuseEgressCase = `  *"config device set "*"limits.egress="*) echo "Error: limits.egress refused" >&2; exit 1 ;;
`

// egressKind is one instance kind of the create and restart tests: the
// config it starts with and the config after the cap is written.
type egressKind struct {
	before, after string
}

func egressKinds() map[string]egressKind {
	return map[string]egressKind{
		"container": {nicMissingYAML + nicKeysYAML, nicEgressYAML("10Mbit")},
	}
}

func egressLimits(rate string) *config.LimitsConfig {
	l := &config.LimitsConfig{}
	l.Network.Egress = rate
	return l
}

func indexOfCall(log, call string) int { return strings.Index(log, call) }

// A fresh instance gets its cap on eth0, verified, before `start`; a cap Incus
// refuses aborts the launch and nothing starts. Open mode, so the NIC
// security check is not what produces the error.
func TestCreateAndStartContainer_EgressCap(t *testing.T) {
	for kind, k := range egressKinds() {
		t.Run(kind+"/set before start", func(t *testing.T) {
			name := "eg-create-ok-" + kind
			logPath := fakeLimitsIncusCases(t, name, k.before, "", egressWriteCase("10Mbit", k.after))
			opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}, LimitsConfig: egressLimits("10Mbit")}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			_ = createAndStartContainer(context.Background(), result, opts, "img", name)
			b, _ := os.ReadFile(logPath)
			set, start := indexOfCall(string(b), "config device set "+name+" eth0 limits.egress=10Mbit"), indexOfCall(string(b), "start "+name)
			if set < 0 || start < 0 || set > start {
				t.Errorf("want the cap set before the start, calls:\n%s", b)
			}
		})
		t.Run(kind+"/refused cap never starts", func(t *testing.T) {
			name := "eg-create-bad-" + kind
			logPath := fakeLimitsIncusCases(t, name, k.before, "", refuseEgressCase)
			opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}, LimitsConfig: egressLimits("10Mbit")}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			err := createAndStartContainer(context.Background(), result, opts, "img", name)
			if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
				t.Fatalf("want an error naming limits.network.egress, got %v", err)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start "+name) {
				t.Errorf("want no start, calls:\n%s", b)
			}
		})
	}
}

// A stopped reused instance gets the configured cap before its restart; a cap
// Incus refuses aborts the restart.
func TestRestartStoppedContainer_EgressCap(t *testing.T) {
	for kind, k := range egressKinds() {
		t.Run(kind+"/set before start", func(t *testing.T) {
			name := "eg-restart-ok-" + kind
			logPath := fakeLimitsIncusCases(t, name, k.before, "STOPPED", egressWriteCase("10Mbit", k.after))
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			opts := &SetupOptions{Logger: func(string) {}, LimitsConfig: egressLimits("10Mbit")}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			_ = restartStoppedContainer(context.Background(), result, opts, name)
			b, _ := os.ReadFile(logPath)
			set, start := indexOfCall(string(b), "config device set "+name+" eth0 limits.egress=10Mbit"), indexOfCall(string(b), "start "+name)
			if set < 0 || start < 0 || set > start {
				t.Errorf("want the cap set before the start, calls:\n%s", b)
			}
		})
		t.Run(kind+"/refused cap never starts", func(t *testing.T) {
			name := "eg-restart-bad-" + kind
			logPath := fakeLimitsIncusCases(t, name, k.before, "STOPPED", refuseEgressCase)
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			opts := &SetupOptions{Logger: func(string) {}, LimitsConfig: egressLimits("10Mbit")}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			err := restartStoppedContainer(context.Background(), result, opts, name)
			if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
				t.Fatalf("want an error naming limits.network.egress, got %v", err)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start "+name) {
				t.Errorf("want no start, calls:\n%s", b)
			}
		})
	}
}

// An instance coi does not reconcile (RUNNING, or STOPPED and named with
// --container) is refused without a start or a device write when its cap
// differs from the config; a matching cap is reused.
func TestPhaseReconcileExisting_EgressCapMismatch(t *testing.T) {
	tests := []struct {
		current string
		wantErr bool
	}{
		{"", true}, {"20Mbit", true}, {"10Mbit", false},
	}
	for i, tc := range tests {
		for _, kind := range []struct {
			status   string
			explicit bool
		}{{"RUNNING", false}, {"RUNNING", true}, {"STOPPED", true}} {
			explicit := kind.explicit
			t.Run(fmt.Sprintf("%s/current=%q/explicit=%v", kind.status, tc.current, explicit), func(t *testing.T) {
				ws := t.TempDir()
				name := fmt.Sprintf("eg-reuse-%s-%d-%v", strings.ToLower(kind.status), i, explicit)
				keys := ""
				if tc.current != "" {
					keys = "    limits.egress: " + tc.current + "\n"
				}
				logPath := fakeLimitsIncusStatus(t, name, nicReuseYAML(ws, keys), kind.status)
				opts := SetupOptions{Persistent: true, WorkspacePath: ws, Logger: func(string) {}, LimitsConfig: egressLimits("10Mbit")}
				if explicit {
					opts.ContainerName = name
				}
				opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
				st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
				_, err := st.phaseReconcileExisting(context.Background())
				b, _ := os.ReadFile(logPath)
				if !tc.wantErr {
					// A stopped instance then fails later, at the fake's boot
					// network block; it got past the check if it was started.
					if err != nil && (kind.status == "RUNNING" || !strings.Contains(string(b), "start "+name)) {
						t.Fatalf("want reuse, got %v, calls:\n%s", err, b)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
					t.Fatalf("want a refusal naming limits.network.egress, got %v", err)
				}
				if strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "config device") {
					t.Errorf("want no start and no device write, calls:\n%s", b)
				}
			})
		}
	}
}
