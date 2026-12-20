package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

// projectLimits is a [limits.network] egress rate; fromProject is the marker
// config sets when a project config or profile set it.
func projectLimits(rate string, fromProject bool) *config.LimitsConfig {
	l := &config.LimitsConfig{}
	l.Network.Egress = rate
	l.Network.EgressFromProject = fromProject
	return l
}

// The Incus cap of the instances below: the user's, on the instance or from a
// profile (the fake shows only the expanded config).
const userIncusCap = "5Mbit"

// projectRateCases: a rate from a project looser than the user's Incus cap is
// refused before any write or start; a tighter one and a trusted looser one
// are applied.
var projectRateCases = []struct {
	name        string
	rate        string
	fromProject bool
	wantErr     bool
}{
	{"project looser", "10Gbit", true, true},
	{"project tighter", "2Mbit", true, false},
	{"trusted looser", "10Gbit", false, false},
}

const noRemedyThatRaises = "device set"

// assertProjectRefusal checks a project-rate refusal. remedy is the text the
// ordinary mismatch refusal appends; this refusal must not carry it ("" =
// the path has none).
func assertProjectRefusal(t *testing.T, err error, rate, remedy string) {
	t.Helper()
	if err == nil {
		t.Fatal("want a refusal")
	}
	for _, s := range []string{"limits.network.egress", rate, userIncusCap, "~/.coi/config.toml"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error lacks %q: %v", s, err)
		}
	}
	if strings.Contains(err.Error(), "needs a bridged") || strings.Count(err.Error(), rate) != 1 || strings.Contains(err.Error(), "looser than it") {
		t.Errorf("want the plain refusal, no NIC hint, the rate once: %v", err)
	}
	if remedy != "" && strings.Contains(err.Error(), remedy) {
		t.Errorf("the refusal must not carry the remedy %q: %v", remedy, err)
	}
	if strings.Contains(err.Error(), noRemedyThatRaises) {
		t.Errorf("the refusal must not tell the user to raise the Incus cap: %v", err)
	}
}

// kinds with the user's Incus cap already on eth0, and the config after a cap
// of rate is written.
func projectKinds() map[string]func(rate string) (before, after string) {
	mk := func(base string) func(string) (string, string) {
		return func(rate string) (string, string) {
			before := base + "    limits.egress: " + userIncusCap + "\n"
			return before, base + "    limits.egress: " + rate + "\n"
		}
	}
	return map[string]func(string) (string, string){
		"container": mk(nicMissingYAML + nicKeysYAML),
	}
}

func TestCreateAndStartContainer_ProjectEgressRate(t *testing.T) {
	for kind, mk := range projectKinds() {
		for i, tc := range projectRateCases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				name := fmt.Sprintf("pr-create-%s-%d", kind, i)
				before, after := mk(tc.rate)
				logPath := fakeLimitsIncusCases(t, name, before, "", egressWriteCase(tc.rate, after))
				opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}, LimitsConfig: projectLimits(tc.rate, tc.fromProject)}
				opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
				result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
				err := createAndStartContainer(context.Background(), result, opts, "img", name)
				checkProjectOutcome(t, logPath, name, tc.rate, tc.wantErr, err)
			})
		}
	}
}

func TestRestartStoppedContainer_ProjectEgressRate(t *testing.T) {
	for kind, mk := range projectKinds() {
		for i, tc := range projectRateCases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				name := fmt.Sprintf("pr-restart-%s-%d", kind, i)
				before, after := mk(tc.rate)
				logPath := fakeLimitsIncusCases(t, name, before, "STOPPED", egressWriteCase(tc.rate, after))
				result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
				opts := &SetupOptions{Logger: func(string) {}, LimitsConfig: projectLimits(tc.rate, tc.fromProject)}
				opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
				err := restartStoppedContainer(context.Background(), result, opts, name)
				checkProjectOutcome(t, logPath, name, tc.rate, tc.wantErr, err)
			})
		}
	}
}

// checkProjectOutcome: a refusal writes nothing and starts nothing; otherwise
// the rate is set before the start.
func checkProjectOutcome(t *testing.T, logPath, name, rate string, wantErr bool, err error) {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	if wantErr {
		assertProjectRefusal(t, err, rate, "")
		if strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "limits.egress=") || strings.Contains(string(b), "user.coi.egress") {
			t.Errorf("want no cap write and no start, calls:\n%s", b)
		}
		return
	}
	set, start := strings.Index(string(b), "config device set "+name+" eth0 limits.egress="+rate), strings.Index(string(b), "start "+name)
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the cap set before the start (err %v), calls:\n%s", err, b)
	}
}

// A RUNNING instance is checked too, with and without --container: a project
// rate looser than the user's Incus cap is refused, and the refusal does not
// tell the user to raise that cap.
func TestPhaseReconcileExisting_ProjectEgressRate(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		for i, tc := range projectRateCases {
			t.Run(fmt.Sprintf("explicit=%v/%s", explicit, tc.name), func(t *testing.T) {
				ws := t.TempDir()
				name := fmt.Sprintf("pr-reuse-%v-%d", explicit, i)
				logPath := fakeLimitsIncusStatus(t, name, nicReuseYAML(ws, "    limits.egress: "+userIncusCap+"\n"), "RUNNING")
				opts := SetupOptions{Persistent: true, WorkspacePath: ws, Logger: func(string) {}, LimitsConfig: projectLimits(tc.rate, tc.fromProject)}
				if explicit {
					opts.ContainerName = name
				}
				opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
				st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
				_, err := st.phaseReconcileExisting(context.Background())
				if tc.wantErr {
					assertProjectRefusal(t, err, tc.rate, egressRemedy(name, explicit))
				} else if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
					// Not looser than the Incus cap: the ordinary mismatch (the
					// running cap is not the configured rate) applies.
					t.Fatalf("want the ordinary mismatch refusal, got %v", err)
				}
				if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "limits.egress=") {
					t.Errorf("want no start and no cap write, calls:\n%s", b)
				}
			})
		}
	}
}

func TestConfigureContainer_ProjectEgressRate(t *testing.T) {
	network.SetSudoAllowed(false)
	t.Cleanup(func() { network.SetSudoAllowed(true) })
	for i, tc := range projectRateCases {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("cfg-project-%d", i)
			logPath := fakeLimitsIncusCases(t, name, nicEgressYAML(userIncusCap), "RUNNING", "  *\" id -u \"*) echo 1000 ;;\n")
			opts := ConfigureOptions{ContainerName: name, Logger: func(string) {}, LimitsConfig: projectLimits(tc.rate, tc.fromProject)}
			_, err := ConfigureContainer(context.Background(), opts)
			if tc.wantErr {
				assertProjectRefusal(t, err, tc.rate, configureEgressRemedy(name))
			} else if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
				t.Fatalf("want the ordinary mismatch refusal, got %v", err)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "exec ") || len(limitWrites(t, logPath)) != 0 {
				t.Errorf("nothing may be applied, calls:\n%s", b)
			}
		})
	}
}

// The marker travels from the loaded config to the applied cap.
func TestEgressRate_CarriesTheMarker(t *testing.T) {
	if got := EgressRate(projectLimits("5Mbit", true)); got != (container.EgressCap{Rate: "5Mbit", FromProject: true}) {
		t.Errorf("EgressRate = %+v", got)
	}
	if got := EgressRate(projectLimits("5Mbit", false)); got.FromProject {
		t.Errorf("EgressRate = %+v, want a trusted rate", got)
	}
	if got := EgressRate(nil); got != (container.EgressCap{}) {
		t.Errorf("EgressRate(nil) = %+v", got)
	}
}

// loadedTree writes a HOME (user config body, trusted profiles) and a
// workspace (project config body, project profiles), loads the config from it
// and applies profile ("" = none).
func loadedTree(t *testing.T, user, project, profile string, trusted, projectProfiles map[string]string) *config.Config {
	t.Helper()
	home, ws := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	write := func(path, body string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".coi", "config.toml"), "[network]\nmode = \"open\"\n"+user)
	if project != "" {
		write(filepath.Join(ws, ".coi", "config.toml"), project)
	}
	for n, b := range trusted {
		write(filepath.Join(home, ".coi", "profiles", n, "config.toml"), b)
	}
	for n, b := range projectProfiles {
		write(filepath.Join(ws, ".coi", "profiles", n, "config.toml"), b)
	}
	t.Chdir(ws)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if profile != "" {
		if err := cfg.ApplyProfile(profile); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func egressTOML(rate string) string { return "[limits.network]\negress = \"" + rate + "\"\n" }

// From the loaded config to the write. With no global cap, a project profile
// that only inherits a trusted profile's 100Mbit does not replace the 5Mbit
// the user set in Incus: the rate is the project's.
func TestApplyNICEgressLimit_InheritedProjectRateKeepsTheIncusCap(t *testing.T) {
	cfg := loadedTree(t, "", "", "dev",
		map[string]string{"fast": egressTOML("100Mbit")},
		map[string]string{"dev": "inherits = \"fast\"\n"})
	logPath := fakeLimitsIncusCases(t, "inh-1", nicEgressYAML(userIncusCap), "", egressWriteCase("100Mbit", nicEgressYAML("100Mbit")))
	err := ApplyNICEgressLimit("inh-1", EgressRate(&cfg.Limits))
	assertProjectRefusal(t, err, "100Mbit", "")
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "limits.egress=") {
		t.Errorf("want no cap write, calls:\n%s", b)
	}
	// The trusted profile applied directly replaces the user's cap.
	cfg = loadedTree(t, "", "", "fast", map[string]string{"fast": egressTOML("100Mbit")}, nil)
	logPath = fakeLimitsIncusCases(t, "inh-2", nicEgressYAML(userIncusCap), "", egressWriteCase("100Mbit", nicEgressYAML("100Mbit")))
	if err := ApplyNICEgressLimit("inh-2", EgressRate(&cfg.Limits)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "limits.egress=100Mbit") {
		t.Errorf("want the trusted cap written, calls:\n%s", b)
	}
}

// A trusted 100Mbit over the user's 5Mbit is applied; a project that lowers it
// to 50Mbit is applied too: the user already asked for more.
func TestApplyNICEgressLimit_ProjectLoweringATrustedRateIsApplied(t *testing.T) {
	cfg := loadedTree(t, egressTOML("100Mbit"), egressTOML("50Mbit"), "", nil, nil)
	if got := EgressRate(&cfg.Limits); got != (container.EgressCap{Rate: "50Mbit"}) {
		t.Fatalf("EgressRate = %+v, want a trusted 50Mbit", got)
	}
	logPath := fakeLimitsIncusCases(t, "low-1", nicEgressYAML(userIncusCap), "", egressWriteCase("50Mbit", nicEgressYAML("50Mbit")))
	if err := ApplyNICEgressLimit("low-1", EgressRate(&cfg.Limits)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "limits.egress=50Mbit") {
		t.Errorf("want 50Mbit written, calls:\n%s", b)
	}
}

// The refusal of a project rate over an Incus cap carries no remedy: the
// ordinary mismatch refusal does, and tells the user to change the cap.
func TestRefuseNICEgressLimitMismatch_ProjectRateHasNoRemedy(t *testing.T) {
	fakeLimitsIncus(t, "egress-prem", nicEgressYAML(userIncusCap))
	const remedy = "stop it and launch again"
	err := RefuseNICEgressLimitMismatch("egress-prem", container.EgressCap{Rate: "10Gbit", FromProject: true}, remedy)
	assertProjectRefusal(t, err, "10Gbit", remedy)
	err = RefuseNICEgressLimitMismatch("egress-prem", container.EgressCap{Rate: "10Gbit"}, remedy)
	if err == nil || !strings.Contains(err.Error(), remedy) {
		t.Errorf("the ordinary mismatch must carry the remedy, got %v", err)
	}
}

// A plain project profile's own rate, read as `coi build --all` and the
// profile paths read it, is refused over a tighter cap set in Incus and
// nothing is written.
func TestApplyNICEgressLimit_PlainProjectProfileKeepsTheIncusCap(t *testing.T) {
	cfg := loadedTree(t, "", "", "", map[string]string{"fast": egressTOML("100Mbit")}, map[string]string{"dev": egressTOML("10Gbit")})
	p := cfg.GetProfile("dev")
	if p == nil {
		t.Fatal("no profile dev")
	}
	logPath := fakeLimitsIncusCases(t, "plain-prof", nicEgressYAML(userIncusCap), "", egressWriteCase("10Gbit", nicEgressYAML("10Gbit")))
	err := ApplyNICEgressLimit("plain-prof", EgressRate(p.Limits))
	assertProjectRefusal(t, err, "10Gbit", "")
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "limits.egress=") {
		t.Errorf("want no cap write, calls:\n%s", b)
	}
}
