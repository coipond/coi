package session

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

const nicNoEgressYAML = "config: {}\ndevices:\n  eth0:\n    type: nic\n"

func nicEgressYAML(rate string) string { return nicNoEgressYAML + "    limits.egress: " + rate + "\n" }

// nicOwnedEgressYAML is an instance whose eth0 cap is the one coi recorded.
func nicOwnedEgressYAML(rate string) string {
	return "config:\n  user.coi.egress: " + rate + "\ndevices:\n  eth0:\n    type: nic\n    limits.egress: " + rate + "\n"
}

// A set that Incus refuses, and a set whose read-back differs, both fail the
// launch with an error naming limits.egress. Limits are not network-mode
// dependent: there is no mode parameter, so open mode cannot degrade to a
// warning.
func TestApplyNICEgressLimit_FailureIsFatal(t *testing.T) {
	refuse := `  *"config device set "*"limits.egress"*) echo "Error: refused" >&2; exit 1 ;;
`
	cases := map[string]string{
		"set-refused":       refuse,
		"readback-mismatch": "", // the fake never stores the value
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			logPath := fakeLimitsIncusCases(t, "egress-fail", nicNoEgressYAML, "", extra)
			err := ApplyNICEgressLimit("egress-fail", container.EgressCap{Rate: "10Mbit"})
			if err == nil || !strings.Contains(err.Error(), "limits.egress") || !strings.Contains(err.Error(), "limits.network.egress") {
				t.Fatalf("want a fatal error naming limits.network.egress and limits.egress, got %v", err)
			}
			b, _ := os.ReadFile(logPath)
			if strings.Contains(string(b), " start ") {
				t.Errorf("an instance must never start on this path, calls:\n%s", b)
			}
		})
	}
}

func TestApplyNICEgressLimit_Applies(t *testing.T) {
	store := `  *"config device set "*"limits.egress=10Mbit"*) printf '` + strings.ReplaceAll(nicEgressYAML("10Mbit"), "\n", "\\n") + `' > "$d/config.yaml" ;;
`
	logPath := fakeLimitsIncusCases(t, "egress-ok", nicNoEgressYAML, "", store)
	if err := ApplyNICEgressLimit("egress-ok", container.EgressCap{Rate: "10Mbit"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config device set egress-ok eth0 limits.egress=10Mbit") {
		t.Errorf("want the key written, calls:\n%s", b)
	}
}

// With "" and a cap coi set, the cap is removed.
func TestApplyNICEgressLimit_EmptyRemovesCoiCap(t *testing.T) {
	unset := `  *"config device unset "*"limits.egress"*) printf '` + strings.ReplaceAll(nicNoEgressYAML, "\n", "\\n") + `' > "$d/config.yaml" ;;
`
	logPath := fakeLimitsIncusCases(t, "egress-lift", nicOwnedEgressYAML("10Mbit"), "", unset)
	if err := ApplyNICEgressLimit("egress-lift", container.EgressCap{Rate: ""}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config device unset egress-lift eth0 limits.egress") {
		t.Errorf("want the key unset, calls:\n%s", b)
	}
}

// With "" and a cap the operator set, nothing is written and the cap stays.
func TestApplyNICEgressLimit_EmptyLeavesOperatorCap(t *testing.T) {
	logPath := fakeLimitsIncus(t, "egress-op", nicEgressYAML("5Mbit"))
	if err := ApplyNICEgressLimit("egress-op", container.EgressCap{Rate: ""}); err != nil {
		t.Fatal(err)
	}
	if w := limitWrites(t, logPath); len(w) != 0 {
		t.Errorf("want no write, got %v", w)
	}
}

// A running instance whose cap differs from the config (missing, higher or
// lower) is refused, naming both values and the remedy; nothing is written.
// With no cap configured only a cap coi set ("coi:" rows) is refused.
func TestRefuseNICEgressLimitMismatch(t *testing.T) {
	for i, tc := range []struct{ current, want string }{
		{"", "10Mbit"}, {"20Mbit", "10Mbit"}, {"5Mbit", "10Mbit"}, {"coi:10Mbit", ""},
	} {
		name := fmt.Sprintf("egress-run-%d", i) // the config read cache is keyed by name
		yaml := nicNoEgressYAML
		if rate, owned := strings.CutPrefix(tc.current, "coi:"); owned {
			yaml = nicOwnedEgressYAML(rate)
		} else if tc.current != "" {
			yaml = nicEgressYAML(tc.current)
		}
		logPath := fakeLimitsIncus(t, name, yaml)
		err := RefuseNICEgressLimitMismatch(name, container.EgressCap{Rate: tc.want}, "stop it and launch again")
		if err == nil {
			t.Errorf("current %q want %q: want a refusal", tc.current, tc.want)
			continue
		}
		for _, s := range []string{"limits.network.egress", "stop it and launch again"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("error lacks %q: %v", s, err)
			}
		}
		if len(limitWrites(t, logPath)) != 0 {
			t.Errorf("a refusal must not write, calls %v", limitWrites(t, logPath))
		}
	}
}

func TestRefuseNICEgressLimitMismatch_MatchIsFine(t *testing.T) {
	fakeLimitsIncus(t, "egress-same", nicEgressYAML("10Mbit"))
	if err := RefuseNICEgressLimitMismatch("egress-same", container.EgressCap{Rate: "10Mbit"}, "x"); err != nil {
		t.Fatal(err)
	}
	fakeLimitsIncus(t, "egress-none", nicNoEgressYAML)
	if err := RefuseNICEgressLimitMismatch("egress-none", container.EgressCap{Rate: ""}, "x"); err != nil {
		t.Fatal(err)
	}
}

// With no cap configured, a cap the operator set (on the instance or from a
// profile: no coi record) is accepted, like on the stopped path.
func TestRefuseNICEgressLimitMismatch_OperatorCapIsFine(t *testing.T) {
	fakeLimitsIncus(t, "egress-oper", nicEgressYAML("5Mbit"))
	if err := RefuseNICEgressLimitMismatch("egress-oper", container.EgressCap{Rate: ""}, "x"); err != nil {
		t.Fatal(err)
	}
}

// Every path validates the rate before any Incus call: the 64kbit floor and
// the format apply to ApplyNICEgressLimit itself.
func TestApplyNICEgressLimit_InvalidRateTouchesNothing(t *testing.T) {
	for _, rate := range []string{"63kbit", "10", "10mbit", "0Mbit"} {
		logPath := fakeLimitsIncusCases(t, "egress-bad", nicNoEgressYAML, "", "")
		err := ApplyNICEgressLimit("egress-bad", container.EgressCap{Rate: rate})
		if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
			t.Errorf("%q: want a validation error, got %v", rate, err)
		}
		if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "egress-bad") {
			t.Errorf("%q: no Incus call allowed, calls:\n%s", rate, b)
		}
	}
}

// The explicit --container remedy must not tell the user to stop and launch
// again: coi never reconciles an explicit --container, so the check would
// refuse again. The normal remedy does restart, which reconciles.
func TestEgressRemedy_ExplicitContainerGivesAWorkingRemedy(t *testing.T) {
	explicit := egressRemedy("coi-x-1", true)
	if strings.Contains(explicit, "launch again") {
		t.Errorf("explicit remedy loops: %q", explicit)
	}
	if !strings.Contains(explicit, "incus config device override coi-x-1 eth0 limits.egress=") || !strings.Contains(explicit, "without --container") {
		t.Errorf("explicit remedy = %q, want the manual cap command and the no --container way", explicit)
	}
	if normal := egressRemedy("coi-x-1", false); !strings.Contains(normal, "launch again") {
		t.Errorf("normal remedy = %q, want a restart", normal)
	}
}

// limits.max on eth0 overrides limits.egress: a configured cap is refused on a
// running instance even when limits.egress reads back equal; no cap -> nil.
func TestRefuseNICEgressLimitMismatch_LimitsMax(t *testing.T) {
	fakeLimitsIncus(t, "egress-max", nicEgressYAML("10Mbit")+"    limits.max: 20Mbit\n")
	err := RefuseNICEgressLimitMismatch("egress-max", container.EgressCap{Rate: "10Mbit"}, "stop it")
	if err == nil || !strings.Contains(err.Error(), "limits.max") || !strings.Contains(err.Error(), "20Mbit") {
		t.Fatalf("want a refusal naming limits.max, got %v", err)
	}
	if err := RefuseNICEgressLimitMismatch("egress-max", container.EgressCap{Rate: ""}, "stop it"); err != nil {
		t.Fatalf("no cap configured: limits.max must not matter, got %v", err)
	}
}

// ApplyNICEgressLimit fails on limits.max before writing anything.
func TestApplyNICEgressLimit_LimitsMaxWritesNothing(t *testing.T) {
	logPath := fakeLimitsIncus(t, "egress-max2", nicNoEgressYAML+"    limits.max: 20Mbit\n")
	err := ApplyNICEgressLimit("egress-max2", container.EgressCap{Rate: "10Mbit"})
	if err == nil || !strings.Contains(err.Error(), "limits.max") {
		t.Fatalf("want an error naming limits.max, got %v", err)
	}
	if w := limitWrites(t, logPath); len(w) != 0 {
		t.Errorf("want no write, got %v", w)
	}
}
