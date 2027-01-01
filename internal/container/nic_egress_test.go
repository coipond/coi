package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNICIncus puts an `incus` on PATH that keeps the eth0 limits.egress of
// one instance in a file: `config device set` writes it (unless failSet),
// `config device unset` empties it, and `config show --expanded` prints it
// (or, with readback != "", prints that instead, to fake a value Incus did
// not keep). The user.coi.egress and user.coi.egress_before keys live in
// files beside the call log: `config set` writes them (unless failKeys),
// `config unset` removes them, and `config show` prints them.
func fakeNICIncus(t *testing.T, name, initial string, failSet bool, readback string) (logPath string) {
	t.Helper()
	return fakeNICIncusKeys(t, name, initial, failSet, readback, false)
}

func fakeNICIncusKeys(t *testing.T, name, initial string, failSet bool, readback string, failKeys bool) (logPath string) {
	t.Helper()
	fail, failKey := "", ""
	if failSet {
		fail = `echo "Error: limits.egress refused" >&2; exit 1;`
	}
	if failKeys {
		failKey = `echo "Error: key refused" >&2; exit 1;`
	}
	logPath = fakeIncusScript(t, `d=$(dirname "$0"); state=$d/egress
case "$*" in
  *"config device set `+name+` eth0 limits.egress="*) `+fail+`
    printf '%s' "${*##*limits.egress=}" > $state ;;
  *"config device unset `+name+` eth0 limits.egress"*) : > $state ;;
  *"config set `+name+` user.coi.egress="*) `+failKey+`
    printf '%s' "${*##*user.coi.egress=}" > $d/key_egress ;;
  *"config set `+name+` user.coi.egress_before="*) `+failKey+`
    printf '%s' "${*##*user.coi.egress_before=}" > $d/key_before ;;
  *"config unset `+name+` user.coi.egress_before"*) `+failKey+` rm -f $d/key_before ;;
  *"config unset `+name+` user.coi.egress"*) `+failKey+` rm -f $d/key_egress ;;
  *"config show --expanded `+name+`"*)
    printf 'config:\n'
    [ -f $d/key_egress ] && printf '  user.coi.egress: %s\n' "$(cat $d/key_egress)"
    [ -f $d/key_before ] && printf '  user.coi.egress_before: %s\n' "$(cat $d/key_before)"
    printf 'devices:\n  eth0:\n    type: nic\n'
    if [ -n "`+readback+`" ]; then printf '    limits.egress: %s\n' "`+readback+`";
    elif [ -s $state ]; then printf '    limits.egress: %s\n' "$(cat $state)"; fi ;;
esac
exit 0`)
	if err := os.WriteFile(filepath.Join(filepath.Dir(logPath), "egress"), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	invalidateConfigCache()
	t.Cleanup(invalidateConfigCache)
	return logPath
}

// nicKeys returns the recorded user.coi.egress and user.coi.egress_before of
// a fakeNICIncus instance ("" = absent).
func nicKeys(logPath string) (egress, before string) {
	e, _ := os.ReadFile(filepath.Join(filepath.Dir(logPath), "key_egress"))
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(logPath), "key_before"))
	return string(e), string(b)
}

func setNICKeys(t *testing.T, logPath, egress, before string) {
	t.Helper()
	d := filepath.Dir(logPath)
	if egress != "" {
		_ = os.WriteFile(filepath.Join(d, "key_egress"), []byte(egress), 0o644)
	}
	if before != "" {
		_ = os.WriteFile(filepath.Join(d, "key_before"), []byte(before), 0o644)
	}
	invalidateConfigCache()
}

func deviceWrites(t *testing.T, log string) []string {
	var out []string
	for _, c := range calls(t, log) {
		if strings.Contains(c, "config device ") || strings.Contains(c, " config set ") || strings.Contains(c, " config unset ") {
			out = append(out, c)
		}
	}
	return out
}

func TestSetNICEgressLimit_SetsAndVerifies(t *testing.T) {
	log := fakeNICIncus(t, "e1", "", false, "")
	if err := SetNICEgressLimit("e1", EgressCap{Rate: "10Mbit"}); err != nil {
		t.Fatalf("SetNICEgressLimit() = %v", err)
	}
	all := strings.Join(calls(t, log), "\n")
	for _, want := range []string{"config device override e1 eth0", "config device set e1 eth0 limits.egress=10Mbit", "config show --expanded e1"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing call %q in:\n%s", want, all)
		}
	}
	if got, err := NICEgressLimit("e1"); err != nil || got != "10Mbit" {
		t.Errorf("NICEgressLimit() = %q, %v, want 10Mbit", got, err)
	}
}

// A set Incus rejects is an error naming the key; nothing starts.
func TestSetNICEgressLimit_SetFailureIsError(t *testing.T) {
	fakeNICIncus(t, "e2", "", true, "")
	err := SetNICEgressLimit("e2", EgressCap{Rate: "10Mbit"})
	if err == nil || !strings.Contains(err.Error(), "limits.egress") {
		t.Fatalf("want an error naming limits.egress, got %v", err)
	}
}

// A set that succeeds but reads back a different value is an error too.
func TestSetNICEgressLimit_ReadbackMismatchIsError(t *testing.T) {
	fakeNICIncus(t, "e3", "", false, "1Gbit")
	err := SetNICEgressLimit("e3", EgressCap{Rate: "10Mbit"})
	if err == nil || !strings.Contains(err.Error(), "limits.egress") || !strings.Contains(err.Error(), "1Gbit") {
		t.Fatalf("want a mismatch error naming both values, got %v", err)
	}
}

// "" lifts a cap coi set: the cap goes and both records are cleared.
func TestSetNICEgressLimit_EmptyLiftsCapCoiSet(t *testing.T) {
	log := fakeNICIncus(t, "e4", "", false, "")
	if err := SetNICEgressLimit("e4", EgressCap{Rate: "10Mbit"}); err != nil {
		t.Fatal(err)
	}
	if err := SetNICEgressLimit("e4", EgressCap{Rate: ""}); err != nil {
		t.Fatalf("SetNICEgressLimit(\"\") = %v", err)
	}
	if !strings.Contains(strings.Join(calls(t, log), "\n"), "config device unset e4 eth0 limits.egress") {
		t.Errorf("want an unset call, got %q", calls(t, log))
	}
	if got, _ := NICEgressLimit("e4"); got != "" {
		t.Errorf("key still %q after unset", got)
	}
	if e, b := nicKeys(log); e != "" || b != "" {
		t.Errorf("records left: egress=%q before=%q", e, b)
	}
}

// "" with a cap coi did not set (on the instance, or inherited from a profile)
// writes nothing and keeps the cap.
func TestSetNICEgressLimit_EmptyLeavesOperatorCap(t *testing.T) {
	for _, tc := range []struct{ name, initial, readback string }{{"e4a", "5Mbit", ""}, {"e4b", "", "5Mbit"}} {
		log := fakeNICIncus(t, tc.name, tc.initial, false, tc.readback)
		if err := SetNICEgressLimit(tc.name, EgressCap{Rate: ""}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if w := deviceWrites(t, log); len(w) != 0 {
			t.Errorf("%s: want no write, got %q", tc.name, w)
		}
		if got, _ := NICEgressLimit(tc.name); got != "5Mbit" {
			t.Errorf("%s: cap = %q, want 5Mbit", tc.name, got)
		}
	}
}

// An operator's 5Mbit is replaced by coi's 10Mbit and comes back when the
// setting goes away.
func TestSetNICEgressLimit_EmptyRestoresOperatorCap(t *testing.T) {
	log := fakeNICIncus(t, "e4c", "5Mbit", false, "")
	if err := SetNICEgressLimit("e4c", EgressCap{Rate: "10Mbit"}); err != nil {
		t.Fatal(err)
	}
	if e, b := nicKeys(log); e != "10Mbit" || b != "5Mbit" {
		t.Fatalf("records: egress=%q before=%q", e, b)
	}
	if err := SetNICEgressLimit("e4c", EgressCap{Rate: ""}); err != nil {
		t.Fatal(err)
	}
	if got, _ := NICEgressLimit("e4c"); got != "5Mbit" {
		t.Errorf("cap = %q, want the operator's 5Mbit back", got)
	}
	if e, b := nicKeys(log); e != "" || b != "" {
		t.Errorf("records left: egress=%q before=%q", e, b)
	}
}

// A cap coi set and the operator then changed by hand is left alone; only the
// records go.
func TestSetNICEgressLimit_EmptyKeepsHandChangedCap(t *testing.T) {
	log := fakeNICIncus(t, "e4d", "3Mbit", false, "")
	setNICKeys(t, log, "10Mbit", "5Mbit")
	if err := SetNICEgressLimit("e4d", EgressCap{Rate: ""}); err != nil {
		t.Fatal(err)
	}
	if got, _ := NICEgressLimit("e4d"); got != "3Mbit" {
		t.Errorf("cap = %q, want 3Mbit", got)
	}
	if strings.Contains(strings.Join(calls(t, log), "\n"), "config device") {
		t.Errorf("want no device write, got %q", calls(t, log))
	}
	if e, b := nicKeys(log); e != "" || b != "" {
		t.Errorf("records left: egress=%q before=%q", e, b)
	}
}

// Changing coi's own cap keeps the original cap as egress_before.
func TestSetNICEgressLimit_BeforeSurvivesSecondSet(t *testing.T) {
	log := fakeNICIncus(t, "e4e", "5Mbit", false, "")
	for _, r := range []string{"10Mbit", "2Mbit"} {
		if err := SetNICEgressLimit("e4e", EgressCap{Rate: r}); err != nil {
			t.Fatal(err)
		}
	}
	if e, b := nicKeys(log); e != "2Mbit" || b != "5Mbit" {
		t.Errorf("records: egress=%q before=%q, want 2Mbit / 5Mbit", e, b)
	}
}

// A key write that fails fails the command before the device is written.
func TestSetNICEgressLimit_KeyWriteFailureStopsBeforeDevice(t *testing.T) {
	log := fakeNICIncusKeys(t, "e4f", "", false, "", true)
	if err := SetNICEgressLimit("e4f", EgressCap{Rate: "10Mbit"}); err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(strings.Join(calls(t, log), "\n"), "config device") {
		t.Errorf("the device was written after a failed record:\n%q", calls(t, log))
	}
}

// "" with no key present writes nothing; the same rate already in effect too.
func TestSetNICEgressLimit_NoWriteWhenAlreadyRight(t *testing.T) {
	for _, tc := range []struct{ initial, rate string }{{"", ""}, {"10Mbit", "10Mbit"}} {
		log := fakeNICIncus(t, "e5", tc.initial, false, "")
		if err := SetNICEgressLimit("e5", EgressCap{Rate: tc.rate}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(calls(t, log), "\n"), "config device") {
			t.Errorf("rate %q on %q: want no device write, got %q", tc.rate, tc.initial, calls(t, log))
		}
	}
}

// A lift that does not take (a profile also supplies the cap) is an error,
// never a session capped at a rate other than the configured one.
func TestSetNICEgressLimit_UnsetNotEffectiveIsError(t *testing.T) {
	log := fakeNICIncus(t, "e6", "10Mbit", false, "5Mbit")
	setNICKeys(t, log, "5Mbit", "")
	err := SetNICEgressLimit("e6", EgressCap{Rate: ""})
	if err == nil || !strings.Contains(err.Error(), "limits.egress") {
		t.Fatalf("want an error, got %v", err)
	}
}

// No eth0 and no cap configured: nothing to do. A cap configured on an
// instance without eth0 fails (the set cannot find the device).
func TestSetNICEgressLimit_NoNICNeedsNoCap(t *testing.T) {
	log := fakeIncusScript(t, `case "$*" in
  *"config show --expanded e7"*) printf 'config: {}\ndevices: {}\n' ;;
  *"config device"*) echo "Error: no such device" >&2; exit 1 ;;
esac`)
	invalidateConfigCache()
	t.Cleanup(invalidateConfigCache)
	if err := SetNICEgressLimit("e7", EgressCap{Rate: ""}); err != nil {
		t.Fatalf("no cap, no eth0: %v", err)
	}
	if err := SetNICEgressLimit("e7", EgressCap{Rate: "10Mbit"}); err == nil {
		t.Fatal("a configured cap on an instance without eth0 must fail")
	}
	_ = log
}

// limits.max on eth0 overrides limits.egress in Incus: with a cap configured
// the set fails before any write, also when limits.egress already equals the
// rate; with no cap configured it is left alone.
func TestSetNICEgressLimit_LimitsMax(t *testing.T) {
	for i, initial := range []string{"", "10Mbit"} {
		name := "emax" + string(rune('a'+i))
		log := fakeIncusScript(t, `case "$*" in
  *"config show --expanded `+name+`"*) printf 'config: {}\ndevices:\n  eth0:\n    type: nic\n    limits.max: 20Mbit\n'
    [ -n "`+initial+`" ] && printf '    limits.egress: %s\n' "`+initial+`" ;;
esac
exit 0`)
		invalidateConfigCache()
		t.Cleanup(invalidateConfigCache)
		err := SetNICEgressLimit(name, EgressCap{Rate: "10Mbit"})
		if err == nil || !strings.Contains(err.Error(), "limits.max") || !strings.Contains(err.Error(), "20Mbit") {
			t.Fatalf("initial %q: want an error naming limits.max and its value, got %v", initial, err)
		}
		if w := deviceWrites(t, log); len(w) != 0 {
			t.Errorf("initial %q: want no write, got %q", initial, w)
		}
		if err := SetNICEgressLimit(name, EgressCap{Rate: ""}); err != nil {
			t.Errorf("no cap configured must leave limits.max alone, got %v", err)
		}
		if w := deviceWrites(t, log); len(w) != 0 {
			t.Errorf("initial %q, no cap: want no write, got %q", initial, w)
		}
	}
}

// A rate from a project config never replaces a tighter cap the user set in
// Incus (on the instance, or inherited from an Incus profile): it is refused
// before any write, with an error that names the key, both values and where a
// trusted rate goes. A tighter or equal project rate is applied; a trusted
// rate replaces the user's cap.
func TestSetNICEgressLimit_ProjectRate(t *testing.T) {
	for _, tc := range []struct {
		name, initial, readback string
		rate                    EgressCap
		wantErr                 bool
		wantCap, wantBefore     string
	}{
		{"looser than the instance cap", "5Mbit", "", EgressCap{"10Gbit", true}, true, "5Mbit", ""},
		{"looser than a profile cap", "", "5Mbit", EgressCap{"10Gbit", true}, true, "5Mbit", ""},
		{"tighter", "5Mbit", "", EgressCap{"2Mbit", true}, false, "2Mbit", "5Mbit"},
		{"equal across units", "5000kbit", "", EgressCap{"5Mbit", true}, false, "5Mbit", "5000kbit"},
		{"no Incus cap", "", "", EgressCap{"10Gbit", true}, false, "10Gbit", ""},
		{"trusted looser", "5Mbit", "", EgressCap{"10Gbit", false}, false, "10Gbit", "5Mbit"},
		{"bits without a suffix, looser", "5000000", "", EgressCap{"6Mbit", true}, true, "5000000", ""},
		{"binary unit, looser", "5Mibit", "", EgressCap{"6Mbit", true}, true, "5Mibit", ""},
		{"binary unit, tighter", "5Mibit", "", EgressCap{"5Mbit", true}, false, "5Mbit", "5Mibit"},
		{"unparseable cap, project rate", "fast", "", EgressCap{"1Mbit", true}, true, "fast", ""},
		{"unparseable cap, trusted rate", "fast", "", EgressCap{"1Mbit", false}, false, "1Mbit", "fast"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := fakeNICIncus(t, "ep", tc.initial, false, tc.readback)
			err := SetNICEgressLimit("ep", tc.rate)
			if tc.wantErr {
				if err == nil || !IsProjectEgressConflict(err) {
					t.Fatalf("want a project-rate refusal, got %v", err)
				}
				for _, s := range []string{"limits.network.egress", tc.rate.Rate, tc.wantCap, "~/.coi/config.toml"} {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("error lacks %q: %v", s, err)
					}
				}
				if strings.Contains(err.Error(), "looser than it") || strings.Contains(err.Error(), "needs a bridged") {
					t.Errorf("want the plain refusal: %v", err)
				}
				if tc.name == "unparseable cap, project rate" && !strings.Contains(err.Error(), "cannot compare") {
					t.Errorf("an unparseable cap must say so: %v", err)
				}
				if w := deviceWrites(t, log); len(w) != 0 {
					t.Errorf("want no write, got %q", w)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := NICEgressLimit("ep"); got != tc.wantCap {
				t.Errorf("cap = %q", got)
			}
			if _, b := nicKeys(log); b != tc.wantBefore {
				t.Errorf("egress_before = %q, want %q", b, tc.wantBefore)
			}
		})
	}
}

// While coi owns the cap, the cap it replaced (egress_before) is the user's:
// a project rate is compared with that, not with coi's own cap.
func TestSetNICEgressLimit_ProjectRateComparesWithRecordedCap(t *testing.T) {
	for _, tc := range []struct {
		name, before string
		rate         string
		wantErr      bool
	}{
		{"looser than the recorded cap", "5Mbit", "20Mbit", true},
		{"tighter than the recorded cap", "5Mbit", "3Mbit", false},
		{"coi set it over no cap", "", "20Mbit", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := fakeNICIncus(t, "epo", "10Mbit", false, "")
			setNICKeys(t, log, "10Mbit", tc.before)
			err := SetNICEgressLimit("epo", EgressCap{tc.rate, true})
			if tc.wantErr != (err != nil) || tc.wantErr && !IsProjectEgressConflict(err) {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantErr {
				if w := deviceWrites(t, log); len(w) != 0 {
					t.Errorf("want no write, got %q", w)
				}
				return
			}
			if got, _ := NICEgressLimit("epo"); got != tc.rate {
				t.Errorf("cap = %q, want %q", got, tc.rate)
			}
			if _, b := nicKeys(log); b != tc.before {
				t.Errorf("egress_before = %q, want %q kept", b, tc.before)
			}
		})
	}
}

// NICEgressConflict is the read-only check the running-instance paths use.
func TestNICEgressConflict(t *testing.T) {
	fakeNICIncus(t, "ec", "5Mbit", false, "")
	if err := NICEgressConflict("ec", EgressCap{"10Mbit", true}); err == nil || !IsProjectEgressConflict(err) {
		t.Errorf("project rate over a tighter cap: %v", err)
	}
	if err := NICEgressConflict("ec", EgressCap{"10Mbit", false}); err != nil {
		t.Errorf("trusted rate: %v", err)
	}
	if err := NICEgressConflict("ec", EgressCap{"", true}); err != nil {
		t.Errorf("no rate: %v", err)
	}
}

// incusRateBits reads a limits.egress the way Incus does.
func TestIncusRateBits(t *testing.T) {
	for in, want := range map[string]uint64{
		"10": 10, "10bit": 10, "5kbit": 5000, "5Mbit": 5e6, "5Gbit": 5e9, "2Tbit": 2e12, "1Pbit": 1e15, "1Ebit": 1e18,
		"1Kibit": 1024, "5Mibit": 5 << 20, "1Gibit": 1 << 30, "1Tibit": 1 << 40, "1Pibit": 1 << 50, "1Eibit": 1 << 60,
	} {
		if got, err := incusRateBits(in); err != nil || got != want {
			t.Errorf("incusRateBits(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "kbit", "5 Mbit", " 5Mbit", "5mbit", "5MB", "1.5Mbit", "-1Mbit", "+1Mbit", "fast", "10Ebit", "8Eibit", "100Ebit", "100Eibit", "99999999999999999999"} {
		if got, err := incusRateBits(in); err == nil {
			t.Errorf("incusRateBits(%q) = %d, want an error", in, got)
		}
	}
}
