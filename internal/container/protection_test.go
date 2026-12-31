package container

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// showConfigFake answers `incus config show` with the given instance config
// YAML, runs extraCases for further matches, and succeeds on everything
// else. extraCases holds additional `case` arms, empty for none.
func showConfigFake(t *testing.T, configYAML, extraCases string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte(configYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	return fakeIncusScript(t, `case "$*" in
  *"config show "*) cat `+cfg+` ;;
`+extraCases+`
esac`)
}

func TestSetPersistent(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configYAML string
		on         bool
		want       []string
	}{
		{
			"unset writes true", "config: {}\ndevices: {}\n", true,
			[]string{"config show c1", "config set c1 user.coi.persistent=true"},
		},
		{
			"already true writes nothing", "config:\n  user.coi.persistent: \"true\"\ndevices: {}\n", true,
			[]string{"config show c1"},
		},
		{
			"false flips to true", "config:\n  user.coi.persistent: \"false\"\ndevices: {}\n", true,
			[]string{"config show c1", "config set c1 user.coi.persistent=true"},
		},
		{
			"unset writes false", "config: {}\ndevices: {}\n", false,
			[]string{"config show c1", "config set c1 user.coi.persistent=false"},
		},
		{
			"already false writes nothing", "config:\n  user.coi.persistent: \"false\"\ndevices: {}\n", false,
			[]string{"config show c1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalidateConfigCache()
			logPath := showConfigFake(t, tc.configYAML, "")
			if err := SetPersistent(context.Background(), "c1", tc.on); err != nil {
				t.Fatal(err)
			}
			if calls := incusCalls(t, logPath); !reflect.DeepEqual(calls, tc.want) {
				t.Errorf("calls = %q, want %q", calls, tc.want)
			}
		})
	}
}

func TestMarkPersistent(t *testing.T) {
	invalidateConfigCache()
	logPath := fakeIncusScript(t, "exit 0")
	if err := MarkPersistent(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"config set c1 user.coi.persistent=true"}
	if calls := incusCalls(t, logPath); !reflect.DeepEqual(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}

func TestIsPersistent(t *testing.T) {
	for _, tt := range []struct {
		answer string
		want   bool
	}{
		{"true", true},
		{"false", false},
		{"", false},
	} {
		t.Run("key="+tt.answer, func(t *testing.T) {
			invalidateConfigCache()
			logPath := fakeIncusScript(t, `case "$*" in *"config get "*) echo `+tt.answer+` ;; esac`)
			got, err := IsPersistent(context.Background(), "c1")
			if err != nil || got != tt.want {
				t.Errorf("IsPersistent() = %v, %v, want %v, nil", got, err, tt.want)
			}
			if calls := incusCalls(t, logPath); len(calls) != 1 || calls[0] != "config get c1 user.coi.persistent" {
				t.Errorf("calls = %q, want one uncached config get", calls)
			}
		})
	}

	t.Run("container gone", func(t *testing.T) {
		invalidateConfigCache()
		fakeIncusScript(t, `echo "Error: Not found: Instance not found" >&2; exit 1`)
		got, err := IsPersistent(context.Background(), "c1")
		if err != nil || got {
			t.Errorf("IsPersistent() = %v, %v; want false, nil for a missing container", got, err)
		}
	})

	t.Run("incus error", func(t *testing.T) {
		invalidateConfigCache()
		fakeIncusScript(t, `echo "Error: boom" >&2; exit 1`)
		got, err := IsPersistent(context.Background(), "c1")
		if got || err == nil {
			t.Fatalf("IsPersistent() = %v, %v; want an error", got, err)
		}
		if !strings.Contains(err.Error(), "c1") {
			t.Errorf("error %v does not name the container", err)
		}
	})

	t.Run("daemon down", func(t *testing.T) {
		invalidateConfigCache()
		fakeIncusScript(t, `echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1`)
		got, err := IsPersistent(context.Background(), "c1")
		if got || !errors.Is(err, ErrIncusUnavailable) {
			t.Fatalf("IsPersistent() = %v, %v; want false, an ErrIncusUnavailable error", got, err)
		}
	})
}

// TestIsPersistent_Uncached proves the read skips the launch cache: the
// cached config says false, the live `config get` says true.
func TestIsPersistent_Uncached(t *testing.T) {
	invalidateConfigCache()
	logPath := showConfigFake(t, "config:\n  user.coi.persistent: \"false\"\ndevices: {}\n",
		`  *"config get "*) echo true ;;`)
	if v, err := ConfigGet(context.Background(), "c1", "user.coi.persistent"); err != nil || v != "false" {
		t.Fatalf("warm ConfigGet = %q, %v; want false", v, err)
	}
	if v, err := IsPersistent(context.Background(), "c1"); err != nil || !v {
		t.Errorf("IsPersistent() = %v, %v; want the live true, not the cached false", v, err)
	}
	want := []string{"config show c1", "config get c1 user.coi.persistent"}
	if calls := incusCalls(t, logPath); !reflect.DeepEqual(calls, want) {
		t.Errorf("calls = %q, want %q", calls, want)
	}
}

func TestSetDeleteProtection(t *testing.T) {
	const bothSet = "config:\n  security.protection.delete: \"true\"\n  user.coi.delete_protection: \"true\"\ndevices: {}\n"
	const noneSet = "config: {}\ndevices: {}\n"

	for _, tc := range []struct {
		name       string
		configYAML string
		on         bool
		want       []string
	}{
		{
			"on writes both in order", noneSet, true,
			[]string{
				"config show c1", "config set c1 security.protection.delete=true",
				"config show c1", "config set c1 user.coi.delete_protection=true",
			},
		},
		{
			"on when already on writes nothing", bothSet, true,
			[]string{"config show c1"},
		},
		{
			"off unsets both in order", bothSet, false,
			[]string{
				"config show c1", "config unset c1 security.protection.delete",
				"config show c1", "config unset c1 user.coi.delete_protection",
			},
		},
		{
			"off when unset writes nothing", noneSet, false,
			[]string{"config show c1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalidateConfigCache()
			logPath := showConfigFake(t, tc.configYAML, "")
			if err := SetDeleteProtection(context.Background(), "c1", tc.on); err != nil {
				t.Fatal(err)
			}
			if calls := incusCalls(t, logPath); !reflect.DeepEqual(calls, tc.want) {
				t.Errorf("calls = %q, want %q", calls, tc.want)
			}
		})
	}
}

func TestSetDeleteProtection_Errors(t *testing.T) {
	const bothSet = "config:\n  security.protection.delete: \"true\"\n  user.coi.delete_protection: \"true\"\ndevices: {}\n"

	for _, tc := range []struct {
		name       string
		configYAML string
		on         bool
		failCase   string
		wantErr    string
		wantCalls  []string
	}{
		{
			name: "on first write fails", configYAML: "config: {}\ndevices: {}\n", on: true,
			failCase:  `  *"config set c1 security.protection.delete=true"*) exit 1 ;;`,
			wantErr:   "exit status 1",
			wantCalls: []string{"config show c1", "config set c1 security.protection.delete=true"},
		},
		{
			name: "on second write fails", configYAML: "config: {}\ndevices: {}\n", on: true,
			failCase: `  *"config set c1 user.coi.delete_protection=true"*) exit 1 ;;`,
			wantErr:  "exit status 1",
			wantCalls: []string{
				"config show c1", "config set c1 security.protection.delete=true",
				"config show c1", "config set c1 user.coi.delete_protection=true",
			},
		},
		{
			name: "off first unset fails", configYAML: bothSet, on: false,
			failCase:  `  *"config unset c1 security.protection.delete"*) echo "Error: boom" >&2; exit 1 ;;`,
			wantErr:   "failed to clear security.protection.delete",
			wantCalls: []string{"config show c1", "config unset c1 security.protection.delete"},
		},
		{
			name: "off second unset fails", configYAML: bothSet, on: false,
			failCase: `  *"config unset c1 user.coi.delete_protection"*) echo "Error: boom" >&2; exit 1 ;;`,
			wantErr:  "failed to clear user.coi.delete_protection",
			wantCalls: []string{
				"config show c1", "config unset c1 security.protection.delete",
				"config show c1", "config unset c1 user.coi.delete_protection",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalidateConfigCache()
			logPath := showConfigFake(t, tc.configYAML, tc.failCase)
			err := SetDeleteProtection(context.Background(), "c1", tc.on)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if calls := incusCalls(t, logPath); !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Errorf("calls = %q, want %q", calls, tc.wantCalls)
			}
		})
	}
}

func TestProtectionInitConfig(t *testing.T) {
	for _, tc := range []struct {
		persistent, protect bool
		want                []string
	}{
		{false, false, []string{"user.coi.persistent=false"}},
		{true, false, []string{"user.coi.persistent=true"}},
		{false, true, []string{
			"user.coi.persistent=false",
			"security.protection.delete=true", "user.coi.delete_protection=true",
		}},
		{true, true, []string{
			"user.coi.persistent=true",
			"security.protection.delete=true", "user.coi.delete_protection=true",
		}},
	} {
		got := ProtectionInitConfig(tc.persistent, tc.protect)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ProtectionInitConfig(%v, %v) = %q, want %q", tc.persistent, tc.protect, got, tc.want)
		}
	}
}

func TestProtectionClearConfig(t *testing.T) {
	want := []string{
		"security.protection.delete=false",
		"user.coi.delete_protection=false", "user.coi.persistent=false",
	}
	if got := ProtectionClearConfig(); !reflect.DeepEqual(got, want) {
		t.Errorf("ProtectionClearConfig() = %q, want %q", got, want)
	}
}

func TestPersistentFromConfig(t *testing.T) {
	for _, tc := range []struct {
		name        string
		config      map[string]any
		wantPersist bool
		wantSet     bool
	}{
		{"true", map[string]any{"user.coi.persistent": "true"}, true, true},
		{"false", map[string]any{"user.coi.persistent": "false"}, false, true},
		{"missing", map[string]any{"user.coi.workspace": "/p"}, false, false},
		{"nil map", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persistent, set := PersistentFromConfig(tc.config)
			if persistent != tc.wantPersist || set != tc.wantSet {
				t.Errorf("PersistentFromConfig() = %v, %v; want %v, %v",
					persistent, set, tc.wantPersist, tc.wantSet)
			}
		})
	}
}

func TestDeleteProtectedFromConfig(t *testing.T) {
	for _, tc := range []struct {
		name     string
		expanded map[string]any
		want     bool
	}{
		{"true", map[string]any{"security.protection.delete": "true"}, true},
		{"false", map[string]any{"security.protection.delete": "false"}, false},
		{"missing", map[string]any{"user.coi.persistent": "true"}, false},
		{"nil map", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DeleteProtectedFromConfig(tc.expanded); got != tc.want {
				t.Errorf("DeleteProtectedFromConfig() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestListContainerPersistence(t *testing.T) {
	logPath := fakeListIncus(t, "c1,STOPPED,true\nc2,RUNNING,\n")

	got, err := ListContainerPersistence(context.Background(), "")
	want := []ContainerStatus{{Name: "c1", Status: "STOPPED", KeyValue: "true"}, {Name: "c2", Status: "RUNNING"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("statuses = %v, %v", got, err)
	}
	if calls := calls(t, logPath); len(calls) != 1 || calls[0] != "--project default list --format=csv --columns=ns,user.coi.persistent" {
		t.Errorf("calls = %q", calls)
	}
}
