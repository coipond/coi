package container

import (
	"strings"
	"testing"
)

func TestParseIncusVersion(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		major   int
		minor   int
		wantErr bool
	}{
		{"standard version", "6.20", 6, 20, false},
		{"minimum version", "6.0", 6, 0, false},
		{"patch version", "6.0.3", 6, 0, false},
		{"next major", "7.0", 7, 0, false},
		{"with whitespace", "  6.5  ", 6, 5, false},
		{"empty string", "", 0, 0, true},
		{"no minor", "6", 0, 0, true},
		{"invalid major", "abc.1", 0, 0, true},
		{"invalid minor", "6.abc", 0, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := ParseIncusVersion(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if v.Major != tt.major {
				t.Errorf("major = %d, want %d", v.Major, tt.major)
			}
			if v.Minor != tt.minor {
				t.Errorf("minor = %d, want %d", v.Minor, tt.minor)
			}
		})
	}
}

func TestExtractServerVersion(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			"multi-line with server version",
			"Client version: 6.20\nServer version: 6.20",
			"6.20",
			false,
		},
		{
			"multi-line different versions",
			"Client version: 6.21\nServer version: 6.18",
			"6.18",
			false,
		},
		{
			"single line fallback",
			"6.5",
			"6.5",
			false,
		},
		{
			"empty string",
			"",
			"",
			true,
		},
		{
			"whitespace only",
			"   ",
			"",
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractServerVersion(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMeetsMinimumVersion(t *testing.T) {
	tests := []struct {
		name  string
		major int
		minor int
		want  bool
	}{
		{"exact minimum", 6, 0, true},
		{"just above minimum", 6, 1, true},
		{"above minimum", 6, 20, true},
		{"higher major", 7, 0, true},
		{"lower major high minor", 5, 21, false},
		{"lower major", 5, 9, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &IncusVersion{Major: tt.major, Minor: tt.minor, Raw: "test"}
			got := MeetsMinimumVersion(v)
			if got != tt.want {
				t.Errorf("MeetsMinimumVersion(%d.%d) = %v, want %v", tt.major, tt.minor, got, tt.want)
			}
		})
	}
}

func TestMeetsRecommendedVersion(t *testing.T) {
	tests := []struct {
		name  string
		major int
		minor int
		want  bool
	}{
		{"below", 7, 5, false},
		{"just below", 7, 7, false},
		{"lower major", 6, 9, false},
		{"exact", 7, 8, true},
		{"higher major", 8, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &IncusVersion{Major: tt.major, Minor: tt.minor, Raw: "test"}
			if got := MeetsRecommendedVersion(v); got != tt.want {
				t.Errorf("MeetsRecommendedVersion(%d.%d) = %v, want %v", tt.major, tt.minor, got, tt.want)
			}
		})
	}
}

func TestFormatMinVersionError(t *testing.T) {
	v := &IncusVersion{Major: 5, Minor: 21, Raw: "5.21"}
	msg := FormatMinVersionError(v)

	for _, want := range []string{"5.21", "below the minimum required 6.0", "Incus >= 6.0", "https://github.com/zabbly/incus"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message should contain %q, got %q", want, msg)
		}
	}
	for _, notWant := range []string{"idmapping", "Ubuntu"} {
		if strings.Contains(msg, notWant) {
			t.Errorf("message should not contain %q, got %q", notWant, msg)
		}
	}
}

func TestCheckIncusVersion(t *testing.T) {
	tests := []struct {
		name        string
		script      string
		wantErr     bool
		wantWarning bool
	}{
		{"below minimum", "echo 'Server version: 5.21'", true, false},
		{"minimum, below recommended", "echo 'Server version: 6.0.0'", false, true},
		{"6.0.5, below recommended", "echo 'Server version: 6.0.5'", false, true},
		{"6.1, below recommended", "echo 'Server version: 6.1'", false, true},
		{"just below recommended", "printf 'Client version: 7.7\\nServer version: 7.7.0\\n'", false, true},
		{"recommended", "echo 'Server version: 7.8.0'", false, false},
		{"newer", "echo 'Server version: 8.0'", false, false},
		{"incus fails", "exit 1", false, false},
		{"unparseable", "echo 'Server version: unknown-dev'", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusScript(t, tt.script)
			warning, err := CheckIncusVersion()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if (warning != "") != tt.wantWarning {
				t.Fatalf("warning = %q, wantWarning %v", warning, tt.wantWarning)
			}
		})
	}
}

func TestFormatRecommendedVersionWarning(t *testing.T) {
	msg := FormatRecommendedVersionWarning(&IncusVersion{Major: 7, Minor: 5, Raw: "7.5.1"})

	for _, want := range []string{
		"7.5.1",
		"older than the recommended 7.8, which includes security fixes",
		"Coi still runs on it",
		"Current Zabbly lts-7.0 packages carry backported security fixes.",
		"zabbly",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning should contain %q, got %q", want, msg)
		}
	}
}
