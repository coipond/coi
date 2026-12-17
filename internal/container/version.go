package container

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/coipond/coi/internal/instance"
)

const (
	// MinIncusVersionMajor is the minimum required Incus major version
	MinIncusVersionMajor = 6
	// MinIncusVersionMinor is the minimum required Incus minor version
	MinIncusVersionMinor = 1

	// MinIncusVersionVMMajor and MinIncusVersionVMMinor are the minimum Incus
	// for a VM session (7.7: the version the VM backend was built and tested
	// on, with io.bus=virtiofs shares). A container keeps MinIncusVersion*.
	MinIncusVersionVMMajor = 7
	// MinIncusVersionVMMinor is the minimum Incus minor version for a VM.
	MinIncusVersionVMMinor = 7

	// RecommendedIncusVersionMajor and RecommendedIncusVersionMinor give the
	// version below which `coi shell`, `coi run` and `coi build` print a
	// warning at startup and `coi health` adds a recommendation note to the
	// incus check, which stays OK-status (exit code unchanged; nothing
	// refuses to run): Incus releases carry security fixes that stable
	// distributions backport late or never, so running behind the
	// recommended release means known-fixed issues stay live. install.sh
	// repeats this version. Bump both alongside Incus security releases.
	RecommendedIncusVersionMajor = 7
	// RecommendedIncusVersionMinor is the recommended Incus minor version.
	RecommendedIncusVersionMinor = 6
)

// IncusVersion represents a parsed Incus version
type IncusVersion struct {
	Major int
	Minor int
	Raw   string
}

// ParseIncusVersion parses a version string like "6.20", "6.1", "6.0.3", "7.0"
func ParseIncusVersion(str string) (*IncusVersion, error) {
	str = strings.TrimSpace(str)
	if str == "" {
		return nil, fmt.Errorf("empty version string")
	}

	parts := strings.SplitN(str, ".", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid version format: %q (expected major.minor)", str)
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid major version in %q: %w", str, err)
	}

	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid minor version in %q: %w", str, err)
	}

	return &IncusVersion{
		Major: major,
		Minor: minor,
		Raw:   str,
	}, nil
}

// ExtractServerVersion extracts the server version string from `incus version` output.
// It looks for a "Server version:" line first, then falls back to the raw trimmed string.
func ExtractServerVersion(output string) (string, error) {
	output = strings.TrimSpace(output)
	if output == "" {
		return "", fmt.Errorf("empty version output")
	}

	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "Server version:") {
			version := strings.TrimSpace(strings.TrimPrefix(line, "Server version:"))
			if version == "" {
				return "", fmt.Errorf("empty server version in output")
			}
			return version, nil
		}
	}

	// Fallback: single-line output (older Incus versions)
	return strings.TrimSpace(strings.Split(output, "\n")[0]), nil
}

// MeetsMinimumVersion checks if the given version meets the minimum requirement (>= 6.1)
func MeetsMinimumVersion(v *IncusVersion) bool {
	if v.Major > MinIncusVersionMajor {
		return true
	}
	if v.Major == MinIncusVersionMajor {
		return v.Minor >= MinIncusVersionMinor
	}
	return false
}

// MeetsMinimumVersionFor checks v against the minimum of the instance kind:
// MinIncusVersionVM* for a VM, MinIncusVersion* for a container.
func MeetsMinimumVersionFor(v *IncusVersion, t instance.Type) bool {
	if t.Kind() != instance.KindVM {
		return MeetsMinimumVersion(v)
	}
	if v.Major != MinIncusVersionVMMajor {
		return v.Major > MinIncusVersionVMMajor
	}
	return v.Minor >= MinIncusVersionVMMinor
}

// MeetsRecommendedVersion checks if the given version meets the recommended
// version (see RecommendedIncusVersionMajor/Minor).
func MeetsRecommendedVersion(v *IncusVersion) bool {
	if v.Major > RecommendedIncusVersionMajor {
		return true
	}
	if v.Major == RecommendedIncusVersionMajor {
		return v.Minor >= RecommendedIncusVersionMinor
	}
	return false
}

// CheckIncusVersion checks the running Incus server version. It returns an
// error if the version is below the minimum required version, and a warning
// (empty when none) if it is below the recommended version. The minimum is the
// instance kind's: a VM needs MinIncusVersionVM*, a container MinIncusVersion*.
// A container run whose version cannot be determined passes with no warning
// (as before); a VM run does not: it is refused, since the VM minimum is what
// the backend was built on and an unreadable version proves nothing.
func CheckIncusVersion(t instance.Type) (warning string, err error) {
	vm := t.Kind() == instance.KindVM
	unreadable := func(why error) (string, error) {
		if vm {
			return "", fmt.Errorf("cannot read the Incus server version (%w); a VM needs Incus >= %d.%d",
				why, MinIncusVersionVMMajor, MinIncusVersionVMMinor)
		}
		return "", nil // Can't get version, don't block
	}

	output, err := IncusOutput("version")
	if err != nil {
		return unreadable(err)
	}

	versionStr, err := ExtractServerVersion(output)
	if err != nil {
		return unreadable(err)
	}

	v, err := ParseIncusVersion(versionStr)
	if err != nil {
		return unreadable(err)
	}

	if !MeetsMinimumVersionFor(v, t) {
		if vm {
			return "", fmt.Errorf("%s", FormatMinVersionErrorVM(v))
		}
		return "", fmt.Errorf("%s", FormatMinVersionError(v))
	}

	if !MeetsRecommendedVersion(v) {
		return FormatRecommendedVersionWarning(v), nil
	}

	return "", nil
}

// FormatRecommendedVersionWarning returns the startup warning for users whose
// Incus works but is older than the recommended version.
func FormatRecommendedVersionWarning(v *IncusVersion) string {
	return fmt.Sprintf(
		"WARNING: Incus %s is older than the recommended %d.%d, "+
			"which includes security fixes. Coi still runs on it. "+
			"Please upgrade Incus to %d.%d or newer, for example from the "+
			"Zabbly repository: https://github.com/zabbly/incus",
		v.Raw, RecommendedIncusVersionMajor, RecommendedIncusVersionMinor,
		RecommendedIncusVersionMajor, RecommendedIncusVersionMinor,
	)
}

// FormatMinVersionErrorVM is the refusal of a VM on an Incus below the VM
// minimum. It names both minimums: the VM's and the container's, so the user
// sees that containers still run on this Incus.
func FormatMinVersionErrorVM(v *IncusVersion) string {
	return fmt.Sprintf(
		"Incus version %s is below the minimum %d.%d for VMs ([container] backend = \"vm\"); "+
			"containers need Incus >= %d.%d. "+
			"Please install Incus >= %d.%d from the Zabbly repository: "+
			"https://github.com/zabbly/incus",
		v.Raw, MinIncusVersionVMMajor, MinIncusVersionVMMinor,
		MinIncusVersionMajor, MinIncusVersionMinor,
		MinIncusVersionVMMajor, MinIncusVersionVMMinor,
	)
}

// FormatMinVersionError returns an actionable error message for users with old Incus versions
func FormatMinVersionError(v *IncusVersion) string {
	return fmt.Sprintf(
		"Incus version %s is below the minimum required %d.%d. "+
			"Ubuntu ships Incus 6.0.x which lacks required idmapping support. "+
			"Please install Incus >= %d.%d from the Zabbly repository: "+
			"https://github.com/zabbly/incus",
		v.Raw, MinIncusVersionMajor, MinIncusVersionMinor,
		MinIncusVersionMajor, MinIncusVersionMinor,
	)
}

// pushArchiveSupported reports, once per process, whether the incus client
// has `file push --archive`. It is a client flag, so the client's own help
// decides: 7.5 added it, and LTS releases such as 7.0.2 backported it along
// with 7.5's root-owned default, so a version number would miss them. A
// failed probe reports false, which keeps the push every client has.
//
// pushFollowSupported reports, from the same help, whether the client has
// `file push -H` (--follow), added in 7.0.
var pushArchiveSupported, pushFollowSupported = newPushFlagChecks()

func newPushFlagChecks() (archive, follow func() bool) {
	help := sync.OnceValue(func() string {
		out, err := IncusOutput("file", "push", "--help")
		if err != nil {
			return ""
		}
		return out
	})
	return func() bool { return strings.Contains(help(), "--archive") },
		func() bool { return strings.Contains(help(), "--follow") }
}

// pullNoDereferenceSupported reports, once per process, whether the incus
// client has `file pull -P` (6.23+). Without -P, a 6.23+ client follows a
// symlink source; older clients copy the link itself.
var pullNoDereferenceSupported = newPullNoDereferenceCheck()

func newPullNoDereferenceCheck() func() bool {
	return newClientVersionCheck(6, 23)
}

// newClientVersionCheck returns a check, probed on first use, of whether the
// incus client is at least major.minor. A failed probe reports false, which
// keeps the flags every client has.
func newClientVersionCheck(major, minor int) func() bool {
	return sync.OnceValue(func() bool {
		out, err := IncusOutput("--version")
		if err != nil {
			return false
		}
		v, err := ParseIncusVersion(out)
		if err != nil {
			return false
		}
		return v.Major > major || (v.Major == major && v.Minor >= minor)
	})
}
