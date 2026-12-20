package limits

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	// cpuCountRegex matches valid CPU count formats: "2", "0-3", "0,1,3"
	cpuCountRegex = regexp.MustCompile(`^(\d+(-\d+)?)(,\d+(-\d+)?)*$`)

	// cpuAllowancePercentRegex matches percentage format: "50%"
	cpuAllowancePercentRegex = regexp.MustCompile(`^\d+%$`)

	// cpuAllowanceTimeRegex matches time slice format: "25ms/100ms"
	cpuAllowanceTimeRegex = regexp.MustCompile(`^\d+ms/\d+ms$`)

	// memoryRegex matches memory sizes: "512MiB", "2GiB", "50%"
	memoryRegex = regexp.MustCompile(`^\d+(%|[KMGT]i?B)$`)

	// diskIORegex matches disk I/O byte rates and IOPS.
	// Incus expects a size value (e.g. "10MB", "10MiB") meaning bytes-per-second,
	// NOT "10MB/s". The /s suffix is documentation-only; the config value omits it.
	// SI units use lowercase k (kB); IEC units use uppercase K (KiB).
	diskIORegex = regexp.MustCompile(`^(\d+[KMGT]iB|\d+[kMGT]B|\d+iops)$`)

	// diskSizeRegex matches a disk-size quota: IEC ("20GiB") or SI ("20GB") units.
	// Unlike memory, a percentage is not accepted — Incus root device `size=`
	// takes an absolute quantity. A unit is required to avoid ambiguous bytes.
	diskSizeRegex = regexp.MustCompile(`^(\d+[KMGT]iB|\d+[kMGT]B)$`)
)

// networkRateRegex matches an egress rate: a positive integer with a required
// kbit, Mbit or Gbit unit. A strict subset of Incus's ParseBitSizeString, so
// coi and Incus can never disagree on a value coi accepted.
var networkRateRegex = regexp.MustCompile(`^[1-9][0-9]*(kbit|Mbit|Gbit)$`)

// MinNetworkRateBits is the lowest egress rate coi accepts. Incus's policer
// bursts rate/40 bytes (200 ms); a burst below one full 1514-byte frame drops
// every full-size packet, which happens under about 60.6 kbit/s.
const MinNetworkRateBits = 64_000

// ValidateNetworkRate validates a limits.network.egress value: "" (no cap) or
// "<n>kbit|Mbit|Gbit" of at least 64kbit.
func ValidateNetworkRate(rate string) error {
	if rate == "" {
		return nil
	}
	_, err := NetworkRateBits(rate)
	return err
}

// NetworkRateBits validates a non-empty limits.network.egress value (the
// ValidateNetworkRate rules) and returns it in bits per second, so rates in
// different units compare numerically.
func NetworkRateBits(rate string) (uint64, error) {
	m := networkRateRegex.FindStringSubmatch(rate)
	if m == nil {
		return 0, fmt.Errorf("invalid limits.network.egress %q (examples: '500kbit', '10Mbit', '1Gbit'; unit kbit, Mbit or Gbit is required)", rate)
	}
	bits, err := parseNetworkRateBits(rate, m[1])
	if err != nil {
		return 0, err
	}
	if bits < MinNetworkRateBits {
		return 0, fmt.Errorf("limits.network.egress %q is below the minimum 64kbit (the policer burst could not hold one full-size packet)", rate)
	}
	return bits, nil
}

func parseNetworkRateBits(rate, unit string) (uint64, error) {
	n, err := strconv.ParseUint(strings.TrimSuffix(rate, unit), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid limits.network.egress %q: %w", rate, err)
	}
	mult := map[string]uint64{"kbit": 1_000, "Mbit": 1_000_000, "Gbit": 1_000_000_000}[unit]
	if n > (1<<63)/mult {
		return 0, fmt.Errorf("limits.network.egress %q is too large", rate)
	}
	return n * mult, nil
}

// ValidateCPUCount validates CPU count format
// Valid formats: "2", "0-3", "0,1,3", "" (empty = unlimited)
func ValidateCPUCount(count string) error {
	if count == "" {
		return nil // Empty = unlimited
	}
	if !cpuCountRegex.MatchString(count) {
		return fmt.Errorf("invalid CPU count format: %s (examples: '2', '0-3', '0,1,3')", count)
	}
	return nil
}

// ValidateCPUAllowance validates CPU allowance format
// Valid formats: "50%", "25ms/100ms", "" (empty = unlimited)
func ValidateCPUAllowance(allowance string) error {
	if allowance == "" {
		return nil // Empty = unlimited
	}
	if !cpuAllowancePercentRegex.MatchString(allowance) && !cpuAllowanceTimeRegex.MatchString(allowance) {
		return fmt.Errorf("invalid CPU allowance format: %s (examples: '50%%', '25ms/100ms')", allowance)
	}
	return nil
}

// ValidatePriority validates priority value (0-10)
func ValidatePriority(priority int) error {
	if priority < 0 || priority > 10 {
		return fmt.Errorf("invalid priority: %d (must be between 0 and 10)", priority)
	}
	return nil
}

// ValidateMemoryLimit validates memory limit format
// Valid formats: "512MiB", "2GiB", "50%", "" (empty = unlimited)
func ValidateMemoryLimit(limit string) error {
	if limit == "" {
		return nil // Empty = unlimited
	}
	if !memoryRegex.MatchString(limit) {
		return fmt.Errorf("invalid memory limit: %s (examples: '512MiB', '2GiB', '50%%')", limit)
	}
	return nil
}

// ValidateMemoryEnforce validates memory enforcement mode
// Valid values: "hard", "soft", ""
func ValidateMemoryEnforce(enforce string) error {
	if enforce == "" {
		return nil // Empty = use default
	}
	if enforce != "hard" && enforce != "soft" {
		return fmt.Errorf("invalid memory enforce mode: %s (must be 'hard' or 'soft')", enforce)
	}
	return nil
}

// ValidateMemorySwap validates memory swap configuration
// Valid values: "true", "false", size like "1GiB", ""
func ValidateMemorySwap(swap string) error {
	if swap == "" {
		return nil // Empty = use default
	}
	if swap == "true" || swap == "false" {
		return nil
	}
	// Must be a valid memory size
	if !memoryRegex.MatchString(swap) {
		return fmt.Errorf("invalid memory swap: %s (must be 'true', 'false', or a size like '1GiB')", swap)
	}
	return nil
}

// ValidateDiskIO validates disk I/O rate format
// Valid formats: "10MB", "10MiB", "1000iops", "" (empty = unlimited)
// Note: Incus uses size values (e.g. "10MB") as bytes-per-second, not "10MB/s".
func ValidateDiskIO(io string) error {
	if io == "" {
		return nil // Empty = unlimited
	}
	if !diskIORegex.MatchString(io) {
		return fmt.Errorf("invalid disk I/O rate: %s (examples: '10MB', '10MiB', '1000iops')", io)
	}
	return nil
}

// ValidateDiskSize validates a disk-size quota format (whole-container rootfs
// or, reused, any absolute byte quantity). Valid: "20GiB", "500MB", "" (empty =
// unlimited). A percentage is not accepted.
func ValidateDiskSize(size string) error {
	if size == "" {
		return nil // Empty = unlimited
	}
	if !diskSizeRegex.MatchString(size) {
		return fmt.Errorf("invalid disk size: %s (examples: '20GiB', '10GB', '512MiB')", size)
	}
	return nil
}

// ValidateDuration validates duration format
// Valid formats: "2h", "30m", "1h30m", "" (empty = unlimited)
// Uses Go's time.ParseDuration; negative or zero durations are rejected.
func ValidateDuration(duration string) error {
	if duration == "" {
		return nil // Empty = unlimited
	}
	d, err := time.ParseDuration(duration)
	if err != nil {
		return fmt.Errorf("invalid duration: %s (examples: '2h', '30m', '1h30m')", duration)
	}
	if d <= 0 {
		return fmt.Errorf("invalid duration: %s (must be a positive value)", duration)
	}
	return nil
}

// ValidateMaxProcesses validates max processes limit
// Valid values: >= 0 (0 = unlimited)
func ValidateMaxProcesses(maxProc int) error {
	if maxProc < 0 {
		return fmt.Errorf("invalid max_processes: %d (must be >= 0, where 0 = unlimited)", maxProc)
	}
	return nil
}

// ParseDuration parses a duration string and returns the duration.
// Returns 0 if the string is empty (unlimited). Negative durations are rejected.
func ParseDuration(duration string) (time.Duration, error) {
	if duration == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(duration)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive, got %s", duration)
	}
	return d, nil
}

// NormalizeBoolString converts "true"/"false" strings to proper boolean strings
// for Incus config (Incus expects "true"/"false" lowercase)
func NormalizeBoolString(value string) string {
	lower := strings.ToLower(value)
	if lower == "true" || lower == "false" {
		return lower
	}
	return value
}

// ValidateAll validates all limit configurations in one pass
// Returns a map of field names to error messages
func ValidateAll(cpu CPULimits, memory MemoryLimits, disk DiskLimits, runtime RuntimeLimits, network NetworkLimits) map[string]error {
	errors := make(map[string]error)

	// Validate CPU limits
	if err := ValidateCPUCount(cpu.Count); err != nil {
		errors["cpu.count"] = err
	}
	if err := ValidateCPUAllowance(cpu.Allowance); err != nil {
		errors["cpu.allowance"] = err
	}
	if err := ValidatePriority(cpu.Priority); err != nil {
		errors["cpu.priority"] = err
	}

	// Validate memory limits
	if err := ValidateMemoryLimit(memory.Limit); err != nil {
		errors["memory.limit"] = err
	}
	if err := ValidateMemoryEnforce(memory.Enforce); err != nil {
		errors["memory.enforce"] = err
	}
	if err := ValidateMemorySwap(memory.Swap); err != nil {
		errors["memory.swap"] = err
	}

	// Validate disk limits
	if err := ValidateDiskIO(disk.Read); err != nil {
		errors["disk.read"] = err
	}
	if err := ValidateDiskIO(disk.Write); err != nil {
		errors["disk.write"] = err
	}
	if err := ValidateDiskIO(disk.Max); err != nil {
		errors["disk.max"] = err
	}
	if err := ValidateDiskSize(disk.Size); err != nil {
		errors["disk.size"] = err
	}
	if err := ValidatePriority(disk.Priority); err != nil {
		errors["disk.priority"] = err
	}

	// Validate runtime limits
	if err := ValidateDuration(runtime.MaxDuration); err != nil {
		errors["runtime.max_duration"] = err
	}
	if err := ValidateMaxProcesses(runtime.MaxProcesses); err != nil {
		errors["runtime.max_processes"] = err
	}

	// Validate network limits
	if err := ValidateNetworkRate(network.Egress); err != nil {
		errors["network.egress"] = err
	}

	if len(errors) == 0 {
		return nil
	}
	return errors
}

// CPULimits represents CPU resource limits
type CPULimits struct {
	Count     string
	Allowance string
	Priority  int
}

// MemoryLimits represents memory resource limits
type MemoryLimits struct {
	Limit   string
	Enforce string
	Swap    string
}

// DiskLimits represents disk I/O resource limits
type DiskLimits struct {
	Read     string
	Write    string
	Max      string
	Size     string // whole-container rootfs quota (root device size=); requires a quota-capable pool
	Priority int
}

// RuntimeLimits represents time-based and process limits
type RuntimeLimits struct {
	MaxDuration  string
	MaxProcesses int
	AutoStop     bool
	StopGraceful bool
}

// NetworkLimits represents network rate limits. The rate is applied as an
// Incus NIC device key (container.SetNICEgressLimit), not an instance key.
type NetworkLimits struct {
	Egress string // max rate leaving the session, "10Mbit"; "" = no cap
}

// FormatValidationErrors formats a map of validation errors into a readable string
func FormatValidationErrors(errors map[string]error) string {
	if len(errors) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("validation errors:\n")
	for field, err := range errors {
		fmt.Fprintf(&sb, "  - %s: %v\n", field, err)
	}
	return sb.String()
}
