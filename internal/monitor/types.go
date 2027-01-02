package monitor

import (
	"fmt"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/policyaudit"
)

// ThreatLevel indicates severity of detected threat
type ThreatLevel string

// Threat levels, in increasing order of severity.
const (
	ThreatLevelInfo     ThreatLevel = "info"
	ThreatLevelWarning  ThreatLevel = "warning"
	ThreatLevelHigh     ThreatLevel = "high"     // Auto-pause
	ThreatLevelCritical ThreatLevel = "critical" // Auto-kill
)

// ThreatEvent represents a detected security event
type ThreatEvent struct {
	ID          string      `json:"id"` // Unique event ID
	Timestamp   time.Time   `json:"timestamp"`
	Level       ThreatLevel `json:"level"`
	Category    string      `json:"category"`    // "network", "process", "filesystem", "env"
	Title       string      `json:"title"`       // "Reverse shell detected"
	Description string      `json:"description"` // Detailed explanation
	Evidence    Evidence    `json:"evidence"`    // Supporting data (typed union)
	Action      string      `json:"action"`      // "logged", "alerted", "paused", "killed"
}

// dedupeKey returns the key that identifies this threat for deduplication:
// level, category, title and an evidence summary. The level is in the key,
// so a HIGH after a WARNING for the same evidence (a rejected-attempt burst)
// is not deduplicated.
func (t ThreatEvent) dedupeKey() string {
	key := string(t.Level) + ":" + t.Category + ":" + t.Title
	if s := t.Evidence.String(); s != "" {
		key += ":" + s
	}
	return key
}

// NetworkThreat represents suspicious network activity
type NetworkThreat struct {
	Connection Connection `json:"connection"`
	Reason     string     `json:"reason"`      // "Unexpected IP", "Reverse shell port", etc.
	RemoteHost string     `json:"remote_host"` // Resolved hostname if available
}

// ProcessThreat represents suspicious process activity
type ProcessThreat struct {
	PID        int      `json:"pid"`
	Command    string   `json:"command"` // Full command line
	User       string   `json:"user"`
	Pattern    string   `json:"pattern"`         // "nc -e", "bash -i", etc.
	Indicators []string `json:"indicators"`      // List of suspicious patterns matched
	Class      string   `json:"class,omitempty"` // Reverse-shell pattern class (see ReverseShellClass*); "" = strong/unambiguous

	// PythonLoopback is set when a Python one-liner match shows loopback
	// addresses only: Analyze reports it as HIGH, so the container is paused
	// rather than killed. It is a level choice, not evidence, so it is not part
	// of the audit record.
	PythonLoopback bool `json:"-"`
}

// FilesystemThreat represents suspicious file access
type FilesystemThreat struct {
	ReadBytesMB float64 `json:"read_bytes_mb"`
	ReadRate    float64 `json:"read_rate_mb_per_sec"`
	FilesRead   int     `json:"files_read"`
	Duration    string  `json:"duration"`
	Threshold   float64 `json:"threshold_mb"`
}

// DiskSpaceInfo holds disk space metrics for /tmp threshold warnings
type DiskSpaceInfo struct {
	TmpUsedMB      float64 `json:"tmp_used_mb"`
	TmpTotalMB     float64 `json:"tmp_total_mb"`
	TmpUsedPercent float64 `json:"tmp_used_percent"`
}

// ProcessCountThreat represents a process-count spike (fork bomb or runaway spawner)
type ProcessCountThreat struct {
	Count     int `json:"count"`           // Observed process count
	Threshold int `json:"threshold"`       // Configured limit
	Delta     int `json:"delta,omitempty"` // Processes spawned since last poll (spawn-rate check only)
}

// SensitiveFileThreat records an access to a sensitive file monitored via fanotify.
type SensitiveFileThreat struct {
	Path   string `json:"path"`   // container-relative path, e.g. "etc/shadow"
	Access string `json:"access"` // "read" or "write"
	Pid    int    `json:"pid"`    // host PID of the accessing process
	// The process fields are set by writers that capture the accessing
	// process; a record without them shows no process line.
	Comm         string `json:"comm,omitempty"`          // process name as the host sees it
	ContainerPID int    `json:"container_pid,omitempty"` // PID inside the container
	Cmdline      string `json:"cmdline,omitempty"`       // full command line
}

// AuthLogThreat records a security-relevant line from auth.log or syslog.
type AuthLogThreat struct {
	LogFile string `json:"log_file"` // "auth.log" or "syslog"
	Line    string `json:"line"`     // matched log line (truncated at 300 chars)
	Pattern string `json:"pattern"`  // name of matched pattern
}

// ProcEventThreat records a suspicious process execution or privilege
// escalation detected via the PROC_EVENTS netlink interface.
type ProcEventThreat struct {
	PID     int    `json:"pid"`
	Command string `json:"command"` // cmdline (truncated at 300 chars)
	Pattern string `json:"pattern"` // matched pattern name, e.g. "bash-interactive"
}

// Evidence holds threat-specific supporting data.
// Exactly one field will be non-nil per threat event.
type Evidence struct {
	Process       *ProcessThreat         `json:"process,omitempty"`
	Network       *NetworkThreat         `json:"network,omitempty"`
	Filesystem    *FilesystemThreat      `json:"filesystem,omitempty"`
	FileWrite     *FilesystemWriteThreat `json:"file_write,omitempty"`
	DiskSpace     *DiskSpaceInfo         `json:"disk_space,omitempty"`
	ProcessCount  *ProcessCountThreat    `json:"process_count,omitempty"`
	AuthLog       *AuthLogThreat         `json:"auth_log,omitempty"`
	ProcEvent     *ProcEventThreat       `json:"proc_event,omitempty"`
	SensitiveFile *SensitiveFileThreat   `json:"sensitive_file,omitempty"`
	// Policy is set on policy decision records (internal/policyaudit), not
	// on threats.
	Policy *policyaudit.Evidence `json:"policy,omitempty"`
}

// String returns a summary of the evidence for deduplication keys
func (e Evidence) String() string {
	switch {
	case e.Process != nil:
		return fmt.Sprintf("pid:%d cmd:%s", e.Process.PID, e.Process.Command)
	case e.Network != nil:
		return fmt.Sprintf("remote:%s reason:%s", e.Network.Connection.RemoteAddr, e.Network.Reason)
	case e.Filesystem != nil:
		return fmt.Sprintf("read:%.2fMB", e.Filesystem.ReadBytesMB)
	case e.FileWrite != nil:
		return fmt.Sprintf("write:%.2fMB", e.FileWrite.WriteBytesMB)
	case e.DiskSpace != nil:
		return fmt.Sprintf("tmp:%.1f%%", e.DiskSpace.TmpUsedPercent)
	case e.ProcessCount != nil:
		if e.ProcessCount.Delta > 0 {
			return fmt.Sprintf("spawn-delta:%d", e.ProcessCount.Delta)
		}
		return fmt.Sprintf("procs:%d", e.ProcessCount.Count)
	case e.AuthLog != nil:
		return fmt.Sprintf("auth:%s:%s", e.AuthLog.LogFile, e.AuthLog.Pattern)
	case e.ProcEvent != nil:
		return fmt.Sprintf("proc:%d:%s", e.ProcEvent.PID, e.ProcEvent.Pattern)
	case e.SensitiveFile != nil:
		return fmt.Sprintf("file:%s:%s", e.SensitiveFile.Path, e.SensitiveFile.Access)
	case e.Policy != nil:
		return fmt.Sprintf("policy:%s:%s", e.Policy.Point, e.Policy.Resource)
	default:
		return ""
	}
}

// MonitorSnapshot represents a point-in-time view of container metrics
type MonitorSnapshot struct {
	Timestamp     time.Time       `json:"timestamp"`
	ContainerName string          `json:"container"`
	ContainerIP   string          `json:"container_ip,omitempty"`
	Network       NetworkStats    `json:"network"`
	Processes     ProcessStats    `json:"processes"`
	Filesystem    FilesystemStats `json:"filesystem"`
	Resources     ResourceStats   `json:"resources"`
	Threats       []ThreatEvent   `json:"threats"`
	Errors        []string        `json:"errors,omitempty"`
}

// ProcessStats holds process information
type ProcessStats struct {
	Available  bool      `json:"available"`
	TotalCount int       `json:"total_count"`
	Processes  []Process `json:"processes,omitempty"`
}

// Process represents a running process
type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	User string `json:"user"`
	// Command is the full command line: Argv joined by spaces, or the kernel
	// process name when argv is unreadable or empty.
	Command string `json:"command"`
	// Argv is the command line split at its NUL bytes, so a word that carries
	// spaces keeps its boundaries; nil when argv is unreadable or empty. Not
	// serialized: snapshots and audit records carry Command.
	Argv      []string `json:"-"`
	Name      string   `json:"name,omitempty"` // Kernel process name (/proc/<pid>/status Name, i.e. comm): set from the executable, unaffected by argv[0]
	EnvAccess bool     `json:"env_access"`     // Has accessed /proc/*/environ
	// StdioTCPSocket is set on a shell whose stdin or stdout is a TCP socket
	// (see markSocketShells).
	StdioTCPSocket bool `json:"stdio_tcp_socket,omitempty"`
}

// FilesystemStats holds workspace access statistics
type FilesystemStats struct {
	Available     bool   `json:"available"`
	WorkspacePath string `json:"workspace_path,omitempty"`
	// WorkspaceDevice is the io.stat device the I/O counts cover; "" means
	// the whole container, where I/O on stacked devices counts once.
	WorkspaceDevice   string  `json:"workspace_device,omitempty"`
	TotalReadMB       float64 `json:"total_read_mb"`
	ReadRateMBPerSec  float64 `json:"read_rate_mb_per_sec"`
	TotalWriteMB      float64 `json:"total_write_mb"`
	WriteRateMBPerSec float64 `json:"write_rate_mb_per_sec"`
	FilesAccessed     int     `json:"files_accessed,omitempty"`
	// Disk space monitoring (for /tmp and /workspace)
	TmpUsedMB      float64 `json:"tmp_used_mb,omitempty"`
	TmpTotalMB     float64 `json:"tmp_total_mb,omitempty"`
	TmpUsedPercent float64 `json:"tmp_used_percent,omitempty"`
	// diskSpaceErr is set on the poll where disk space collection starts
	// failing; the collector reports it as a snapshot error.
	diskSpaceErr error
	// ioErr is set on the poll where I/O collection starts failing; the
	// collector reports it as a snapshot error. A later poll of the same
	// failure shows the I/O as missed (Available false) without a new error.
	ioErr error
	// intervals is the number of poll intervals the read and write deltas
	// cover: more than 1 after a missed I/O sample.
	intervals int
	// baseline marks the monitor's first sample, which only stores the I/O
	// counters; the detector opens its start-up window on it.
	baseline bool
}

// NetworkStats represents network connection information
type NetworkStats struct {
	ActiveConnections int          `json:"active_connections"`
	Connections       []Connection `json:"connections,omitempty"`
	SuspiciousCount   int          `json:"suspicious_count"`
}

// Connection represents a network connection
type Connection struct {
	Protocol      string `json:"protocol"`
	LocalAddr     string `json:"local_addr"`
	RemoteAddr    string `json:"remote_addr"`
	State         string `json:"state"`
	UID           int    `json:"uid,omitempty"`
	Inode         uint64 `json:"-"`                        // Socket inode (matches an fd link socket:[N])
	Suspicious    bool   `json:"suspicious"`               // Flagged as suspicious
	SuspectReason string `json:"suspect_reason,omitempty"` // Why flagged
	// FirewallRejected: the firewall rejects this destination, so the flagged
	// connection is an attempt it stopped (see firewallRejects).
	FirewallRejected bool `json:"firewall_rejected,omitempty"`
}

// ResourceStats represents container resource usage
type ResourceStats struct {
	CPUTimeSeconds float64 `json:"cpu_time_seconds"`
	UserCPUSeconds float64 `json:"user_cpu_seconds"`
	SysCPUSeconds  float64 `json:"sys_cpu_seconds"`
	MemoryMB       float64 `json:"memory_mb"`
	MemoryLimitMB  float64 `json:"memory_limit_mb,omitempty"`
	// IOReadMB and IOWriteMB are cumulative, each device stack counted once;
	// the collector's snapshot sets them, CollectResourceStats alone does not.
	IOReadMB  float64 `json:"io_read_mb"`
	IOWriteMB float64 `json:"io_write_mb"`
	// IODevices holds the sample's cumulative io.stat counters by
	// "major:minor", so a caller comparing two samples of one container can
	// difference them per device and combine the stacks after it (IODeltaMB).
	// Not reported.
	IODevices map[string]IOCounters `json:"-"`
}

// IOCounters are the bytes read and written on one block device, or on several
// combined.
type IOCounters struct {
	Read  float64
	Write float64
}

// DaemonConfig configures the security monitor
type DaemonConfig struct {
	ContainerName string
	WorkspacePath string
	// CodeUser is the in-container user whose persistence and credential
	// files are watched, with root's credential files. Empty: none of them
	// are watched.
	CodeUser     string
	PollInterval time.Duration
	AuditLogPath string
	// AuditLogRetentionDays deletes day files whose whole day is older than
	// this many days, and prunes aged entries out of the legacy single-file
	// log, when the daemon starts and daily after ([monitoring]
	// audit_log_retention_days); 0 keeps everything.
	AuditLogRetentionDays int
	// OnAuditLockWait, if set, is called once when opening the audit log
	// has waited a while for its lock (coi clean pruning it, or another
	// monitor holding it), so the caller can say the start is waiting.
	OnAuditLockWait func(path string)
	AllowedCIDRs    []string // CIDR ranges for allowed networks (static snapshot / fallback)
	AllowedDomains  []string // Domains from network allowlist
	// NetworkMode is the container's [network] mode. Open mode allows LAN
	// traffic, so private destinations are not flagged there.
	NetworkMode config.NetworkMode

	// AllowedCIDRsProvider, when set, is consulted on every collection for the
	// CURRENT allowlist (e.g. the live nft set in allowlist mode) so the monitor
	// stays in lockstep with the firewall rather than drifting from a frozen
	// snapshot. Falls back to AllowedCIDRs when it returns nothing.
	AllowedCIDRsProvider func() []string
	// PermittedDestination, when set, reports whether the container's firewall
	// deliberately accepts proto traffic to ip:port (e.g. a [[network.hosts]] LAN
	// service, including one added at runtime), or whether ip is the container's
	// own address, which never leaves the container. Such connections are not
	// flagged as private-network or allowlist violations; other checks still
	// apply.
	PermittedDestination PermittedDestinationFunc
	// PermittedDestinationReady, when set, is closed once PermittedDestination
	// has read the firewall rules for the first time. The first poll waits for
	// it, at most permitsReadyTimeout.
	PermittedDestinationReady <-chan struct{}
	// ExplicitPortPermit, when set, reports whether the user permitted proto
	// traffic to that exact ip:port ([[network.hosts]] ports, an allowed_domains
	// :ports entry). Only such a connection skips the suspicious-port check.
	ExplicitPortPermit ExplicitPortPermitFunc
	// Gateway, when set, returns the container's bridge gateway IP. A socket
	// to its DNS or DHCP port is not flagged. Asked only for such a socket.
	Gateway func() string

	// Detection database directories (populated from config.Detection)
	GTFOBinsDir string // Local GTFOBins clone directory
	SigmaDir    string // Local Sigma clone directory

	// Threat detection thresholds
	FileReadThresholdMB   float64 // MB read in poll interval
	FileReadRateMBPerSec  float64 // MB/sec sustained rate
	FileWriteThresholdMB  float64 // MB written in poll interval
	FileWriteRateMBPerSec float64 // MB/sec sustained write rate
	ProcessCountThreshold int     // Max processes before fork-bomb alert (0 = disabled)

	// Threat detection thresholds (continued)
	ProcessSpawnRateThreshold int // Max processes spawned per poll interval before alert (0 = disabled)

	// Reverse-shell one-liner policy (#842): "critical" (default), "warn", or
	// "off". Controls the severity of interpreter one-liner reverse-shell
	// matches (python -c, perl -e, ...). Empty string = default (critical).
	ReverseShellOneLinerPolicy string

	// Firewall-rejected attempts to this many distinct destinations within
	// the window are HIGH, one alone WARNING ([monitoring]
	// rejected_burst_threshold, rejected_burst_window_sec; 0 = default).
	RejectedBurstThreshold int
	RejectedBurstWindowSec int

	// IOStartupWindow opens the start-up I/O window at the monitor's first
	// sample: set by the paths that start a tool right after the monitor
	// (coi shell, coi run --prompt, the supervisor), whose tool reads its
	// own files at start-up. Off elsewhere: a `coi run` command is checked
	// from its first interval.
	IOStartupWindow bool

	// Response configuration
	AutoPauseOnHigh    bool
	AutoKillOnCritical bool
	ForensicsOnKill    bool // preserve a forensic copy of the container before an auto-kill deletes it

	// Callbacks
	OnThreat func(ThreatEvent)
	OnError  func(error)
	OnAction func(action, message string) // Called when container is paused/killed
}

// PermittedDestinationFunc reports whether the firewall accepts proto ("tcp" /
// "udp") traffic from the container to ip:port. established is true for a TCP
// socket past SYN_SENT: its handshake got through the firewall, so a host
// destination it reached was accepted there even when no parsed rule says so.
type PermittedDestinationFunc func(proto, ip string, port int, established bool) bool

// ExplicitPortPermitFunc reports whether the user explicitly permitted proto
// traffic to ip:port (a [[network.hosts]] port, an allowed_domains :ports
// entry): a firewall permit is not one.
type ExplicitPortPermitFunc func(proto, ip string, port int) bool
