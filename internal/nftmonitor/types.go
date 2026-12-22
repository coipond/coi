package nftmonitor

import (
	"time"

	"github.com/coipond/coi/internal/config"
)

// NetworkEvent represents a network activity event captured from nftables logs
type NetworkEvent struct {
	Timestamp   time.Time
	ContainerIP string
	SrcIP       string
	DstIP       string
	DstPort     int
	SrcPort     int
	Protocol    string // "TCP", "UDP", "ICMP"
	Flags       string // "SYN", "ACK", etc.
	Interface   string // IN/OUT interfaces
}

// Config holds the configuration for the nft network monitor
type Config struct {
	ContainerName string
	ContainerIP   string
	AllowedCIDRs  []string
	// NetworkMode is the container's [network] mode. Open mode allows LAN
	// traffic, so private destinations are not flagged there.
	NetworkMode config.NetworkMode
	// PermittedDestination, when set, reports whether the container's firewall
	// deliberately accepts proto ("tcp"/"udp") traffic to ip:port (e.g. a [[network.hosts]] LAN
	// service, including one added at runtime). Such connections are not flagged
	// as private-network, allowlist or DNS-server violations; other checks apply.
	PermittedDestination func(proto, ip string, port int) bool
	// PermittedDestinationReady, when set, is closed once PermittedDestination
	// has read the firewall rules for the first time. The first event waits
	// for it (monitor.AwaitPermitsReady).
	PermittedDestinationReady <-chan struct{}
	// ExplicitPortPermit, when set, reports whether the user permitted proto
	// traffic to that exact ip:port ([[network.hosts]] ports, an allowed_domains
	// :ports entry). Only such a connection skips the suspicious-port check.
	ExplicitPortPermit func(proto, ip string, port int) bool
	GatewayIP          string
	AuditLogPath       string
	// AuditLogRetentionDays deletes day files whose whole day is older than
	// this many days, and prunes aged entries out of the legacy single-file
	// log, when the daemon starts and daily after ([monitoring]
	// audit_log_retention_days); 0 keeps everything.
	AuditLogRetentionDays int
	// OnAuditLockWait: see monitor.DaemonConfig.OnAuditLockWait.
	OnAuditLockWait        func(path string)
	RateLimitPerSecond     int
	DNSQueryThreshold      int
	RejectedBurstThreshold int // distinct rejected destinations that make a HIGH ([monitoring] rejected_burst_threshold; 0 = default)
	RejectedBurstWindowSec int // window for it ([monitoring] rejected_burst_window_sec; 0 = default)
	LogDNSQueries          bool
	LimaHost               string
	ForensicsOnKill        bool // preserve a forensic copy before the responder's auto-kill deletes the container
	AutoPauseOnHigh        bool // pause the container on a HIGH threat ([monitoring] auto_pause_on_high)
	AutoKillOnCritical     bool // kill the container on a CRITICAL threat ([monitoring] auto_kill_on_critical)
	OnThreat               func(ThreatEvent)
	OnAction               func(action, message string) // Called when container is paused/killed
	OnError                func(error)                  // Called on non-fatal errors (avoids stdout corruption)
}

// ThreatEvent represents a detected network threat
type ThreatEvent struct {
	Timestamp   time.Time
	Level       ThreatLevel
	Category    string
	Title       string
	Description string
	Evidence    *NetworkEvent `json:"evidence,omitempty"`
}

// ThreatLevel represents the severity of a threat
type ThreatLevel string

// Threat levels, in increasing order of severity.
const (
	ThreatLevelInfo     ThreatLevel = "info"
	ThreatLevelWarning  ThreatLevel = "warning"
	ThreatLevelHigh     ThreatLevel = "high"
	ThreatLevelCritical ThreatLevel = "critical"
)
