package monitor

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coipond/coi/internal/terminal"
)

// threatFieldMaxRunes is how long a threat's title, description, path or
// process field may be on a monitor row: longer values are cut.
const threatFieldMaxRunes = 200

// FormatSnapshot formats a monitoring snapshot as human-readable text.
// logged holds the threats the session monitor wrote to the container's
// audit log, newest first; they join the snapshot's live threats in the
// RECENT THREATS section.
func FormatSnapshot(snapshot MonitorSnapshot, logged []ThreatEvent) string {
	var sb strings.Builder
	writeHeader(&sb, snapshot)
	writeThreats(&sb, snapshot.Threats, logged)
	writeNetwork(&sb, snapshot)
	writeProcesses(&sb, snapshot)
	writeFilesystem(&sb, snapshot)
	writeResources(&sb, snapshot)
	writeErrors(&sb, snapshot)
	return sb.String()
}

// writeHeader appends its section of the monitor snapshot to sb.
func writeHeader(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Header
	fmt.Fprintf(sb, "Container: %s", snapshot.ContainerName)
	if snapshot.ContainerIP != "" {
		fmt.Fprintf(sb, " (%s)", snapshot.ContainerIP)
	}
	sb.WriteString("\n")
	fmt.Fprintf(sb, "Timestamp: %s\n", snapshot.Timestamp.Format(time.RFC3339))
	sb.WriteString(strings.Repeat("━", 70) + "\n\n")
}

// writeThreats appends its section of the monitor snapshot to sb. live are
// the snapshot's own threats and logged the threats the session monitor
// wrote to the audit log, newest first; the header counts cover the rows
// both produce.
func writeThreats(sb *strings.Builder, live, logged []ThreatEvent) {
	rows := mergeLoggedThreats(live, logged)
	if len(rows) == 0 {
		return
	}
	criticalCount := 0
	highCount := 0
	warningCount := 0
	infoCount := 0

	for _, threat := range rows {
		switch threat.Level {
		case ThreatLevelCritical:
			criticalCount++
		case ThreatLevelHigh:
			highCount++
		case ThreatLevelWarning:
			warningCount++
		case ThreatLevelInfo:
			infoCount++
		}
	}

	sb.WriteString("⚠ THREATS DETECTED: ")
	parts := []string{}
	if criticalCount > 0 {
		parts = append(parts, fmt.Sprintf("%d critical", criticalCount))
	}
	if highCount > 0 {
		parts = append(parts, fmt.Sprintf("%d high", highCount))
	}
	if warningCount > 0 {
		parts = append(parts, fmt.Sprintf("%d warning", warningCount))
	}
	if infoCount > 0 {
		parts = append(parts, fmt.Sprintf("%d info", infoCount))
	}
	sb.WriteString(strings.Join(parts, ", "))
	sb.WriteString("\n\n")

	// Recent threats
	sb.WriteString("RECENT THREATS\n")
	for i, threat := range rows {
		if i >= len(live) {
			writeLoggedThreat(sb, threat)
			continue
		}

		fmt.Fprintf(sb, "  [%s] %s  %s\n",
			threat.Timestamp.Format("15:04:05"),
			levelLabel(threat.Level),
			oneLine(threat.Title))
		fmt.Fprintf(sb, "                      %s\n", oneLine(threat.Description))
		if threat.Action != "" && threat.Action != "logged" {
			fmt.Fprintf(sb, "                      → Action: %s\n", threat.Action)
		}
		sb.WriteString("\n")
	}
}

// mergeLoggedThreats returns the rows of the RECENT THREATS section: the
// live threats first, then the logged ones the live snapshot does not
// already show, newest first. A threat both live and logged is one row: the
// live row, with the logged record's action (a live threat has not been
// actioned yet). It never changes live.
func mergeLoggedThreats(live, logged []ThreatEvent) []ThreatEvent {
	if len(logged) == 0 {
		return live
	}
	rows := make([]ThreatEvent, len(live))
	copy(rows, live)
	liveAt := make(map[string]int, len(live))
	for i, t := range live {
		liveAt[t.dedupeKey()] = i
	}
	for _, t := range logged {
		if i, ok := liveAt[t.dedupeKey()]; ok {
			rows[i].Action = t.Action
			continue
		}
		rows = append(rows, t)
	}
	return rows
}

// writeLoggedThreat appends one logged threat's row. Its time carries the
// date because a logged threat can be from an earlier day than the snapshot.
func writeLoggedThreat(sb *strings.Builder, threat ThreatEvent) {
	fmt.Fprintf(sb, "  [%s] %s  %s (%s)\n",
		threat.Timestamp.Local().Format("01-02 15:04:05"),
		levelLabel(threat.Level),
		oneLine(threat.Title),
		threat.Category)
	fmt.Fprintf(sb, "                      %s\n", oneLine(threat.Description))
	if ev := threat.Evidence.SensitiveFile; ev != nil && ev.Path != "" {
		fmt.Fprintf(sb, "                      File: /%s\n", strings.TrimPrefix(oneLine(ev.Path), "/"))
		if proc := processLabel(ev); proc != "" {
			fmt.Fprintf(sb, "                      Process: %s\n", proc)
		}
	}
	if threat.Action != "" && threat.Action != "logged" {
		fmt.Fprintf(sb, "                      → Action: %s\n", threat.Action)
	}
	sb.WriteString("\n")
}

// processLabel renders the process parts a logged record carries,
// "comm (container pid N): cmdline", with only the parts present.
func processLabel(ev *SensitiveFileThreat) string {
	var sb strings.Builder
	if ev.Comm != "" {
		sb.WriteString(oneLine(ev.Comm))
	}
	if ev.ContainerPID != 0 {
		if sb.Len() > 0 {
			sb.WriteString(" ")
		}
		fmt.Fprintf(&sb, "(container pid %d)", ev.ContainerPID)
	}
	if ev.Cmdline != "" {
		if sb.Len() > 0 {
			sb.WriteString(": ")
		}
		sb.WriteString(oneLine(ev.Cmdline))
	}
	return sb.String()
}

// levelLabel returns a threat level as the fixed-width column of a row.
func levelLabel(level ThreatLevel) string {
	switch level {
	case ThreatLevelCritical:
		return "CRITICAL"
	case ThreatLevelHigh:
		return "HIGH    "
	case ThreatLevelWarning:
		return "WARNING "
	case ThreatLevelInfo:
		return "INFO    "
	}
	return string(level)
}

// oneLine prints s on one line, shortened: newlines become spaces and the
// value is cut at threatFieldMaxRunes runes.
func oneLine(s string) string {
	s = strings.ReplaceAll(terminal.StripControl(s), "\n", " ")
	if utf8.RuneCountInString(s) <= threatFieldMaxRunes {
		return s
	}
	return string([]rune(s)[:threatFieldMaxRunes])
}

// writeNetwork appends its section of the monitor snapshot to sb.
func writeNetwork(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Network stats
	fmt.Fprintf(sb, "NETWORK (%d active connections", snapshot.Network.ActiveConnections)
	if snapshot.Network.SuspiciousCount > 0 {
		fmt.Fprintf(sb, ", %d suspicious", snapshot.Network.SuspiciousCount)
	}
	sb.WriteString(")\n")

	if len(snapshot.Network.Connections) > 0 {
		sb.WriteString("  Protocol  Local Address       Remote Address       State        Status\n")
		for _, conn := range snapshot.Network.Connections {
			status := "✓ Normal"
			if conn.Suspicious {
				status = "⚠ SUSPICIOUS"
			}
			fmt.Fprintf(sb, "  %-8s  %-18s  %-18s  %-11s  %s\n",
				conn.Protocol, conn.LocalAddr, conn.RemoteAddr, conn.State, status)
		}
	} else {
		sb.WriteString("  No active connections\n")
	}
	sb.WriteString("\n")
}

// writeProcesses appends its section of the monitor snapshot to sb.
func writeProcesses(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Process stats
	if snapshot.Processes.Available {
		fmt.Fprintf(sb, "PROCESSES (%d running)\n", snapshot.Processes.TotalCount)
		if len(snapshot.Processes.Processes) > 0 {
			sb.WriteString("  PID    User   Command                                  Flags\n")
			for _, proc := range snapshot.Processes.Processes {
				flags := ""
				if proc.EnvAccess {
					flags = "⚠ ENV SCAN"
				}

				// The command line is container-controlled: print it on
				// one line, shortened, so a process cannot write escape
				// sequences into the terminal coi monitor runs in.
				cmd := oneLine(proc.Command)
				if len(cmd) > 40 {
					cmd = cmd[:37] + "..."
				}

				fmt.Fprintf(sb, "  %-6d %-6s %-40s %s\n",
					proc.PID, proc.User, cmd, flags)
			}
		}
	} else {
		sb.WriteString("PROCESSES\n  Not available\n")
	}
	sb.WriteString("\n")
}

// writeFilesystem appends its section of the monitor snapshot to sb.
func writeFilesystem(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Filesystem stats
	if snapshot.Filesystem.Available {
		sb.WriteString("FILESYSTEM\n")
		reads := "Container I/O Reads:"
		if snapshot.Filesystem.WorkspaceDevice != "" {
			reads = "Workspace Reads:"
		}
		fmt.Fprintf(sb, "  %-20s %.2f MB (%.2f MB/sec)\n",
			reads, snapshot.Filesystem.TotalReadMB, snapshot.Filesystem.ReadRateMBPerSec)
		if snapshot.Filesystem.FilesAccessed > 0 {
			fmt.Fprintf(sb, "  %-20s %d\n", "Files Accessed:", snapshot.Filesystem.FilesAccessed)
		}
	} else {
		sb.WriteString("FILESYSTEM\n  Not available\n")
	}
	sb.WriteString("\n")
}

// writeResources appends its section of the monitor snapshot to sb.
func writeResources(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Resource stats
	sb.WriteString("RESOURCES\n")
	fmt.Fprintf(sb, "  CPU:     %.1fs total (%.1fs user, %.1fs system)\n",
		snapshot.Resources.CPUTimeSeconds, snapshot.Resources.UserCPUSeconds, snapshot.Resources.SysCPUSeconds)
	if snapshot.Resources.MemoryLimitMB > 0 {
		memPercent := (snapshot.Resources.MemoryMB / snapshot.Resources.MemoryLimitMB) * 100
		fmt.Fprintf(sb, "  Memory:  %.0f MB / %.0f MB (%.1f%%)\n",
			snapshot.Resources.MemoryMB, snapshot.Resources.MemoryLimitMB, memPercent)
	} else {
		fmt.Fprintf(sb, "  Memory:  %.0f MB\n", snapshot.Resources.MemoryMB)
	}
	fmt.Fprintf(sb, "  I/O:     %.0f MB read, %.0f MB write\n",
		snapshot.Resources.IOReadMB, snapshot.Resources.IOWriteMB)
}

// writeErrors appends its section of the monitor snapshot to sb.
func writeErrors(sb *strings.Builder, snapshot MonitorSnapshot) {
	// Errors
	if len(snapshot.Errors) > 0 {
		sb.WriteString("\nERRORS\n")
		for _, err := range snapshot.Errors {
			fmt.Fprintf(sb, "  - %s\n", err)
		}
	}
}
