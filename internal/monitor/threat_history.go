package monitor

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const (
	// ThreatHistoryWindow is how far back coi monitor lists the threats the
	// session monitor logged. The CLI passes it to the audit poller as the
	// file window too: a log file nobody wrote within it holds no threat
	// newer than the window.
	ThreatHistoryWindow = 24 * time.Hour

	// threatHistoryMax is how many logged threats coi monitor holds at once,
	// so a long --watch session does not grow with the log.
	threatHistoryMax = 10

	// ThreatRecordPrefix is what a threat record line written by AuditLog
	// starts with: ThreatEvent marshals its ID first. Snapshot lines (which
	// start with the snapshot's "timestamp") and agent event lines (which
	// start with "ts") never match it, so a reader can skip them without
	// unmarshalling. The CLI passes it to the audit poller as the line
	// prefix to keep.
	ThreatRecordPrefix = `{"id":"`
)

// ThreatHistory holds the recent threat records read from a container's
// audit log. It is not safe for concurrent use: one reader polls it.
type ThreatHistory struct {
	byKey map[string]ThreatEvent // held threats, keyed by dedupeKey
}

// NewThreatHistory returns an empty history.
func NewThreatHistory() *ThreatHistory {
	return &ThreatHistory{byKey: make(map[string]ThreatEvent)}
}

// AddRecord parses one audit-log line and holds it when it is a threat
// record. Anything else — a snapshot, a policy decision, an agent event, a
// half-written or malformed line — is skipped. A repeat of a held threat
// whose action only re-alerts or re-pauses keeps the held record, so the row
// keeps the action and the time of the alert that acted; any other repeat
// replaces it.
func (h *ThreatHistory) AddRecord(line []byte) {
	if !strings.HasPrefix(string(line), ThreatRecordPrefix) {
		return
	}
	var threat ThreatEvent
	if err := json.Unmarshal(line, &threat); err != nil {
		return
	}
	if threat.Evidence.Policy != nil {
		return
	}
	key := threat.dedupeKey()
	if _, held := h.byKey[key]; held {
		if threat.Action == "deduplicated" || threat.Action == "logged (already paused)" {
			return
		}
	}
	h.byKey[key] = threat
	if len(h.byKey) > threatHistoryMax {
		h.evict()
	}
}

// Recent returns the held threats whose timestamp is within the window
// before now, newest first.
func (h *ThreatHistory) Recent(now time.Time) []ThreatEvent {
	var out []ThreatEvent
	for _, t := range h.byKey {
		if now.Sub(t.Timestamp) <= ThreatHistoryWindow {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out
}

// evict drops one held threat to keep the history at threatHistoryMax: the
// lowest level, oldest first within it, so a burst of low-level events
// cannot push a HIGH out of the history.
func (h *ThreatHistory) evict() {
	worstKey := ""
	var worst ThreatEvent
	for key, t := range h.byKey {
		if worstKey == "" || evictBefore(t, worst) {
			worstKey, worst = key, t
		}
	}
	delete(h.byKey, worstKey)
}

// evictBefore reports whether a is evicted before b: lower level first, then
// the older one.
func evictBefore(a, b ThreatEvent) bool {
	if a.Level != b.Level {
		return levelRank(a.Level) < levelRank(b.Level)
	}
	return a.Timestamp.Before(b.Timestamp)
}

// levelRank orders threat levels for eviction, lowest first.
func levelRank(l ThreatLevel) int {
	switch l {
	case ThreatLevelCritical:
		return 3
	case ThreatLevelHigh:
		return 2
	case ThreatLevelWarning:
		return 1
	default:
		return 0
	}
}
