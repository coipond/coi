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
	now   func() time.Time       // the clock AddRecord ages against; tests replace it
}

// NewThreatHistory returns an empty history.
func NewThreatHistory() *ThreatHistory {
	return &ThreatHistory{byKey: make(map[string]ThreatEvent), now: time.Now}
}

// AddRecord parses one audit-log line and holds it when it is a threat
// record. Anything else — a snapshot, a policy decision, an agent event, a
// half-written or malformed line — is skipped. A repeat whose action only
// re-alerts or re-pauses never enters: the held record keeps the row, with
// the action and the time of the alert that acted, and a repeat of a threat
// not held adds nothing, because the repeat alone would show an action that
// never acted. Records older than the window are dropped on every add, so
// they neither hold a slot nor answer a repeat.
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
	h.purgeAged(h.now())
	if threat.Action == "deduplicated" || threat.Action == "logged (already paused)" {
		return
	}
	h.byKey[threat.dedupeKey()] = threat
	if len(h.byKey) > threatHistoryMax {
		h.evict()
	}
}

// purgeAged drops held threats whose timestamp is older than the window
// before now: Recent hides them anyway, and holding them would keep their
// slots against fresh threats and answer repeats of a threat whose acted
// record has left the window.
func (h *ThreatHistory) purgeAged(now time.Time) {
	for key, t := range h.byKey {
		if now.Sub(t.Timestamp) > ThreatHistoryWindow {
			delete(h.byKey, key)
		}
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
// the older one. Levels are compared by rank, not name, so two levels of the
// same rank fall to the timestamp instead of a map-order tie.
func evictBefore(a, b ThreatEvent) bool {
	ra, rb := levelRank(a.Level), levelRank(b.Level)
	if ra != rb {
		return ra < rb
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
