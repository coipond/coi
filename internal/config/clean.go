package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// StoppedOlderThanDuration parses [clean] stopped_older_than: a Go duration
// ("36h") or whole days ("7d"). Unset returns 0 (no age limit).
func (c CleanConfig) StoppedOlderThanDuration() (time.Duration, error) {
	raw := strings.TrimSpace(c.StoppedOlderThan)
	if raw == "" {
		return 0, nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("[clean] stopped_older_than %q: want a duration such as \"7d\" or \"36h\"", c.StoppedOlderThan)
		}
		if n > math.MaxInt64/int64(24*time.Hour) {
			return 0, fmt.Errorf("[clean] stopped_older_than %q: too large", c.StoppedOlderThan)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			return 0, fmt.Errorf("[clean] stopped_older_than %q: want a duration such as \"7d\" or \"36h\"", c.StoppedOlderThan)
		}
		d = parsed
	}
	if d <= 0 {
		return 0, fmt.Errorf("[clean] stopped_older_than %q: must be positive", c.StoppedOlderThan)
	}
	return d, nil
}
