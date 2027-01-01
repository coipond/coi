package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/coipond/coi/internal/limits"
)

// TimeoutDuration parses [exec] timeout: a Go duration ("30s", "5m"). Unset
// returns 0 (no time limit).
func (e ExecConfig) TimeoutDuration() (time.Duration, error) {
	raw := strings.TrimSpace(e.Timeout)
	if raw == "" {
		return 0, nil
	}
	d, err := limits.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("[exec] timeout %q: want a duration such as \"30s\" or \"5m\"", e.Timeout)
	}
	return d, nil
}

// Validate checks the [exec] settings a config or profile can carry.
func (e ExecConfig) Validate() error {
	if _, err := e.TimeoutDuration(); err != nil {
		return err
	}
	if IntVal(e.MaxOutput) < 0 {
		return fmt.Errorf("[exec] max_output %d: must be 0 (no limit) or more", *e.MaxOutput)
	}
	return nil
}
