package config

import (
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
)

// rejectUnknownConfigKeys returns an error naming every key in a config file
// (the caller adds its path) that no Config field decoded: a typo, or a key
// coi removed or renamed, such as [shell] use_tmux (now [shell.tmux] enabled)
// or the removed [network.logging] section. Profiles get the same strictness
// from schema validation.
func rejectUnknownConfigKeys(md toml.MetaData) error {
	undecoded := md.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}
	unknown := make([]string, len(undecoded))
	for i, key := range undecoded {
		unknown[i] = key.String()
	}
	return fmt.Errorf("unknown key(s): %s", strings.Join(unknown, ", "))
}
