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
	// Undecoded lists an unknown table and then every key under it; name the
	// table once.
	var unknown []string
	for _, key := range md.Undecoded() {
		name := key.String()
		if len(unknown) > 0 && strings.HasPrefix(name, unknown[len(unknown)-1]+".") {
			continue
		}
		unknown = append(unknown, name)
	}
	if len(unknown) == 0 {
		return nil
	}
	return fmt.Errorf("unknown key(s): %s", strings.Join(unknown, ", "))
}
