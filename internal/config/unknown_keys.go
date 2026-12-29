package config

import (
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
)

// rejectUnknownConfigKeys returns an error naming every key in a config file
// (the caller adds its path) that no Config field decoded: a typo, or a key
// coi removed or renamed, such as [shell] use_tmux (now [shell.tmux] enabled)
// or the removed [network.logging] section. mountKeys names the unknown keys
// inside [mounts], collected by the mount decoder. Profiles get the same
// strictness from schema validation.
func rejectUnknownConfigKeys(md toml.MetaData, mountKeys []string) error {
	// Undecoded lists an unknown table and then every key under it; name the
	// table once.
	var unknown []string
	for _, key := range md.Undecoded() {
		name := key.String()
		// The mount decoder validates [mounts] and returns its unknown keys
		// in mountKeys. BurntSushi marks a custom unmarshaler's subtree
		// decoded but not the tables inside an inline array, so
		// `default = [{...}]` leaves even valid mount keys undecoded here;
		// BurntSushi matches the section name case-insensitively.
		if strings.HasPrefix(strings.ToLower(name), "mounts.") {
			continue
		}
		if len(unknown) > 0 && strings.HasPrefix(name, unknown[len(unknown)-1]+".") {
			continue
		}
		unknown = append(unknown, name)
	}
	unknown = append(unknown, mountKeys...)
	if len(unknown) == 0 {
		return nil
	}
	return fmt.Errorf("unknown key(s): %s", strings.Join(unknown, ", "))
}
