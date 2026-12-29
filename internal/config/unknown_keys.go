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
		// [mounts] validates its own keys in decodeMountEntries. BurntSushi
		// marks a custom unmarshaler's subtree decoded but not the tables
		// inside an inline array, so `default = [{...}]` leaves even valid
		// mount keys undecoded here.
		if name == "mounts" || strings.HasPrefix(name, "mounts.") {
			continue
		}
		if len(unknown) > 0 && strings.HasPrefix(name, unknown[len(unknown)-1]+".") {
			continue
		}
		unknown = append(unknown, name)
	}
	return unknownKeysError(unknown)
}

// unknownKeysError is the shared form of the unknown-key rejection; the load
// path wraps it with the file it read.
func unknownKeysError(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	return fmt.Errorf("unknown key(s): %s", strings.Join(keys, ", "))
}
