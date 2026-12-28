package container

import (
	"context"
	"encoding/json"
	"fmt"
)

// CanariesConfigKey records the decoy files coi planted in a container, as a
// JSON list of Canary. The guest cannot read it where security.guestapi is
// false, which coi sets only when it creates a container: one that coi did not
// create, or created before it set that key, serves user.* keys to the guest.
const CanariesConfigKey = "user.coi.canaries"

// Canary is one decoy file coi planted.
type Canary struct {
	Path   string `json:"path"`   // absolute path in the container
	SHA256 string `json:"sha256"` // of the content coi wrote, in hex
}

// RecordedCanaries returns the decoys recorded on the container.
func RecordedCanaries(ctx context.Context, containerName string) ([]Canary, error) {
	val, err := ConfigGet(ctx, containerName, CanariesConfigKey)
	if err != nil || val == "" {
		return nil, err
	}
	var canaries []Canary
	if err := json.Unmarshal([]byte(val), &canaries); err != nil {
		return nil, fmt.Errorf("parse %s: %w", CanariesConfigKey, err)
	}
	return canaries, nil
}

// RecordCanaries replaces the decoys recorded on the container; an empty list
// removes the key.
func RecordCanaries(ctx context.Context, containerName string, canaries []Canary) error {
	if len(canaries) == 0 {
		return IncusExecQuietContext(ctx, "config", "unset", containerName, CanariesConfigKey)
	}
	val, err := json.Marshal(canaries)
	if err != nil {
		return err
	}
	return IncusExecQuietContext(ctx, "config", "set", containerName, CanariesConfigKey+"="+string(val))
}
