package container

import (
	"context"
	"strings"
)

// Freeze pauses the running container. already reports that it was frozen
// before, by someone else.
func Freeze(ctx context.Context, containerName string) (already bool, err error) {
	// The error text goes to stderr, which only this variant returns.
	output, err := IncusOutputWithStderrContext(ctx, "pause", containerName)
	if err == nil {
		return false, nil
	}
	text := err.Error() + " " + output
	if strings.Contains(text, "already frozen") || strings.Contains(text, "already paused") {
		return true, nil
	}
	return false, err
}
