package session

import (
	"fmt"
	"os"
	"strings"
)

// learnReporter is the network manager slice learn mode needs at exit.
type learnReporter interface {
	ReportLearned(path string) (string, error)
}

// learnSuggestionPath is where a session's allowed_domains suggestion is
// saved: next to its stdout log. "" when the session has no log file.
func learnSuggestionPath(opts CleanupOptions) string {
	if opts.SessionLogger == nil || opts.SessionLogger.OutPath() == "" {
		return ""
	}
	return strings.TrimSuffix(opts.SessionLogger.OutPath(), ".stdout.log") + ".allowed-domains.toml"
}

// reportLearnedNetwork prints a learn-mode session's allowed_domains
// suggestion and saves it next to the session log. It must run before
// Teardown removes what the session recorded.
func reportLearnedNetwork(opts CleanupOptions) {
	r, ok := opts.NetworkManager.(learnReporter)
	if !ok {
		return
	}
	path := learnSuggestionPath(opts)
	text, err := r.ReportLearned(path)
	if err != nil {
		opts.Logger(fmt.Sprintf("Warning: network learn mode: %v", err))
	}
	if text == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "\n%s\n", text)
	if err == nil && path != "" {
		opts.Logger("Suggested allowed_domains saved to " + path)
	}
}
