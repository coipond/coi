package cli

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// dfImagePrefix selects the images `coi df` counts: coi builds and names its
// images coi-<name>.
const dfImagePrefix = "coi-"

var (
	dfVerbose bool
	dfFormat  string
)

var dfCmd = &cobra.Command{
	Use:   "df",
	Short: "Show disk usage of coi containers, images and saved sessions",
	Long: `Show the disk space used by coi containers (running and stopped), coi images
and saved sessions, and how much of it coi clean can reclaim.

Reclaimable space is what coi clean really removes: stopped containers
that are not persistent (coi clean; with [clean] stopped_older_than set, only
those last used longer ago than that) and saved sessions (coi clean
--sessions). coi clean does not remove images; use coi image cleanup for old
image versions.

A container whose storage pool reports no usage (for example a dir pool
without quotas) has size "unknown"; it is never counted as 0.

Examples:
  coi df
  coi df --verbose
  coi df --format json`,
	Args: usageArgs(cobra.NoArgs),
	RunE: app.dfCommand,
}

func init() {
	dfCmd.Flags().BoolVarP(&dfVerbose, "verbose", "v", false, "List each container, image and saved session")
	dfCmd.Flags().StringVar(&dfFormat, "format", "text", "Output format: text or json")
	dfCmd.Flags().Bool("json", false, "Alias for --format json")
}

// dfResource is one container, image or saved session. Size is nil when
// unknown.
type dfResource struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Status      string `json:"status,omitempty"`
	Persistent  bool   `json:"persistent,omitempty"`
	Size        *int64 `json:"size_bytes"`
	Reclaimable bool   `json:"reclaimable"`
}

// dfSummary totals the resources of one type. The byte counts sum the known
// sizes only; Unknown and ReclaimableUnknown count the resources without one.
type dfSummary struct {
	Type               string `json:"type"`
	Count              int    `json:"count"`
	Size               int64  `json:"size_bytes"`
	Unknown            int    `json:"unknown"`
	ReclaimableCount   int    `json:"reclaimable_count"`
	ReclaimableSize    int64  `json:"reclaimable_bytes"`
	ReclaimableUnknown int    `json:"reclaimable_unknown"`
	ReclaimCommand     string `json:"reclaim_command,omitempty"`
}

// dfCommand prints the disk usage of coi containers, images and saved
// sessions, and what coi clean can reclaim.
func (a *App) dfCommand(cmd *cobra.Command, args []string) error {
	applyJSONFormatAlias(cmd, &dfFormat)
	if err := validateTextOrJSON(dfFormat); err != nil {
		return err
	}

	if !container.Available() {
		return container.IncusNotAvailableError()
	}

	olderThan, err := a.cleanRetention(cmd).StoppedOlderThanDuration()
	if err != nil {
		return &config.ConfigError{Err: err}
	}

	toolInstance, err := getConfiguredTool(a.cfg)
	if err != nil {
		return err
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to get home directory: %w", err)
	}
	baseDir := filepath.Join(homeDir, ".coi")

	containers, err := listActiveContainers()
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}
	_, persistent := containerSessionInfo(containers, session.AllSessionsDirs(baseDir, toolInstance))

	images, err := image.ListAllImages(dfImagePrefix)
	if err != nil {
		return fmt.Errorf("failed to list images: %w", err)
	}

	sessions, err := dfSessionResources(session.GetSessionsDir(baseDir, toolInstance))
	if err != nil {
		return err
	}

	groups := [][]dfResource{
		dfContainerResources(containers, persistent, olderThan),
		dfImageResources(images),
		sessions,
	}
	summaries := []dfSummary{
		summarizeDf("containers", "coi clean", groups[0]),
		summarizeDf("images", "", groups[1]),
		summarizeDf("sessions", "coi clean --sessions", groups[2]),
	}

	if dfFormat == "json" {
		return outputDfJSON(summaries, groups)
	}
	outputDfText(summaries, groups)
	return nil
}

// dfContainerResources turns coi containers into resources. Reclaimable are
// the stopped containers coi clean removes with [clean] stopped_older_than
// olderThan (0: every stopped one); persistent ones are not.
func dfContainerResources(containers []ContainerInfo, persistent map[string]bool, olderThan time.Duration) []dfResource {
	reclaimable := map[string]bool{}
	names, _, _ := stoppedContainerNames(containers, persistent, false, olderThan, cleanNow())
	for _, name := range names {
		reclaimable[name] = true
	}
	result := make([]dfResource, 0, len(containers))
	for _, c := range containers {
		result = append(result, dfResource{
			Type:        "container",
			Name:        c.Name,
			Status:      c.Status,
			Persistent:  persistent[c.Name],
			Size:        c.DiskUsage,
			Reclaimable: reclaimable[c.Name],
		})
	}
	return result
}

// dfImageResources turns coi images into resources; coi clean removes none.
func dfImageResources(images []image.ImageInfo) []dfResource {
	result := make([]dfResource, 0, len(images))
	for _, img := range images {
		size := img.Size
		result = append(result, dfResource{
			Type: "image",
			Name: strings.Join(img.Aliases, ","),
			Size: &size,
		})
	}
	return result
}

// dfSessionResources lists the saved sessions coi clean --sessions removes:
// every directory in sessionsDir. A session whose size cannot be read is
// unknown.
func dfSessionResources(sessionsDir string) ([]dfResource, error) {
	entries, err := os.ReadDir(sessionsDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read sessions directory: %w", err)
	}
	result := []dfResource{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var size *int64
		if n, err := dirSize(filepath.Join(sessionsDir, entry.Name())); err == nil {
			size = &n
		}
		result = append(result, dfResource{
			Type:        "session",
			Name:        entry.Name(),
			Size:        size,
			Reclaimable: true,
		})
	}
	return result, nil
}

// dirSize sums the sizes of the regular files under dir, without following
// symlinks.
func dirSize(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// summarizeDf totals resources of one type.
func summarizeDf(typ, reclaimCommand string, resources []dfResource) dfSummary {
	s := dfSummary{Type: typ, Count: len(resources), ReclaimCommand: reclaimCommand}
	for _, r := range resources {
		if r.Size == nil {
			s.Unknown++
		} else {
			s.Size += *r.Size
		}
		if !r.Reclaimable {
			continue
		}
		s.ReclaimableCount++
		if r.Size == nil {
			s.ReclaimableUnknown++
		} else {
			s.ReclaimableSize += *r.Size
		}
	}
	return s
}

// formatDfSize renders a total of known bytes and the number of resources of
// unknown size: "unknown" when no size is known, else the bytes with
// "(+N unknown)".
func formatDfSize(known int64, count, unknown int) string {
	if count > 0 && unknown == count {
		return "unknown"
	}
	s := formatSize(fmt.Sprintf("%d", known))
	if unknown > 0 {
		s += fmt.Sprintf(" (+%d unknown)", unknown)
	}
	return s
}

// outputDfText prints the summary table and, with --verbose, one row per
// resource.
func outputDfText(summaries []dfSummary, groups [][]dfResource) {
	tbl := NewTable("TYPE", "COUNT", "SIZE", "RECLAIMABLE", "RECLAIM WITH")
	for _, s := range summaries {
		reclaimWith := s.ReclaimCommand
		if s.ReclaimableCount == 0 {
			reclaimWith = "-"
		}
		tbl.AddRow(
			strings.ToUpper(s.Type[:1])+s.Type[1:],
			fmt.Sprintf("%d", s.Count),
			formatDfSize(s.Size, s.Count, s.Unknown),
			formatDfSize(s.ReclaimableSize, s.ReclaimableCount, s.ReclaimableUnknown),
			reclaimWith,
		)
	}
	tbl.Render()

	if !dfVerbose {
		return
	}
	fmt.Println()
	tbl = NewTable("TYPE", "NAME", "STATUS", "SIZE", "RECLAIMABLE")
	for _, group := range groups {
		for _, r := range group {
			status := r.Status
			if r.Persistent {
				status += " (persistent)"
			}
			if status == "" {
				status = "-"
			}
			size := "unknown"
			if r.Size != nil {
				size = formatSize(fmt.Sprintf("%d", *r.Size))
			}
			reclaimable := "no"
			if r.Reclaimable {
				reclaimable = "yes"
			}
			tbl.AddRow(r.Type, r.Name, status, size, reclaimable)
		}
	}
	tbl.Render()
}

// outputDfJSON prints the summaries and, with --verbose, the resources.
func outputDfJSON(summaries []dfSummary, groups [][]dfResource) error {
	output := map[string]interface{}{"summary": summaries}
	if dfVerbose {
		resources := []dfResource{}
		for _, group := range groups {
			resources = append(resources, group...)
		}
		output["resources"] = resources
	}
	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Println(string(jsonData))
	return nil
}
