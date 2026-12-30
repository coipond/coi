package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var trustListFlag bool

var trustCmd = &cobra.Command{
	Use:   "trust",
	Short: "Approve the mounts, sockets and allowed_domains declared by a project .coi/config.toml",
	Long: `Approve the out-of-workspace host mounts, forwarded sockets, credential and
port entries, and the network allowed_domains declared by the workspace's
(untrusted) .coi/config.toml or a profile under its .coi/profiles.

A project .coi/config.toml is untrusted — it can be supplied by a cloned repo.
Mounts it declares whose host path resolves outside the workspace are ignored at
launch until you approve them here, because a writable mount of a host path (e.g.
your home directory) is a host code-execution vector. In-workspace mounts and
mounts from your trusted ~/.coi/config.toml or $COI_CONFIG are never gated.

A [[credentials]] entry of a project — a catalog bundle or an ad-hoc
host/container pair — is copied into the container only once you approve it here.
coi prints each bundle's host files before it saves the approval. Adding a
bundle, or changing its name, needs approval again.

The approval is pinned to a fingerprint of the approved mounts. If those mounts
later change (host path, container path, or read-only flag), approval is required
again. Changing unrelated settings (base image, network mode, ...) does not.

allowed_domains from a project is not applied until you approve it here. An
approved list is ADDED to your own allowed_domains (it never replaces them), and
only in allowlist mode. coi prints every entry before it saves the approval and
marks the literal ones that are an address of this host or in a private or
link-local range (those open a port on your host or your LAN), and any range
wider than a /16, with its number of addresses. A hostname is not
marked, because where it points is not known from its text. The approval is
pinned to the entries: adding, removing or changing one needs approval again;
reordering does not. ` + "`coi untrust`" + ` revokes it. A project list is dropped,
and not shown here, when a trusted source read after the project config sets
allowed_domains itself: the file $COI_CONFIG points at, or a profile of yours
(such as hardened) with its own allowed_domains.

For CI/automation, set ` + session.TrustEnvVar + `=1 to bypass the gate; it also
approves every project's allowed_domains, without showing them. A config
referenced via $COI_CONFIG is trusted, so don't point $COI_CONFIG at an
untrusted repo's own .coi/config.toml.`,
	Args: usageArgs(cobra.NoArgs),
	RunE: app.runTrust,
}

var untrustCmd = &cobra.Command{
	Use:   "untrust",
	Short: "Revoke a trust approval previously granted with 'coi trust'",
	Args:  usageArgs(cobra.NoArgs),
	RunE:  app.runUntrust,
}

func init() {
	trustCmd.Flags().BoolVar(&trustListFlag, "list", false, "List trusted project configs and their fingerprints")
}

func (a *App) runTrust(_ *cobra.Command, _ []string) error {
	if trustListFlag {
		return listTrusted()
	}

	absWorkspace, err := filepath.Abs(a.workspace)
	if err != nil {
		return fmt.Errorf("invalid workspace path: %w", err)
	}
	if err := a.overlayWorkspaceConfig(absWorkspace); err != nil {
		return err
	}

	mc, err := ParseMountConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid mount configuration: %w", err)
	}
	sc, err := ParseSocketConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid socket configuration: %w", err)
	}
	cc, err := ParseCredentialConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid credential configuration: %w", err)
	}
	pc := ParsePortConfig(a.cfg)

	// Show every allowed_domains entry before anything is saved, and refuse a
	// list the allowlist cannot take.
	pending := a.cfg.Network.PendingDomains
	if err := showPendingDomains(os.Stderr, pending); err != nil {
		return err
	}

	// Show every gated credential bundle and its files before the approval is
	// saved, so the user sees which host files `coi trust` is copying.
	showCredentialBundles(os.Stderr, cc.Entries)

	sources, err := session.TrustSources(mc, sc, cc, pc, absWorkspace)
	if err != nil {
		return fmt.Errorf("failed to record trust: %w", err)
	}
	domainSources, err := session.TrustDomains(pending)
	if err != nil {
		return fmt.Errorf("failed to record trust: %w", err)
	}
	if len(sources) == 0 && len(domainSources) == 0 {
		fmt.Fprintln(os.Stderr,
			"Nothing to trust: no project-config mounts resolve outside the workspace, no sockets "+
				"are forwarded, no credential or port entries are configured, and no "+
				"project allowed_domains is declared.")
		return nil
	}
	for _, s := range sources {
		fmt.Fprintf(os.Stderr, "Trusted out-of-workspace mounts, forwarded sockets, credential entries, and published ports from %s\n", s)
	}
	for _, s := range domainSources {
		fmt.Fprintf(os.Stderr, "Trusted allowed_domains from %s\n", s)
	}
	return nil
}

// showPendingDomains prints every pending allowed_domains entry, %q-quoted
// (a repo controls the text, so no raw escape sequence reaches the terminal),
// marking the literal ones that open this host or a private range. It returns
// an error, with nothing to save, for a list the allowlist rejects.
func showPendingDomains(w io.Writer, pending []config.PendingDomains) error {
	if err := session.CheckPendingDomains(pending); err != nil {
		return fmt.Errorf("allowed_domains not trusted: %w", err)
	}
	hostnames := false
	for _, p := range pending {
		notes, err := network.DescribeAllowedEntries(p.Domains)
		if err != nil {
			return fmt.Errorf("allowed_domains not trusted: %w", err)
		}
		fmt.Fprintf(w, "allowed_domains from %q, added to yours once approved:\n", p.Source)
		for _, n := range notes {
			var marks []string
			if n.HostAddress {
				marks = append(marks, "an address of this host")
			}
			if n.Private {
				marks = append(marks, "private range")
			}
			if n.LinkLocal {
				marks = append(marks, "link-local range")
			}
			if n.WideAddresses > 0 {
				marks = append(marks, fmt.Sprintf("wide range, %s addresses", groupDigits(n.WideAddresses)))
			}
			hostnames = hostnames || n.Hostname
			if len(marks) > 0 {
				fmt.Fprintf(w, "  %q  <- %s\n", n.Entry, strings.Join(marks, ", "))
			} else {
				fmt.Fprintf(w, "  %q\n", n.Entry)
			}
		}
	}
	if hostnames {
		fmt.Fprintln(w, "Hostnames are not marked: where a name points is not known from its text.")
	}
	return nil
}

// showCredentialBundles prints each credential bundle an untrusted project
// config declares, grouped by source and bundle in config order, with the host
// files it copies into the container once approved. Trusted-scope and ad-hoc
// entries print nothing: only a project's bundles are gated and shown here.
// Paths are %q-quoted because a repo controls the source path.
func showCredentialBundles(w io.Writer, entries []session.CredentialEntry) {
	type bundleGroup struct {
		src    string
		bundle string
		paths  []string
	}
	var groups []*bundleGroup
	index := map[[2]string]*bundleGroup{}
	for _, e := range entries {
		if !e.Untrusted || e.BundleName == "" {
			continue
		}
		key := [2]string{e.SourcePath, e.BundleName}
		g, ok := index[key]
		if !ok {
			g = &bundleGroup{src: e.SourcePath, bundle: e.BundleName}
			index[key] = g
			groups = append(groups, g)
		}
		g.paths = append(g.paths, e.HostPath)
	}
	for _, g := range groups {
		fmt.Fprintf(w, "credential bundle %q from %q, copied into the container once approved:\n", g.bundle, g.src)
		for _, p := range g.paths {
			fmt.Fprintf(w, "  %q\n", p)
		}
	}
}

func listTrusted() error {
	store, err := session.ListTrusted()
	if err != nil {
		return err
	}
	domains, err := session.ListTrustedDomains()
	if err != nil {
		return err
	}
	if len(store) == 0 && len(domains) == 0 {
		fmt.Fprintln(os.Stderr, "No trusted project configs.")
		return nil
	}
	printTrusted(store, "")
	printTrusted(domains, "  (allowed_domains)")
	return nil
}

// printTrusted prints a trust table, one "fingerprint  path" line per source.
func printTrusted(table map[string]string, suffix string) {
	paths := make([]string, 0, len(table))
	for p := range table {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fp := table[p]
		if len(fp) > 12 {
			fp = fp[:12]
		}
		fmt.Printf("%s  %s%s\n", fp, p, suffix)
	}
}

func (a *App) runUntrust(_ *cobra.Command, _ []string) error {
	absWorkspace, err := filepath.Abs(a.workspace)
	if err != nil {
		return fmt.Errorf("invalid workspace path: %w", err)
	}
	if err := a.overlayWorkspaceConfig(absWorkspace); err != nil {
		return err
	}
	mc, err := ParseMountConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid mount configuration: %w", err)
	}
	sc, err := ParseSocketConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid socket configuration: %w", err)
	}
	cc, err := ParseCredentialConfig(a.cfg)
	if err != nil {
		return fmt.Errorf("invalid credential configuration: %w", err)
	}

	// Revoke by the exact stored keys (the loaded SourcePaths), plus the
	// conventional project-config path as a fallback for the case where the
	// config no longer declares the previously-trusted mounts, sockets, or
	// credential entries.
	pc := ParsePortConfig(a.cfg)
	sources := session.UntrustedSourcePaths(mc, sc, cc, pc)
	for _, p := range a.cfg.Network.PendingDomains {
		if !slices.Contains(sources, p.Source) {
			sources = append(sources, p.Source)
		}
	}
	conventional := filepath.Join(absWorkspace, ".coi", "config.toml")
	if abs, e := filepath.Abs(conventional); e == nil {
		conventional = abs
	}
	if !slices.Contains(sources, conventional) {
		sources = append(sources, conventional)
	}

	n, err := session.UntrustSources(sources)
	if err != nil {
		return fmt.Errorf("failed to update trust store: %w", err)
	}
	if n == 0 {
		fmt.Fprintln(os.Stderr, "No trust entries found for this workspace.")
		return nil
	}
	fmt.Fprintf(os.Stderr, "Revoked %d trust entr%s for this workspace.\n", n, plural(n))
	return nil
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// groupDigits writes n with a comma between thousands.
func groupDigits(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
