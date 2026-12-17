// Package image builds, versions and cleans up the Incus images coi launches
// containers from.
package image

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
	"github.com/coipond/coi/internal/network"
)

// Default image names: the upstream base image, the alias of the built coi
// image, and the name of the temporary build container.
const (
	BaseImage      = "ubuntu:26.04"
	CoiAlias       = "coi-default"
	BuildContainer = "coi-build"
)

// BuildOptions contains options for building an image
type BuildOptions struct {
	ImageType   string // "coi" or "custom"
	AliasName   string
	Description string
	BaseImage   string
	Force       bool
	BuildScript string   // For custom images
	Compression string   // Compression algorithm (e.g., "none", "gzip", "xz")
	StoragePool string   // Storage pool for the build container ("" = Incus default)
	Agents      []string // AI agents to install (empty = default set; opt-in agents like codex excluded, #698); passed as COI_AGENTS (#454)
	CloudInit   bool     // Keep cloud-init enabled in the image (default: disabled); passed as COI_CLOUD_INIT=1
	// Instance is the kind of image to build ([container] backend). Required:
	// NewBuilder maps AliasName into the kind's alias namespace, and a VM
	// build runs build.sh with COI_INSTANCE_TYPE=vm.
	Instance instance.Type
	Logger   func(string)
}

// BuildResult contains the result of an image build
type BuildResult struct {
	Success      bool
	Skipped      bool
	VersionAlias string
	Fingerprint  string
	Error        error
}

// Builder handles Incus image building
type Builder struct {
	opts               BuildOptions
	mgr                *container.Manager
	iptablesBridgeName string
}

// NewBuilder creates a new Builder instance
func NewBuilder(opts BuildOptions) *Builder {
	if opts.Logger == nil {
		opts.Logger = func(msg string) {
			fmt.Fprintf(os.Stderr, "[build] %s\n", msg)
		}
	}

	mgr := container.NewManager(BuildContainer)
	if opts.Instance != nil {
		opts.AliasName = opts.Instance.ImageAlias(opts.AliasName)
	}
	mgr.Instance = opts.Instance
	return &Builder{opts: opts, mgr: mgr}
}

// Alias is the alias the built image is stored under: the configured alias
// in the instance kind's namespace.
func (b *Builder) Alias() string { return b.opts.AliasName }

// kind is the build's instance kind; a Builder with no instance type (only
// unit tests build one: Build refuses it) reports the container kind.
func (b *Builder) kind() instance.Kind {
	if b.isVM() {
		return instance.KindVM
	}
	return instance.KindContainer
}

// isVM reports whether this build produces a VM image.
func (b *Builder) isVM() bool {
	return b.opts.Instance != nil && b.opts.Instance.Kind() == instance.KindVM
}

// checkInstanceSupport refuses a build the instance kind cannot do, before any
// Incus call.
func (b *Builder) checkInstanceSupport() error {
	if b.opts.Instance == nil {
		return fmt.Errorf("image build has no instance type ([container] backend)")
	}
	if !b.isVM() {
		return nil
	}
	if b.opts.ImageType != "coi" {
		return fmt.Errorf("image type %q is not supported with [container] backend = \"vm\": only the coi image is built as a VM image", b.opts.ImageType)
	}
	if !strings.HasPrefix(b.opts.BaseImage, "ubuntu:") {
		return fmt.Errorf("[container.build] base %q is not supported with [container] backend = \"vm\": only ubuntu:<version> has a VM image", b.opts.BaseImage)
	}
	return nil
}

// Build executes the image build process
func (b *Builder) Build() *BuildResult {
	result := &BuildResult{}

	if err := b.checkInstanceSupport(); err != nil {
		result.Error = err
		return result
	}

	// Check if image already exists
	if !b.opts.Force {
		exists, err := container.ImageExists(b.opts.AliasName)
		if err != nil {
			result.Error = fmt.Errorf("failed to check image: %w", err)
			return result
		}
		if exists {
			if b.opts.Instance != nil {
				if err := container.CheckImageKind(b.opts.AliasName, b.opts.Instance); err != nil {
					result.Error = err
					return result
				}
			}
			b.opts.Logger(fmt.Sprintf("Image '%s' already exists. Use --force to rebuild.", b.opts.AliasName))
			result.Skipped = true
			return result
		}
	}

	// Generate version alias
	result.VersionAlias = fmt.Sprintf("%s-%s", b.opts.AliasName, time.Now().Format("20060102-150405"))
	b.opts.Logger(fmt.Sprintf("Building Incus image '%s'...", result.VersionAlias))

	// Execute build steps
	if err := b.launchBuildContainer(); err != nil {
		result.Error = err
		b.cleanup()
		return result
	}

	// Canonical Ubuntu cloud images rely on cloud-init to configure networking,
	// which does not run reliably inside Incus containers. If no IPv4 appears
	// within 10 seconds, inject a static netplan DHCP config and apply it so
	// the build can proceed.
	if !b.isVM() {
		b.ensureContainerNetworking()
	}

	if err := b.waitForNetwork(); err != nil {
		result.Error = err
		b.cleanup()
		return result
	}

	// Run build steps (implemented by specific image types)
	if err := b.runBuildSteps(); err != nil {
		result.Error = err
		b.cleanup()
		return result
	}

	// Create image
	fingerprint, carriesHosts, err := b.createImage(result.VersionAlias)
	if err != nil {
		result.Error = err
		b.cleanup()
		return result
	}
	result.Fingerprint = fingerprint

	// Cleanup build container
	b.cleanup()

	// Update alias
	if err := b.updateAlias(result.VersionAlias, b.opts.AliasName); err != nil {
		result.Error = err
		return result
	}

	if err := b.deleteLaunchAliasMark(carriesHosts); err != nil {
		result.Error = fmt.Errorf("failed to record user-hosts state: %w", err)
		return result
	}

	b.opts.Logger(fmt.Sprintf("Image '%s' built successfully! (version: %s)", b.opts.AliasName, result.VersionAlias))
	result.Success = true
	return result
}

// launchBuildContainer launches the build container from base image
func (b *Builder) launchBuildContainer() error {
	b.opts.Logger(fmt.Sprintf("Launching build container from %s...", b.opts.BaseImage))

	// For ubuntu: references, download the image directly from Canonical's CDN and
	// import it as a local alias. Incus's simplestreams client is incompatible with
	// cloud-images.ubuntu.com so the remote approach cannot be used.
	baseImage := b.opts.BaseImage
	if strings.HasPrefix(baseImage, "ubuntu:") {
		version := strings.TrimPrefix(baseImage, "ubuntu:")
		ensure := EnsureLocalUbuntuImage
		if b.isVM() {
			ensure = EnsureLocalUbuntuVMImage
		}
		localAlias, err := ensure(version, b.opts.Logger)
		if err != nil {
			return fmt.Errorf("failed to obtain Ubuntu base image: %w", err)
		}
		baseImage = localAlias
	}

	// Ensure iptables FORWARD ACCEPT rules for the Incus bridge before starting
	// the container. Without these, DHCP replies are dropped when the FORWARD
	// chain policy is DROP (e.g. when Docker is running), so the container would
	// never receive an IP and GetContainerIP would block for 30s and then fail.
	if changed, bridgeName, zoneErr := network.EnsureBridgeInTrustedZone(); zoneErr != nil {
		b.opts.Logger(fmt.Sprintf("Warning: could not ensure bridge forwarding rules: %v", zoneErr))
	} else if changed {
		b.opts.Logger(fmt.Sprintf("Added iptables FORWARD rules for %s (was missing — containers could not get IPs)", bridgeName))
	}

	if err := b.mgr.Launch(baseImage, false, b.opts.StoragePool); err != nil {
		return fmt.Errorf("failed to launch build container: %w", err)
	}

	// Wait for container to start
	time.Sleep(3 * time.Second)

	if b.isVM() {
		// exec and file push need the incus-agent, which comes up some time
		// after the VM boots.
		if err := b.waitForAgent(); err != nil {
			return err
		}
	}

	// Setup open mode nft rules for build container
	// This is needed when FORWARD chain policy is DROP (common with Docker)
	if network.NftAvailable() {
		containerIP, err := b.buildInstanceIP()
		if err != nil {
			b.opts.Logger(fmt.Sprintf("Warning: could not get container IP for nft rules: %v", err))
		} else {
			if err := network.EnsureOpenModeRules(containerIP); err != nil {
				b.opts.Logger(fmt.Sprintf("Warning: could not add nft rules: %v", err))
			} else {
				b.opts.Logger(fmt.Sprintf("nft rules added for build container (%s)", containerIP))
			}
		}
	} else if network.NeedsIptablesFallback() {
		bridgeName, err := network.GetIncusBridgeName()
		if err != nil {
			b.opts.Logger(fmt.Sprintf("Warning: could not get bridge name for iptables fallback: %v", err))
		} else {
			if err := network.EnsureIptablesBridgeRules(bridgeName); err != nil {
				b.opts.Logger(fmt.Sprintf("Warning: could not add iptables bridge rules: %v", err))
			} else {
				b.iptablesBridgeName = bridgeName
				b.opts.Logger(fmt.Sprintf("iptables fallback: added FORWARD ACCEPT rules for bridge %s", bridgeName))
			}
		}
	}

	return nil
}

// ensureContainerNetworking injects a static netplan DHCP config when the
// container has no IPv4 address after 10 seconds. Canonical Ubuntu cloud images
// depend on cloud-init to write /etc/netplan/50-cloud-init.yaml, but cloud-init
// does not run reliably inside Incus containers. The injection uses incus exec
// (which works over the Incus API without network) and netplan apply.
func (b *Builder) ensureContainerNetworking() {
	for i := 0; i < 10; i++ {
		out, _ := b.mgr.ExecCommand("ip -4 addr show eth0 2>/dev/null", container.ExecCommandOptions{Capture: true})
		if strings.Contains(out, "inet ") {
			return // IPv4 is already up
		}
		time.Sleep(1 * time.Second)
	}

	b.opts.Logger("No IPv4 after 10s — injecting netplan DHCP config for cloud image...")

	// Write a static DHCP config and disable cloud-init from overwriting it.
	// Use a series of echo commands to avoid shell quoting issues with multi-line content.
	script := strings.Join([]string{
		"mkdir -p /etc/netplan /etc/cloud/cloud.cfg.d",
		"{ echo 'network:'; echo '  version: 2'; echo '  ethernets:'; echo '    eth0:'; echo '      dhcp4: true'; echo '      dhcp6: false'; } > /etc/netplan/01-coi-dhcp.yaml",
		"echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg",
		"netplan apply 2>/dev/null || true",
	}, " && ")

	if _, err := b.mgr.ExecCommand(script, container.ExecCommandOptions{Capture: true}); err != nil {
		b.opts.Logger(fmt.Sprintf("Warning: could not inject netplan config: %v", err))
	}
}

// waitForNetwork waits for network connectivity in container
func (b *Builder) waitForNetwork() error {
	b.opts.Logger("Waiting for network...")

	dnsFixed := false
	maxAttempts := 180 // 3 minutes - increased for slower CI environments
	for i := 0; i < maxAttempts; i++ {
		// Try TCP connection (works even when ICMP/ping is blocked in CI)
		// Using /dev/tcp bash feature to test HTTP connectivity without curl
		_, err := b.mgr.ExecCommand("timeout 3 bash -c 'exec 3<>/dev/tcp/archive.ubuntu.com/80 && echo connected >&3' 2>/dev/null", container.ExecCommandOptions{
			Capture: true,
		})
		if err == nil {
			b.opts.Logger(fmt.Sprintf("Network ready (HTTP) after %d seconds", i+1))
			if dnsFixed {
				b.logDNSFixWarning()
			}
			return nil
		}

		// Fallback to ping (works in most environments but not GitHub Actions)
		_, pingErr := b.mgr.ExecCommand("ping -c 1 -W 2 archive.ubuntu.com", container.ExecCommandOptions{
			Capture: true,
		})
		if pingErr == nil {
			b.opts.Logger(fmt.Sprintf("Network ready (ICMP) after %d seconds", i+1))
			if dnsFixed {
				b.logDNSFixWarning()
			}
			return nil
		}

		// After 5 seconds, check if this is a DNS issue and auto-fix
		// We check early to avoid unnecessary waiting when DNS is clearly broken
		if i == 5 && !dnsFixed {
			if b.tryFixDNS() {
				dnsFixed = true
				// Give the new DNS config a moment to take effect
				time.Sleep(2 * time.Second)
				continue
			}
		}

		// Log progress every 30 seconds with diagnostic info
		if i > 0 && i%30 == 0 {
			b.opts.Logger(fmt.Sprintf("Still waiting for network... (%d/%d seconds)", i, maxAttempts))

			// Get IP address info for debugging
			ipOutput, _ := b.mgr.ExecCommand("ip addr show eth0 | grep inet || ip addr show", container.ExecCommandOptions{
				Capture: true,
			})
			b.opts.Logger(fmt.Sprintf("Container IP info: %s", ipOutput))

			// Check if DNS resolution works
			dnsOutput, _ := b.mgr.ExecCommand("cat /etc/resolv.conf", container.ExecCommandOptions{
				Capture: true,
			})
			b.opts.Logger(fmt.Sprintf("DNS config: %s", dnsOutput))

			// Check for Docker FORWARD DROP scenario
			if network.NeedsIptablesFallback() {
				bridgeName, err := network.GetIncusBridgeName()
				if err == nil && !network.IptablesBridgeRulesExist(bridgeName) {
					b.opts.Logger("Hint: Docker has set iptables FORWARD policy to DROP and iptables bridge rules are missing.")
					b.opts.Logger("      iptables bridge rules are missing. This is likely causing the network timeout.")
					b.opts.Logger(fmt.Sprintf("      Manual fix: sudo iptables -I FORWARD -i %s -j ACCEPT && sudo iptables -I FORWARD -o %s -j ACCEPT", bridgeName, bridgeName))
				}
			}
		}

		time.Sleep(1 * time.Second)
	}

	// Final diagnostic before failing
	b.opts.Logger("Network timeout - gathering diagnostic info...")
	ipOutput, _ := b.mgr.ExecCommand("ip addr show", container.ExecCommandOptions{Capture: true})
	b.opts.Logger(fmt.Sprintf("Final IP addresses:\n%s", ipOutput))

	routeOutput, _ := b.mgr.ExecCommand("ip route show", container.ExecCommandOptions{Capture: true})
	b.opts.Logger(fmt.Sprintf("Final routes:\n%s", routeOutput))

	return fmt.Errorf("network timeout after %d seconds", maxAttempts)
}

// tryFixDNS attempts to automatically fix DNS misconfiguration
// Returns true if a fix was applied
func (b *Builder) tryFixDNS() bool {
	// Test if we can reach an IP directly (Google DNS on port 53)
	_, ipErr := b.mgr.ExecCommand("timeout 3 bash -c 'exec 3<>/dev/tcp/8.8.8.8/53' 2>/dev/null", container.ExecCommandOptions{
		Capture: true,
	})

	if ipErr != nil {
		// Can't reach external IPs - this is a general network issue, not DNS-specific
		return false
	}

	// We can reach IPs but not hostnames - this is a DNS issue
	// Check for common DNS misconfigurations:
	// - 127.0.0.53: systemd-resolved stub resolver (doesn't work in container)
	// - 127.0.0.1: localhost DNS (doesn't work in container)
	// - 127.0.x.x: any localhost address (doesn't work in container)
	// - Empty or missing nameserver entries
	resolvConf, _ := b.mgr.ExecCommand("cat /etc/resolv.conf 2>/dev/null", container.ExecCommandOptions{Capture: true})

	hasStubResolver := strings.Contains(resolvConf, "127.0.0.53")
	hasLocalhostDNS := strings.Contains(resolvConf, "nameserver 127.0.0.1") ||
		strings.Contains(resolvConf, "nameserver 127.0.1.") ||
		strings.Contains(resolvConf, "nameserver 127.1.")
	hasEmptyDNS := strings.TrimSpace(resolvConf) == "" || !strings.Contains(resolvConf, "nameserver")

	if hasStubResolver || hasLocalhostDNS || hasEmptyDNS {
		reason := "unknown"
		if hasStubResolver {
			reason = "systemd-resolved stub at 127.0.0.53"
		} else if hasLocalhostDNS {
			reason = "localhost DNS (127.0.0.x) - unreachable from container"
		} else if hasEmptyDNS {
			reason = "no nameserver configured"
		}
		b.opts.Logger(fmt.Sprintf("Detected DNS misconfiguration (%s), applying automatic fix...", reason))

		// Inject working DNS servers
		// First, remove resolv.conf if it's a symlink (common with systemd-resolved)
		_, _ = b.mgr.ExecCommand("rm -f /etc/resolv.conf 2>/dev/null", container.ExecCommandOptions{Capture: true})

		// Write a working resolv.conf with public DNS servers
		_, err := b.mgr.ExecCommand(`cat > /etc/resolv.conf << 'EOF'
# Auto-configured by coi build due to DNS misconfiguration
nameserver 8.8.8.8
nameserver 8.8.4.4
nameserver 1.1.1.1
EOF`, container.ExecCommandOptions{Capture: true})
		if err != nil {
			b.opts.Logger(fmt.Sprintf("Failed to fix DNS: %v", err))
			return false
		}

		b.opts.Logger("DNS configuration fixed (using 8.8.8.8, 8.8.4.4, 1.1.1.1)")
		return true
	}

	return false
}

// logDNSFixWarning logs a warning about the DNS misconfiguration and how to permanently fix it
func (b *Builder) logDNSFixWarning() {
	b.opts.Logger("")
	b.opts.Logger("WARNING: DNS misconfiguration detected (localhost DNS or systemd-resolved stub).")
	b.opts.Logger("Auto-fixed for this build. The resulting image uses static DNS (8.8.8.8, 8.8.4.4, 1.1.1.1).")
	b.opts.Logger("To fix your Incus network for other containers, run:")
	b.opts.Logger("  incus network set incusbr0 dns.mode managed")
	b.opts.Logger("")
}

// runBuildSteps executes the build steps based on image type
func (b *Builder) runBuildSteps() error {
	switch b.opts.ImageType {
	case "coi":
		return b.buildCoi()
	case "custom":
		return b.buildCustom()
	default:
		return fmt.Errorf("unknown image type: %s", b.opts.ImageType)
	}
}

// buildCoi implements coi image build steps using the build script.
//
// The default coi image is built from the EMBEDDED build script (compiled into
// the binary) by default — NOT from profiles/default/build.sh on disk, which
// lives in the agent-writable workspace when Coi is run against its own source
// tree. Preferring the embedded copy means a tampered on-disk build.sh cannot
// poison the coi-default image that every future container uses. Opt back into
// the on-disk copy with COI_BUILD_SCRIPT_FROM_DISK=1 (e.g. iterating on build.sh
// without recompiling the binary). The Makefile/CI re-embed build.sh on every
// build, so normal dev/CI builds still run the latest script with no change.
func (b *Builder) buildCoi() error {
	if os.Getenv("COI_BUILD_SCRIPT_FROM_DISK") == "1" {
		b.opts.Logger("Using on-disk build script (COI_BUILD_SCRIPT_FROM_DISK=1)")
		return b.runBuildScript("profiles/default/build.sh")
	}
	if len(embeddedCoiBuildScript) == 0 {
		// No embedded script compiled in — fall back to the on-disk resolver so
		// builds without the embedded asset still work.
		return b.runBuildScript("profiles/default/build.sh")
	}

	tmp, err := os.CreateTemp("", "coi-build-*.sh")
	if err != nil {
		return fmt.Errorf("failed to create temp build script: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(embeddedCoiBuildScript); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to write embedded build script: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to write embedded build script: %w", err)
	}

	b.opts.Logger("Using embedded build script (tamper-proof; set COI_BUILD_SCRIPT_FROM_DISK=1 to override)")
	return b.runBuildScriptResolved(tmp.Name())
}

// resolveAsset locates an asset file on disk or falls back to embedded content.
// It tries the disk path first (CWD-relative, then executable-relative), and
// falls back to writing embedded content to a temp file if the disk file is not found.
// Returns the resolved path, a cleanup function, and any error.
func (b *Builder) resolveAsset(diskPath string, embedded []byte) (string, func(), error) {
	noop := func() {}

	// Try CWD-relative path
	if _, err := os.Stat(diskPath); err == nil {
		return diskPath, noop, nil
	}

	// Try relative to executable
	execPath, _ := os.Executable()
	if execPath != "" {
		altPath := filepath.Join(filepath.Dir(execPath), "..", diskPath)
		if _, err := os.Stat(altPath); err == nil {
			return altPath, noop, nil
		}
	}

	// Fall back to embedded content
	if len(embedded) == 0 {
		return "", noop, fmt.Errorf("asset not found: %s (no embedded fallback)", diskPath)
	}

	tmp, err := os.CreateTemp("", "coi-asset-*")
	if err != nil {
		return "", noop, fmt.Errorf("failed to create temp file: %w", err)
	}

	if _, err := tmp.Write(embedded); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", noop, fmt.Errorf("failed to write embedded asset: %w", err)
	}
	tmp.Close()

	cleanup := func() { os.Remove(tmp.Name()) }
	return tmp.Name(), cleanup, nil
}

// runBuildScript resolves a build script (disk-first, embedded fallback) and runs it.
func (b *Builder) runBuildScript(scriptPath string) error {
	// Resolve build script (disk or embedded fallback)
	resolvedScript, cleanupScript, err := b.resolveAsset(scriptPath, embeddedCoiBuildScript)
	if err != nil {
		return fmt.Errorf("build script not found: %w", err)
	}
	defer cleanupScript()
	return b.runBuildScriptResolved(resolvedScript)
}

// runBuildScriptResolved pushes an already-resolved build script into the build
// container and executes it (the caller owns the script's lifecycle).
func (b *Builder) runBuildScriptResolved(resolvedScript string) error {
	b.opts.Logger(fmt.Sprintf("Using build script: %s", resolvedScript))

	// Resolve dummy (disk or embedded fallback)
	dummyPath, cleanupDummy, err := b.resolveAsset("testdata/dummy/dummy", embeddedDummy)
	if err != nil {
		return fmt.Errorf("dummy not found: %w", err)
	}
	defer cleanupDummy()

	b.opts.Logger("Pushing dummy to container...")
	if err := b.pushBuildAsset(dummyPath, "/tmp/dummy"); err != nil {
		return fmt.Errorf("failed to push dummy: %w", err)
	}

	// Push build script to container
	b.opts.Logger("Pushing build script to container...")
	if err := b.pushBuildAsset(resolvedScript, "/tmp/build.sh"); err != nil {
		return fmt.Errorf("failed to push build script: %w", err)
	}

	// Make executable
	if _, err := b.mgr.ExecCommand("chmod +x /tmp/build.sh", container.ExecCommandOptions{}); err != nil {
		return fmt.Errorf("failed to chmod build script: %w", err)
	}

	b.opts.Logger("Executing build script...")
	execOpts := b.buildScriptExecOpts()
	if _, err := b.mgr.ExecCommand("/tmp/build.sh", execOpts); err != nil {
		return fmt.Errorf("build script failed: %w", err)
	}

	b.opts.Logger("Build script completed successfully")
	return nil
}

// buildAssetMode is the mode for files pushed into the build container. Both
// build assets (the dummy and the build script) are shell scripts that are
// executed there.
const buildAssetMode = "0755"

// pushBuildAsset pushes a host file into the build container owned by
// root:root. A plain push keeps the SOURCE file's owner, i.e. the UID of the
// user running `coi build`. The build container is UID-isolated
// (security.idmap.isolated, 65536 IDs by default), so when that UID is outside
// the container's range - typical for FreeIPA/LDAP/AD users (e.g. 916200003) -
// the push fails with `chown ...: invalid argument` and the build aborts with
// "failed to push dummy". The build runs as root inside the container, so root
// ownership is what the assets need anyway.
func (b *Builder) pushBuildAsset(source, destination string) error {
	return b.mgr.PushFileWithOwner(source, destination, 0, 0, buildAssetMode)
}

// buildCustom runs a custom build script
func (b *Builder) buildCustom() error {
	if b.opts.BuildScript == "" {
		return fmt.Errorf("build script required for custom images")
	}

	b.opts.Logger("Running custom build script...")

	// Read script content from file
	scriptBytes, err := os.ReadFile(b.opts.BuildScript)
	if err != nil {
		return fmt.Errorf("failed to read build script: %w", err)
	}

	// Push dummy to /tmp (optional for custom builds, use embedded fallback)
	dummyPath, cleanupDummy, err := b.resolveAsset("testdata/dummy/dummy", embeddedDummy)
	if err == nil {
		defer cleanupDummy()
		b.opts.Logger("Pushing dummy to container...")
		if err := b.pushBuildAsset(dummyPath, "/tmp/dummy"); err != nil {
			return fmt.Errorf("failed to push dummy: %w", err)
		}
	}

	// Push script to container
	b.opts.Logger(fmt.Sprintf("Uploading build script from %s...", b.opts.BuildScript))
	if err := b.pushBuildAsset(b.opts.BuildScript, "/tmp/build.sh"); err != nil {
		return fmt.Errorf("failed to push build script: %w", err)
	}

	// Make executable
	if _, err := b.mgr.ExecCommand("chmod +x /tmp/build.sh", container.ExecCommandOptions{}); err != nil {
		return err
	}

	// Execute script as root
	b.opts.Logger(fmt.Sprintf("Executing build script (%d bytes)...", len(scriptBytes)))
	if _, err := b.mgr.ExecCommand("/tmp/build.sh", container.ExecCommandOptions{Capture: false}); err != nil {
		return fmt.Errorf("custom build script failed: %w", err)
	}

	b.opts.Logger("Custom build script completed successfully")
	return nil
}

// vmStopTimeout bounds the graceful shutdown of the build VM before it is
// imaged.
const vmStopTimeout = 120 * time.Second

// createImage publishes the container as an image. It also reports whether
// the built image may carry a user-hosts block, so Build can act on it after
// updateAlias (see deleteLaunchAliasMark).
func (b *Builder) createImage(versionAlias string) (string, bool, error) {
	// The built image carries the build container's managed /etc/hosts block
	// if it has one (a marked base leaves the build container unknown):
	// record the output alias so containers launched from the built image
	// are not recorded clean (see network.MarkImageWithHosts).
	marked, err := network.HasImageWithHosts(b.opts.BaseImage)
	if err != nil {
		return "", false, fmt.Errorf("failed to check base image user-hosts state: %w", err)
	}
	if !marked {
		if marked, err = network.UserHostsMayBePresent(BuildContainer); err != nil {
			return "", false, fmt.Errorf("failed to check build container user-hosts state: %w", err)
		}
	}
	// Record BEFORE the image exists: a mark that cannot be written must
	// stop the build before the publish, not leave an unrecorded image
	// behind (a stale mark only costs one later clear). updateAlias
	// re-points AliasName (the name containers launch from) at the
	// versioned image, so both aliases need the record.
	if marked {
		for _, alias := range []string{versionAlias, b.opts.AliasName} {
			if alias == "" {
				continue
			}
			if err := network.MarkImageWithHosts(alias); err != nil {
				return "", false, fmt.Errorf("failed to record user-hosts state: %w", err)
			}
		}
	}

	b.opts.Logger("Stopping container for imaging...")
	if b.isVM() {
		// A VM is stopped gracefully: a forced stop powers it off without
		// syncing, and dockerd's bbolt files (buildkit, started
		// during the build) landed in the image corrupt, so dockerd crashed on
		// every boot of a VM made from it. The wait is bounded so a guest that
		// never shuts down fails the build; there is no --force retry, that is
		// the corruption path.
		if err := container.IncusExec("stop", BuildContainer, "--timeout", fmt.Sprintf("%d", int(vmStopTimeout.Seconds()))); err != nil {
			return "", false, fmt.Errorf("VM %s did not shut down within %s (no forced stop: it would corrupt the image): %w", BuildContainer, vmStopTimeout, err)
		}
	} else if err := b.mgr.Stop(true); err != nil {
		// A container has no guest disk cache to lose.
		return "", false, fmt.Errorf("failed to stop container: %w", err)
	}

	b.opts.Logger(fmt.Sprintf("Creating image '%s'...", versionAlias))

	// Build publish arguments
	args := []string{"publish", BuildContainer, "--alias", versionAlias}

	// Add compression flag if specified
	if b.opts.Compression != "" {
		args = append(args, "--compression", b.opts.Compression)
	}

	args = append(args, fmt.Sprintf("description=%s", b.opts.Description))

	// Publish container as image. incus publish prints nothing while it packs
	// and compresses the rootfs, so report that it is still running.
	var output string
	err = withProgress(b.opts.Logger, publishProgressInterval, "Still creating image", func() error {
		var err error
		output, err = container.IncusOutputWithStderr(args...)
		return err
	})
	if err != nil {
		if output != "" {
			b.opts.Logger(fmt.Sprintf("incus publish output: %s", output))
		}
		return "", false, fmt.Errorf("failed to create image: %w", err)
	}

	// The publish created the versioned alias: remove an earlier mark on it
	// when the build is clean. Removing the launch alias's mark waits until
	// updateAlias has actually succeeded (see Build); until then the alias
	// still names the previous image, whose mark must survive.
	if !marked {
		if err := network.DeleteImageWithHosts(versionAlias); err != nil {
			return "", false, fmt.Errorf("failed to record user-hosts state: %w", err)
		}
	}

	// Get fingerprint
	fingerprint, err := getImageFingerprint(versionAlias)
	if err != nil {
		return "", false, err
	}

	return fingerprint, marked, nil
}

// publishProgressInterval is how often createImage reports a running publish.
const publishProgressInterval = 5 * time.Second

// withProgress runs fn and logs "<what>... (<elapsed>)" every interval until it
// returns.
func withProgress(logf func(string), interval time.Duration, what string, fn func() error) error {
	start := time.Now()
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				logf(fmt.Sprintf("%s... (%s)", what, time.Since(start).Round(time.Second)))
			}
		}
	}()
	err := fn()
	close(done)
	<-stopped
	return err
}

// cleanup removes the build container
func (b *Builder) cleanup() {
	b.opts.Logger("Cleaning up build container...")
	// Only stop if container is running (avoids spurious error messages)
	if running, _ := b.mgr.Running(); running {
		_ = b.mgr.Stop(true) // Best effort cleanup
	}
	_ = b.mgr.Delete(true) // Best effort cleanup

	// Clean up iptables bridge rules if we added them
	if b.iptablesBridgeName != "" {
		if err := network.RemoveIptablesBridgeRules(b.iptablesBridgeName); err != nil {
			b.opts.Logger(fmt.Sprintf("Warning: could not remove iptables bridge rules: %v", err))
		} else {
			b.opts.Logger(fmt.Sprintf("iptables fallback: removed FORWARD ACCEPT rules for bridge %s", b.iptablesBridgeName))
		}
	}
}

// deleteLaunchAliasMark removes an earlier mark on the launch alias after a
// clean build re-pointed it at the new image, so containers launched from the
// reused alias keep being recorded clean (see createImage). It runs only
// after updateAlias succeeded: until then the alias still names the previous
// image, whose mark must survive.
func (b *Builder) deleteLaunchAliasMark(carriesHosts bool) error {
	if carriesHosts {
		return nil
	}
	return network.DeleteImageWithHosts(b.opts.AliasName)
}

// updateAlias updates the main alias to point to the new image
func (b *Builder) updateAlias(versionAlias, mainAlias string) error {
	b.opts.Logger(fmt.Sprintf("Updating alias '%s' to point to new image...", mainAlias))

	fingerprint, err := getImageFingerprint(versionAlias)
	if err != nil {
		return err
	}

	// Delete old alias if it exists
	if exists, _ := container.ImageExists(mainAlias); exists {
		_ = container.IncusExec("image", "alias", "delete", mainAlias) // Best effort
	}

	// Create new alias
	if err := container.IncusExec("image", "alias", "create", mainAlias, fingerprint); err != nil {
		return fmt.Errorf("failed to create alias: %w", err)
	}

	return nil
}

// getImageFingerprint gets the fingerprint of an image by alias. It lists
// the images again rather than using container.ImageFingerprint's cache: the
// image was just published.
func getImageFingerprint(alias string) (string, error) {
	fingerprints, err := container.ImageFingerprints()
	if err != nil {
		return "", err
	}
	if fingerprint := fingerprints[alias]; fingerprint != "" {
		return fingerprint, nil
	}
	return "", fmt.Errorf("image not found: %s", alias)
}

// agentEnv returns the environment passed to build.sh to select which AI agents to
// install (#454). An empty selection returns nil, so the script keeps its default
// agent set (COI_AGENTS unset; opt-in agents like codex are excluded, #698).
func agentEnv(agents []string) map[string]string {
	if len(agents) == 0 {
		return nil
	}
	return map[string]string{"COI_AGENTS": strings.Join(agents, ",")}
}

// buildScriptEnv is agentEnv plus any host-provided build knobs forwarded into
// the build container. COI_APT_MIRROR lets the caller (CI) point the build's
// apt at a fast in-region mirror instead of the intermittently-slow default
// archive.ubuntu.com; unset means the build keeps the stock mirrors.
// COI_APT_MIRROR_TIMEOUT (seconds) caps how long that mirror may take before
// the build falls back to the stock archive. Kept
// separate from agentEnv so the forwarding is unit-testable.
func buildScriptEnv(agents []string, cloudInit bool, kind instance.Kind) map[string]string {
	env := agentEnv(agents)
	set := func(k, v string) {
		if env == nil {
			env = map[string]string{}
		}
		env[k] = v
	}
	if mirror := os.Getenv("COI_APT_MIRROR"); mirror != "" {
		set("COI_APT_MIRROR", mirror)
		if limit := os.Getenv("COI_APT_MIRROR_TIMEOUT"); limit != "" {
			set("COI_APT_MIRROR_TIMEOUT", limit)
		}
	}
	if cloudInit {
		set("COI_CLOUD_INIT", "1")
	}
	if kind == instance.KindVM {
		// build.sh builds the container image when this is unset.
		set("COI_INSTANCE_TYPE", string(kind))
	}
	return env
}

// buildScriptExecOpts builds the exec options used to run build.sh in the build
// container. It threads the agent selection through COI_AGENTS (#454); kept as a
// method so the wiring is unit-testable without launching a container.
func (b *Builder) buildScriptExecOpts() container.ExecCommandOptions {
	return container.ExecCommandOptions{Capture: false, Env: buildScriptEnv(b.opts.Agents, b.opts.CloudInit, b.kind())}
}

// vmAgentTimeout bounds how long a VM build waits for the incus-agent; a var
// so tests can shorten it.
var (
	vmAgentTimeout      = 3 * time.Minute
	vmAgentPollInterval = 2 * time.Second
)

// waitForAgent polls `incus exec <vm> -- true` until the incus-agent answers.
// A timeout is an error naming the agent: there is no other way to run the
// build in the VM.
func (b *Builder) waitForAgent() error {
	b.opts.Logger("Waiting for the incus-agent in the build VM...")
	deadline := time.Now().Add(vmAgentTimeout)
	var lastErr error
	for {
		_, err := b.mgr.ExecCommand("true", container.ExecCommandOptions{Capture: true})
		if err == nil {
			return nil
		}
		lastErr = err
		if !time.Now().Add(vmAgentPollInterval).Before(deadline) {
			return fmt.Errorf("incus-agent in VM %s not ready after %s: %w", b.mgr.ContainerName, vmAgentTimeout, lastErr)
		}
		time.Sleep(vmAgentPollInterval)
	}
}

// buildInstanceIP returns the build instance's IPv4 address. A container's is
// read from the instance state (its NIC is eth0); a VM's is the host-side lease
// of its NIC (the helper sessions use, matched by MAC, the guest only vetoing a
// stale one), validated as an IPv4 unicast address inside the bridge subnet
// before it reaches an nft rule. Nothing the guest prints is used.
func (b *Builder) buildInstanceIP() (string, error) {
	if !b.isVM() {
		return network.GetContainerIP(b.mgr.ContainerName)
	}
	ip, err := network.GetContainerIP(b.mgr.ContainerName)
	if err != nil {
		return "", err
	}
	if err := network.ValidateInstanceIPv4(b.mgr.ContainerName, ip); err != nil {
		return "", fmt.Errorf("build VM %s: %w", b.mgr.ContainerName, err)
	}
	return ip, nil
}
