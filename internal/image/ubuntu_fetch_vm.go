package image

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

// The VM base image comes from the Incus image server, not from Canonical's
// cloud-images: only these images carry the incus-agent that exec and file
// push need in a VM. The index is
// https://images.linuxcontainers.org/streams/v1/images.json (a trimmed saved
// copy is internal/image/testdata/images-ubuntu-vm.json); a product such as
// "ubuntu:resolute:amd64:default" has "aliases" containing "ubuntu/26.04" and
// per-version items "incus.tar.xz" (metadata) and "disk-kvm.img" (the qcow2
// disk, path ".../disk.qcow2"), each with a sha256.
var (
	vmStreamsURL = "https://images.linuxcontainers.org/streams/v1/images.json"
	vmBaseURL    = "https://images.linuxcontainers.org/"
)

type vmStreams struct {
	Products map[string]vmProduct `json:"products"`
}

type vmProduct struct {
	Aliases  string                `json:"aliases"`
	Arch     string                `json:"arch"`
	OS       string                `json:"os"`
	Variant  string                `json:"variant"`
	Versions map[string]vmVersions `json:"versions"`
}

type vmVersions struct {
	Items map[string]canonicalItem `json:"items"`
}

// VMBaseAlias is the local alias a VM base image is imported under; the
// "-vm" suffix keeps it apart from the container base "coi-ubuntu-<ver>".
func VMBaseAlias(version string) string {
	return instance.VM().ImageAlias("coi-ubuntu-" + version)
}

// EnsureLocalUbuntuVMImage downloads the Ubuntu VM image for version from the
// Incus image server and imports it into Incus as VMBaseAlias(version), like
// EnsureLocalUbuntuImage does for the container image: both files are
// sha256-verified before the import. Returns the local alias.
func EnsureLocalUbuntuVMImage(version string, logger func(string)) (string, error) {
	if logger == nil {
		logger = func(string) {}
	}
	localAlias := VMBaseAlias(version)

	exists, err := container.ImageExists(localAlias)
	if err != nil {
		return "", fmt.Errorf("failed to check image: %w", err)
	}
	if exists {
		if err := container.CheckImageKind(localAlias, instance.VM()); err != nil {
			return "", err
		}
		logger(fmt.Sprintf("Using cached Ubuntu %s VM image (%s)", version, localAlias))
		return localAlias, nil
	}

	logger(fmt.Sprintf("Fetching Ubuntu %s VM image index from images.linuxcontainers.org...", version))
	metaURL, diskURL, metaSha, diskSha, err := fetchUbuntuVMImageURLs(version, canonicalArch())
	if err != nil {
		return "", fmt.Errorf("failed to locate Ubuntu %s VM image: %w", version, err)
	}

	metaFile, err := downloadToTemp(metaURL, metaSha, metaClient, nil)
	if err != nil {
		return "", fmt.Errorf("failed to download Ubuntu VM metadata: %w", err)
	}
	defer os.Remove(metaFile)

	logger(fmt.Sprintf("Downloading Ubuntu %s VM disk from images.linuxcontainers.org...", version))
	diskFile, err := downloadToTemp(diskURL, diskSha, downloadClient, logger)
	if err != nil {
		return "", fmt.Errorf("failed to download Ubuntu VM disk: %w", err)
	}
	defer os.Remove(diskFile)

	logger(fmt.Sprintf("Importing Ubuntu %s VM image into Incus as '%s'...", version, localAlias))
	if err := container.ImportImage(metaFile, diskFile, localAlias); err != nil {
		return "", fmt.Errorf("failed to import Ubuntu VM image: %w", err)
	}
	logger(fmt.Sprintf("Ubuntu %s VM image ready as local alias '%s'", version, localAlias))
	return localAlias, nil
}

func fetchUbuntuVMImageURLs(version, arch string) (metaURL, diskURL, metaSha256, diskSha256 string, err error) {
	resp, err := metaClient.Get(vmStreamsURL) //nolint:gosec // URL is a package constant (a test points it at a fixture)
	if err != nil {
		return "", "", "", "", fmt.Errorf("could not reach images.linuxcontainers.org: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", "", fmt.Errorf("image index returned HTTP %d", resp.StatusCode)
	}
	var streams vmStreams
	if err := json.NewDecoder(resp.Body).Decode(&streams); err != nil {
		return "", "", "", "", fmt.Errorf("failed to parse image index: %w", err)
	}
	return selectUbuntuVMImage(streams, version, arch)
}

// checkIndexPath refuses a path from the (unsigned) image index that would
// leave the base URL when joined onto it: an absolute path, a ".." element, a
// scheme, a backslash or a control character.
func checkIndexPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("empty path")
	case strings.HasPrefix(p, "/"):
		return fmt.Errorf("path %q is absolute", p)
	case strings.Contains(p, "://"):
		return fmt.Errorf("path %q has a scheme", p)
	case strings.Contains(p, "\\"):
		return fmt.Errorf("path %q has a backslash", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q has a control character", p)
		}
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." {
			return fmt.Errorf("path %q has a .. element", p)
		}
	}
	return nil
}

// selectUbuntuVMImage picks the newest default-variant Ubuntu product for
// version/arch and returns its metadata and disk URLs and checksums.
func selectUbuntuVMImage(streams vmStreams, version, arch string) (metaURL, diskURL, metaSha256, diskSha256 string, err error) {
	want := "ubuntu/" + version
	var product *vmProduct
	for _, p := range streams.Products {
		if p.OS != "Ubuntu" || p.Variant != "default" || p.Arch != arch {
			continue
		}
		for _, a := range strings.Split(p.Aliases, ",") {
			if a == want {
				product = &p
				break
			}
		}
		if product != nil {
			break
		}
	}
	if product == nil {
		return "", "", "", "", fmt.Errorf("ubuntu %s (%s) not found in the Incus image index", version, arch)
	}
	if len(product.Versions) == 0 {
		return "", "", "", "", fmt.Errorf("ubuntu %s (%s): no versions in the Incus image index", version, arch)
	}
	keys := make([]string, 0, len(product.Versions))
	for k := range product.Versions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, item := range product.Versions[keys[len(keys)-1]].Items {
		switch item.Ftype {
		case "incus.tar.xz", "disk-kvm.img":
			if err := checkIndexPath(item.Path); err != nil {
				return "", "", "", "", fmt.Errorf("ubuntu %s (%s): %s entry of the image index: %w", version, arch, item.Ftype, err)
			}
			if item.Ftype == "incus.tar.xz" {
				metaURL, metaSha256 = vmBaseURL+item.Path, item.Sha256
			} else {
				diskURL, diskSha256 = vmBaseURL+item.Path, item.Sha256
			}
		}
	}
	if metaURL == "" || diskURL == "" {
		return "", "", "", "", fmt.Errorf("ubuntu %s (%s): incus.tar.xz or disk-kvm.img not found in the latest release", version, arch)
	}
	if metaSha256 == "" || diskSha256 == "" {
		return "", "", "", "", fmt.Errorf("ubuntu %s (%s): the image index has no sha256 for the VM image; refusing to import it unverified", version, arch)
	}
	return metaURL, diskURL, metaSha256, diskSha256, nil
}
