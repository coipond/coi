#!/usr/bin/env bash
# apt-update.sh: `apt-get update` for the CI runners, hardened against the
# runner image's apt sources.
#
#  1. The image's packages.microsoft.com source is not needed, and its
#     outages (403, "no longer signed") fail `apt-get update`, so it is
#     removed. Only a file whose every URI is packages.microsoft.com goes:
#     a file that also lists the Ubuntu archive is kept.
#  2. `apt-get update` is retried, for mirror hiccups.
#  3. Then the Ubuntu archive must be in the package lists: a runner once
#     came up with no Ubuntu source at all (update printed nothing and the
#     install failed with "Unable to locate package libsystemd-dev"). If it
#     is missing, the sources are printed for the log and a deb822 source
#     for $COI_APT_MIRROR (default archive.ubuntu.com) is added.
#
# Usage: bash .github/scripts/apt-update.sh
set -euo pipefail

sources_dir=/etc/apt/sources.list.d
# shellcheck disable=SC1091 # the runner's own release file
codename="$(. /etc/os-release && echo "${VERSION_CODENAME:?}")"

# uris prints the URIs a one-line (.list) or deb822 (.sources) file lists,
# without comments.
uris() {
    grep -Ev '^[[:space:]]*#' "$1" | grep -Eo '(https?|mirror\+[a-z]+|file|cdrom):[^[:space:]]+' || true
}

drop_microsoft_sources() {
    local f
    for f in "$sources_dir"/*; do
        [ -f "$f" ] || continue
        grep -q 'packages\.microsoft\.com' "$f" || continue
        # Captured first: under pipefail, `grep -q` closing the pipe early
        # would fail the whole pipeline.
        local listed
        listed="$(uris "$f")"
        if grep -vq 'packages\.microsoft\.com' <<<"$listed"; then
            echo "apt-update: keeping $f: it lists sources besides packages.microsoft.com"
            continue
        fi
        echo "apt-update: removing $f (packages.microsoft.com)"
        sudo rm -f "$f"
    done
}

update_with_retries() {
    local attempt
    for attempt in 1 2 3; do
        if sudo apt-get update; then
            return 0
        fi
        echo "apt-update: apt-get update failed (attempt $attempt/3)"
        [ "$attempt" -lt 3 ] && sleep 15
    done
    return 1
}

# has_ubuntu_archive reports whether the package lists hold Ubuntu's main
# component for this release. (Not a package's candidate: an installed package
# has one even with no source at all.) Captured first: under pipefail, `grep
# -q` closing the pipe early would fail the whole pipeline.
has_ubuntu_archive() {
    local policy
    policy="$(apt-cache policy 2>/dev/null || true)"
    grep -Eq "release .*o=Ubuntu,a=${codename}(-updates)?,.*c=main" <<<"$policy"
}

show_sources() {
    echo "::group::apt sources"
    local f
    for f in /etc/apt/sources.list "$sources_dir"/* /etc/apt/apt-mirrors.txt; do
        [ -f "$f" ] || continue
        echo "--- $f"
        grep -Ev '^[[:space:]]*(#|$)' "$f" || true
    done
    echo "::endgroup::"
}

add_fallback_source() {
    local mirror
    mirror="${COI_APT_MIRROR:-}"
    if [ -z "$mirror" ]; then
        # archive.ubuntu.com carries amd64 (and i386) only: arm64 is on ports.
        case "$(dpkg --print-architecture)" in
            amd64 | i386) mirror=http://archive.ubuntu.com/ubuntu ;;
            *) mirror=http://ports.ubuntu.com/ubuntu-ports ;;
        esac
    fi
    echo "::warning::apt has no Ubuntu archive source after update; adding $mirror ($codename)"
    sudo tee "$sources_dir/coi-ubuntu-fallback.sources" >/dev/null <<EOF
Types: deb
URIs: $mirror
Suites: $codename $codename-updates $codename-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
}

drop_microsoft_sources
update_with_retries || true
if ! has_ubuntu_archive; then
    show_sources
    add_fallback_source
    update_with_retries || true
fi
if ! has_ubuntu_archive; then
    show_sources
    echo "::error::apt still has no Ubuntu archive source"
    exit 1
fi
