#!/bin/bash
# Build script for coi image
# This script runs INSIDE the container during image build
#
# It installs all dependencies needed for CLI tool execution:
# - Base development tools
# - Node.js LTS (system, for Claude CLI)
# - mise (polyglot runtime manager) with Python 3, aqua:pnpm/pnpm, npm:typescript, npm:tsx
# - Claude CLI
# - Docker
# - GitHub CLI
# - dummy (test stub for testing)

set -euo pipefail

# Configuration
CODE_USER="code"
CODE_UID=1000
OPENCODE_FALLBACK_VERSION="v1.19.3"
# OpenCode v2 is installed with mise's github backend from its GitHub
# releases (#964), which start at 2.2.0: it checks each download against the
# release's sha256 digest and GitHub artifact attestation. The aqua registry
# spec downloads 2.x from opencode.ai with no checksum. coi's sandbox context
# reaches v2 through `instructions`, which v2 reads from 2.0.30 on, so every
# release qualifies.
OPENCODE2_FALLBACK_VERSION="2.4.3"
# goose is pinned: build.sh checks each release tarball against its sha256.
# Renovate bumps GOOSE_VERSION; update both hashes from the release assets.
GOOSE_VERSION="v1.59.2"
GOOSE_SHA256_X86_64="c63cf82953e968d84b7542eb38a621dfdb5050b967728ed363517be5cdc666ea"
GOOSE_SHA256_AARCH64="ec2e0aded1e2aba8d310727a5138f2e3cce0769f2611fbe196ed014c31ce370a"

log() {
    echo "[coi] $*"
}

#######################################
# Configure DNS if misconfigured
# Only applies fix if DNS resolution fails
#######################################
configure_dns_if_needed() {
    log "Checking DNS configuration..."

    # Test if DNS resolution works
    if getent hosts archive.ubuntu.com > /dev/null 2>&1; then
        log "DNS resolution works, keeping default configuration."
        return 0
    fi

    log "DNS resolution failed, configuring static DNS..."

    # Disable systemd-resolved (not needed in containers)
    systemctl disable systemd-resolved 2>/dev/null || true
    systemctl stop systemd-resolved 2>/dev/null || true
    systemctl mask systemd-resolved 2>/dev/null || true

    # Remove symlink and create static resolv.conf
    rm -f /etc/resolv.conf
    cat > /etc/resolv.conf << 'EOF'
# Static DNS configuration (auto-configured due to DNS misconfiguration)
# See: https://github.com/coipond/coi#troubleshooting
nameserver 8.8.8.8
nameserver 8.8.4.4
nameserver 1.1.1.1
EOF

    log "Static DNS configured (8.8.8.8, 8.8.4.4, 1.1.1.1)."

    # Verify it works now
    if getent hosts archive.ubuntu.com > /dev/null 2>&1; then
        log "DNS resolution now working."
    else
        log "WARNING: DNS still not working after fix. Build may fail."
    fi
}

#######################################
# Prefer IPv4 and bound apt's network waits
#######################################
# Build containers frequently have IPv6 configured but no working IPv6 route.
# apt (and installers) resolve AAAA records first, try the dead IPv6 path, and —
# because apt has no default network timeout — hang on connect essentially
# forever, stalling the whole build until the CI job's hard timeout kills it
# (observed: builds wedged at "Installing base dependencies..." for ~59m). The
# codebase already preferred IPv4 for the agent installers via /etc/gai.conf
# (prefer_ipv4), but that ran AFTER apt. Force IPv4 for apt and bound its
# retries/timeouts here, BEFORE the first apt-get, and set the gai.conf
# preference (Bun/Node installers resolve AAAA first;
# https://github.com/anthropics/claude-code/issues/13498) for everything else.
# Called once from main(); idempotent.
configure_network_ipv4() {
    log "Preferring IPv4 for network operations..."
    cat > /etc/apt/apt.conf.d/99coi-force-ipv4 <<'APTCONF'
Acquire::ForceIPv4 "true";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
Acquire::Retries "3";
APTCONF
    if ! grep -q '::ffff:0:0/96' /etc/gai.conf 2>/dev/null; then
        echo 'precedence ::ffff:0:0/96 100' >> /etc/gai.conf
    fi
}

#######################################
# Point apt at a faster mirror when one is provided
#######################################
# The build container is a fresh ubuntu image using the default
# archive.ubuntu.com/security.ubuntu.com mirrors, which are intermittently
# slow/rate-limited from some networks (observed in CI: base-dependency apt
# taking 35+ minutes vs ~2 on a good day, blowing the job timeout). When
# COI_APT_MIRROR is set (e.g. CI exports the runner's fast in-region mirror
# like http://azure.archive.ubuntu.com/ubuntu), rewrite the archive+security
# URIs to it before the first apt-get. Unset (the default for local builds) is
# a no-op, so ordinary users keep the stock mirrors. Handles both the 24.04
# deb822 sources and the legacy sources.list; idempotent (the optional
# azure./mirror host in the pattern makes a re-run a no-op).
configure_apt_mirror() {
    [ -n "${COI_APT_MIRROR:-}" ] || return 0
    log "Using apt mirror ${COI_APT_MIRROR} (COI_APT_MIRROR)"
    local f backup
    for f in ${COI_APT_SOURCE_FILES:-/etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list}; do
        [ -f "$f" ] || continue
        # Keep the stock sources so apt_get can fall back if the mirror fails
        # (outside apt's own directories, which warn about unknown files).
        mkdir -p "${COI_APT_BACKUP_DIR:-/var/lib/coi/apt-sources-orig}"
        backup="${COI_APT_BACKUP_DIR:-/var/lib/coi/apt-sources-orig}/$(echo "$f" | tr / _)"
        [ -f "$backup" ] || cp -p "$f" "$backup"
        sed -i -E \
            -e "s#https?://[a-z0-9.-]*archive\.ubuntu\.com/ubuntu#${COI_APT_MIRROR}#g" \
            -e "s#https?://security\.ubuntu\.com/ubuntu#${COI_APT_MIRROR}#g" \
            "$f"
    done
    APT_MIRROR_ACTIVE=1
}

# restore_default_apt_sources undoes configure_apt_mirror.
restore_default_apt_sources() {
    local f backup
    for f in ${COI_APT_SOURCE_FILES:-/etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list}; do
        backup="${COI_APT_BACKUP_DIR:-/var/lib/coi/apt-sources-orig}/$(echo "$f" | tr / _)"
        if [ -f "$backup" ]; then mv -f "$backup" "$f"; fi
    done
    APT_MIRROR_ACTIVE=0
}

# apt_get runs apt-get non-interactively. A mirror is a speed optimisation, not
# a dependency: if a command fails while COI_APT_MIRROR is in use (observed in
# CI: the in-region mirror answering "502 Proxy Error" and timing out
# connections for hours), switch back to the stock Ubuntu archive once,
# refresh the index and retry, instead of failing the whole build.
#
# A mirror can also be slow without failing: it keeps sending a trickle of
# bytes, so apt's own 30s timeout never fires (observed in CI: a ~10s package
# download taking 61 minutes). So while the mirror is active, `update` and the
# download half of `install` get a time limit (COI_APT_MIRROR_TIMEOUT seconds,
# default 300), and running past it counts as a failure. Only the download is
# limited: `install` first fetches with --download-only, which is safe to stop,
# then installs from the local cache with no limit, so dpkg is never killed
# mid-install.
apt_get() {
    if [ "${APT_MIRROR_ACTIVE:-0}" != 1 ]; then
        DEBIAN_FRONTEND=noninteractive apt-get "$@"
        return
    fi
    local limit="${COI_APT_MIRROR_TIMEOUT:-300}"
    local mirror_ok=1
    case "$1" in
        update)
            timeout -k 30 "$limit" env DEBIAN_FRONTEND=noninteractive apt-get "$@" || mirror_ok=0
            ;;
        install)
            timeout -k 30 "$limit" env DEBIAN_FRONTEND=noninteractive apt-get install --download-only "${@:2}" || mirror_ok=0
            ;;
    esac
    if [ "$mirror_ok" = 1 ]; then
        [ "$1" = update ] && return 0
        if DEBIAN_FRONTEND=noninteractive apt-get "$@"; then
            return 0
        fi
    fi
    log "WARNING: apt-get $1 failed or took over ${limit}s via mirror ${COI_APT_MIRROR}; falling back to the default Ubuntu archive"
    restore_default_apt_sources
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || return 1
    [ "$1" = update ] && return 0
    DEBIAN_FRONTEND=noninteractive apt-get "$@"
}

#######################################
# Install base dependencies
#######################################
install_base_dependencies() {
    log "Installing base dependencies..."

    log "Updating package lists..."
    apt_get update -qq

    log "Downloading and installing base packages..."
    apt_get install -y -qq \
        curl wget git ca-certificates gnupg jq unzip sudo \
        tmux \
        dnsutils \
        ripgrep fzf fd-find bat tree \
        strace lsof \
        sqlite3 postgresql-client redis-tools \
        imagemagick \
        build-essential libssl-dev libreadline-dev zlib1g-dev \
        libffi-dev libyaml-dev libgmp-dev \
        libsqlite3-dev libpq-dev libmysqlclient-dev \
        libxml2-dev libxslt1-dev libcurl4-openssl-dev

    # On Ubuntu/Debian, fd-find and bat install as fdfind and batcat.
    # Create symlinks so the standard names work.
    ln -sf "$(command -v fdfind)" /usr/local/bin/fd
    ln -sf "$(command -v batcat)" /usr/local/bin/bat

    log "Base dependencies installed"
}

#######################################
# Disable host-only services
# Services that are useless in a container and, in
# udisks2's case, actively break the host.
#######################################
disable_host_only_services() {
    log "Disabling host-only services..."

    # udisks2 (pulled in as an fwupd dependency) keeps /proc/swaps
    # open in its main loop. Incus backs /proc/swaps with lxcfs, so
    # that poll() is a FUSE request to a daemon on the host. When the
    # host suspends, the kernel freezer stops lxcfs while the request
    # is in flight; it can never be answered, udisksd wedges in D
    # state, and the freezer gives up after its 20s timeout. The
    # host's suspend then aborts with "Device or resource busy" and
    # logind retries forever, so a laptop with a coi container running
    # never sleeps with the lid shut and takes ~20s to accept input on
    # lid open.
    systemctl disable --now udisks2.service 2>/dev/null || true
    systemctl mask udisks2.service 2>/dev/null || true

    # apparmor.service loads every profile in /etc/apparmor.d (~120 on
    # Ubuntu) into the container's own AppArmor namespace on each boot.
    # Guest profiles add nothing to the sandbox: Incus's host-side profile
    # and seccomp confine the container either way, and Docker loads its own
    # docker-default profile itself. Skip that work on every container start.
    #
    # Fail the build if masking does not take, so the image never ships
    # with the service silently enabled.
    systemctl disable apparmor.service 2>/dev/null || true
    systemctl mask apparmor.service ||
        { log "ERROR: could not mask apparmor.service"; exit 1; }
    if [ "$(systemctl is-enabled apparmor.service 2>/dev/null || true)" != "masked" ]; then
        log "ERROR: apparmor.service is not masked"
        exit 1
    fi

    log "Host-only services disabled"
}

#######################################
# Remove snapd
# The Ubuntu cloud image ships snapd, which seeds and checks for
# refreshes against api.snapcraft.io as soon as the container boots,
# before coi sets up the firewall. In restricted and allowlist modes
# the security monitor then flags that connection and pauses the
# container. Nothing in the image uses snaps; a package that depends
# on snapd (Ubuntu's firefox and chromium transitional packages) no
# longer installs.
#######################################
remove_snapd() {
    log "Removing snapd..."
    systemctl stop snapd.socket snapd.service 2>/dev/null || true
    if dpkg -s snapd >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq snapd
    fi
    rm -rf /snap /var/snap /var/lib/snapd /var/cache/snapd
    cat > /etc/apt/preferences.d/no-snapd <<'EOF_PREF'
Package: snapd
Pin: release *
Pin-Priority: -10
EOF_PREF
    if dpkg -s snapd >/dev/null 2>&1; then
        log "ERROR: snapd is still installed"
        exit 1
    fi
    log "snapd removed"
}

#######################################
# Install Node.js LTS
#######################################
install_nodejs() {
    log "Installing Node.js LTS..."

    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt_get install -y -qq nodejs

    log "Node.js $(node --version) installed"
}

#######################################
# Configure mise and install default runtimes
#
# mise manages Python, Node.js tools (pnpm, tsx), and other runtimes.
# System Node.js (from nodesource) is kept for Claude CLI and core
# tooling; mise handles everything else.
#
# See: https://mise.jdx.dev
#######################################
configure_mise_tools() {
    log "Configuring mise shell activation and default tools..."

    local CODE_HOME="/home/$CODE_USER"

    # Add mise activation to .bashrc so all interactive and login shells
    # (including those started by claude/opencode) pick up mise-managed tools.
    local BASHRC="$CODE_HOME/.bashrc"
    if ! grep -q 'mise activate' "$BASHRC" 2>/dev/null; then
        cat >> "$BASHRC" << 'MISE_EOF'

# mise: polyglot runtime manager
# Adds mise-managed tools (python, pnpm, tsx, etc.) to PATH
eval "$(mise activate bash)"
MISE_EOF
    fi

    # Also add to .profile for non-interactive login shells (e.g. `su - code -c "..."`)
    local PROFILE="$CODE_HOME/.profile"
    if ! grep -q 'mise activate' "$PROFILE" 2>/dev/null; then
        cat >> "$PROFILE" << 'MISE_EOF'

# mise: polyglot runtime manager
eval "$(mise activate bash)"
MISE_EOF
    fi

    # Add a system-wide profile hook so shells that source /etc/profile
    # (including non-interactive shells started by Coi tooling via bash -c
    # inside tmux) get mise-managed shims on PATH as well.
    if [ ! -f /etc/profile.d/mise.sh ]; then
        cat > /etc/profile.d/mise.sh << 'MISE_PROFILE_EOF'
# system-wide mise activation for all users
if command -v mise >/dev/null 2>&1; then
    eval "$(mise activate bash)"
fi
MISE_PROFILE_EOF
        chmod 644 /etc/profile.d/mise.sh
    fi

    # Install default tools globally via mise as the code user.
    # This sets ~/.config/mise/config.toml with global tool versions.
    local attempt
    for attempt in 1 2 3; do
        if su - "$CODE_USER" -c 'mise use --global python@3 aqua:pnpm/pnpm@latest npm:typescript@latest npm:tsx@latest'; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: mise tool installation failed after 3 attempts."
            exit 1
        fi
        log "mise install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    # Verify tools are installed and accessible via mise
    for bin in python3 pnpm tsc tsx; do
        if ! su - "$CODE_USER" -c "mise exec -- which $bin" >/dev/null 2>&1; then
            log "ERROR: '$bin' not found via mise after installation."
            exit 1
        fi
    done

    # `which` only proves the file exists; run pnpm so a broken install (such
    # as npm:pnpm with its install scripts skipped) fails the build.
    if ! su - "$CODE_USER" -c "pnpm -v" >/dev/null 2>&1; then
        log "ERROR: 'pnpm -v' failed after installation."
        exit 1
    fi

    # Ensure the code user owns all mise state
    chown -R "$CODE_USER:$CODE_USER" "$CODE_HOME/.local/share/mise" 2>/dev/null || true
    chown -R "$CODE_USER:$CODE_USER" "$CODE_HOME/.config/mise" 2>/dev/null || true

    log "mise tools installed (python3, pnpm, typescript, tsx)"
}

#######################################
# Fill known_hosts for github.com, gitlab.com and bitbucket.org over HTTPS
# only, never with a key scan on port 22: such scans trip IDS rules and
# trust whatever answers. GitHub and Bitbucket publish their keys over TLS.
# A failed or malformed fetch, and gitlab.com (no such endpoint), use the
# embedded keys.
#######################################
known_hosts_embedded() {
    # Published at https://api.github.com/meta,
    # https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints and
    # https://bitbucket.org/site/ssh
    cat <<'KEYS'
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=
gitlab.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=
gitlab.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf
gitlab.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCsj2bNKTBSpIYDEGk9KxsGh3mySTRgMtXL583qmBpzeQ+jqCMRgBqB98u3z++J1sKlXHWfM9dyhSevkMwSbhoR8XIq/U0tCNyokEi/ueaBMCvbcTHhO7FcwzY92WK4Yt0aGROY5qX2UKSeOvuP4D6TPqKF1onrSzH9bx9XUf2lEdWT/ia1NEKjunUqu1xOB/StKDHMoX4/OKyIzuS0q/T1zOATthvasJFoPrAjkohTyaDUz2LN5JoH839hViyEG82yB+MjcFV5MU3N1l1QL3cVUCh93xSaua1N85qivl+siMkPGbO5xR/En4iEY6K2XPASUEMaieWVNTRCtJ4S8H+9
bitbucket.org ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9KhpexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE=
bitbucket.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO
bitbucket.org ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86EG2qOCsIsD1Xw0xSeiPDlCr7kq97NLmMbpKTX6Esc30NuoqEEHCuc7yWtwp8dI76EEEB1VqY9QJq6vk+aySyboD5QF61I/1WeTwu+deCbgKMGbUijeXhtfbxSxm6JwGrXrhBdofTsbKRUsrN1WoNgUa8uqN1Vx6WAJw1JHPhglEGGHea6QICwJOAr/6mrui/oB7pkaWKHj3z7d1IC4KWLtY47elvjbaTlkN04Kc/5LFEirorGYVbt15kAUlqGM65pk6ZBxtaO3+30LVlORZkxOh+LKL/BvbZ/iRNhItLqNyieoQj/uh/7Iv4uyH/cV/0b4WDSd3DptigWq84lJubb9t/DnZlrJazxyDCulTmKdOR7vs9gMTo+uoIrPSb8ScTtvw65+odKAlBj59dhnVp9zd7QUojOpXlL62Aw56U4oO+FALuevvMjiWeavKhJqlR7i5n9srYcrNV7ttmDw7kf/97P5zauIhxcjX+xHv4M=
KEYS
}

# Succeeds when ssh-keygen reads every line of $1 and there are ed25519,
# ecdsa and rsa keys.
known_hosts_valid() {
    local file="$1" fps _type
    [ -s "$file" ] || return 1
    fps="$(ssh-keygen -l -f "$file" 2>/dev/null)" || return 1
    [ "$(printf '%s\n' "$fps" | wc -l)" = "$(wc -l < "$file")" ] || return 1
    for _type in ED25519 ECDSA RSA; do
        printf '%s\n' "$fps" | grep -q "($_type)$" || return 1
    done
}

populate_known_hosts() {
    local file="$1" tmp host
    : > "$file"
    tmp="$(mktemp)" || return 1
    for host in github.com gitlab.com bitbucket.org; do
        : > "$tmp"
        case "$host" in
            github.com)
                curl -fsS --max-time 15 --retry 2 https://api.github.com/meta 2>/dev/null |
                    jq -r '.ssh_keys[] | "github.com " + .' > "$tmp" 2>/dev/null || :
                ;;
            bitbucket.org)
                curl -fsS --max-time 15 --retry 2 https://bitbucket.org/site/ssh 2>/dev/null |
                    grep '^bitbucket\.org ' > "$tmp" || :
                ;;
        esac
        if known_hosts_valid "$tmp"; then
            log "SSH host keys for $host fetched over HTTPS"
        else
            [ "$host" = gitlab.com ] ||
                log "WARNING: no valid SSH host keys for $host over HTTPS, using the embedded keys"
            known_hosts_embedded | grep "^${host//./\\.} " > "$tmp"
        fi
        cat "$tmp" >> "$file"
    done
    rm -f "$tmp"
}

#######################################
# Create code user with passwordless sudo
#######################################
create_code_user() {
    log "Creating code user..."

    # Rename the default 'ubuntu' user to 'code' if it exists (Ubuntu 22.04 cloud images).
    # Ubuntu 24.04 minimal container images ship without a default user, so we
    # fall back to creating 'code' directly in that case.
    if getent passwd ubuntu > /dev/null 2>&1; then
        usermod -l "$CODE_USER" -d "/home/$CODE_USER" -m ubuntu
        groupmod -n "$CODE_USER" ubuntu
    else
        groupadd -g "$CODE_UID" "$CODE_USER" 2>/dev/null || true
        useradd -m -u "$CODE_UID" -g "$CODE_USER" -s /bin/bash "$CODE_USER"
    fi
    mkdir -p "/home/$CODE_USER/.claude"
    mkdir -p "/home/$CODE_USER/.codex"
    mkdir -p "/home/$CODE_USER/.ssh"
    chmod 700 "/home/$CODE_USER/.ssh"
    # coi mounts tool data dirs (opencode's ~/.local/{share,state}/opencode,
    # opencode2's ~/.opencode/plan) from the host (#929). Pre-create their
    # parents, owned by the code user via the chown -R below, whichever agents
    # the image installs, so a mount target never leaves a root-owned parent
    # behind.
    mkdir -p "/home/$CODE_USER/.local/share" "/home/$CODE_USER/.local/state" "/home/$CODE_USER/.opencode"
    # Ubuntu's ~/.profile puts ~/.local/bin on PATH only if it exists at login.
    # Agent installers run without a TTY (pi's among them) link into it only
    # when it is already on PATH, so create it before any of them runs rather
    # than relying on an earlier installer (claude's) to (#1035).
    mkdir -p "/home/$CODE_USER/.local/bin"
    populate_known_hosts "/home/$CODE_USER/.ssh/known_hosts" ||
        log "WARNING: could not fill /home/$CODE_USER/.ssh/known_hosts"
    chmod 644 "/home/$CODE_USER/.ssh/known_hosts"
    chown -R "$CODE_USER:$CODE_USER" "/home/$CODE_USER"

    # Setup passwordless sudo for all commands
    echo "$CODE_USER ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/$CODE_USER"

    chown root:root "/etc/sudoers.d/$CODE_USER"
    chmod 440 "/etc/sudoers.d/$CODE_USER"
    usermod -aG sudo "$CODE_USER"

    log "User '$CODE_USER' created with passwordless sudo (uid: $CODE_UID)"
}

#######################################
# Install mise (polyglot runtime manager)
# See: https://mise.jdx.dev
#######################################
install_mise() {
    log "Installing mise..."

    # Install to /usr/local/bin so it's available system-wide
    local attempt
    for attempt in 1 2 3; do
        if curl -fsSL https://mise.jdx.dev/install.sh | MISE_INSTALL_PATH=/usr/local/bin/mise sh; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: mise installation failed after 3 attempts."
            exit 1
        fi
        log "mise install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    if [[ ! -x /usr/local/bin/mise ]]; then
        log "ERROR: mise binary not found at /usr/local/bin/mise after installation."
        exit 1
    fi

    log "mise $(/usr/local/bin/mise --version 2>/dev/null || echo 'installed')"
}

#######################################
# Add the runtime hostname to /etc/hosts at boot
# Incus assigns the container hostname at boot (from the UTS namespace), but
# /etc/hosts is baked into the image at build time with a different name.
# sudo looks up the current hostname for logging; if it is not in /etc/hosts
# the lookup fails and prints "unable to resolve host" on every invocation.
#
# coi runs its first command once sysinit.target is active
# (readyProbeScript, internal/session/setup.go). Default dependencies order
# a unit after sysinit.target, so the unit needs DefaultDependencies=no.
#######################################
configure_hostname_fix() {
    log "Configuring hostname fix..."
    cat > /etc/systemd/system/coi-fix-hostname.service << 'UNIT_EOF'
[Unit]
Description=Add container hostname to /etc/hosts
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'h=$(hostname); grep -qF "$h" /etc/hosts || echo "127.0.0.1 $h" >> /etc/hosts'
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target
UNIT_EOF
    systemctl enable coi-fix-hostname.service
}

#######################################
# Configure power management wrappers
#######################################
configure_power_wrappers() {
    log "Configuring power management command wrappers..."

    # Create wrapper scripts that use sudo automatically
    # This allows users to type "poweroff" instead of "sudo poweroff"
    # while working around the lack of login sessions in containers

    # Shared power helper. It touches /run/coi-shutdown-requested right before
    # asking systemd to power off, so coi's session cleanup can tell a `close`
    # from a plain `exit` with one probe instead of waiting out a confirmation
    # window (internal/session/cleanup.go, ShutdownMarkerPath). /run is tmpfs,
    # and the marker is removed again if the request fails.
    mkdir -p /usr/local/libexec
    cat > /usr/local/libexec/coi-power << 'WRAPPER_EOF'
#!/bin/bash
marker=/run/coi-shutdown-requested
case "$1" in
    poweroff | reboot) ;;
    *) echo "usage: coi-power poweroff|reboot" >&2; exit 2 ;;
esac
touch "$marker"
systemctl --force "$1" || { rc=$?; rm -f "$marker"; exit "$rc"; }
WRAPPER_EOF
    chmod 755 /usr/local/libexec/coi-power

    # Power-off wrappers. Without sudo ([security] passwordless_sudo = false)
    # they say how to stop the session instead of failing with a sudo error.
    #
    # In Ubuntu 24.04 containers systemd-logind can be mid-start when a shutdown
    # is requested, producing a D-Bus transaction conflict.  One --force flag
    # makes systemctl talk directly to systemd (bypassing logind) without
    # resorting to a hard reboot() syscall, which lets Coi clean up the session.
    #
    # "close" and "stop" are poweroff aliases that do not exist on the host, so
    # typing them outside the container is harmless (unlike "poweroff").
    local cmd action
    for cmd in poweroff halt shutdown close stop reboot; do
        action=poweroff
        [ "$cmd" = reboot ] && action=reboot
        cat > "/usr/local/bin/${cmd}" << WRAPPER_EOF
#!/bin/bash
if ! sudo -n true 2>/dev/null; then
    echo "${cmd}: no sudo in this session; exit the tool or run 'coi shutdown' on the host" >&2
    exit 1
fi
exec sudo /usr/local/libexec/coi-power ${action}
WRAPPER_EOF
        chmod 755 "/usr/local/bin/${cmd}"
    done

    log "Power management wrappers configured"
}

#######################################
# Install Claude CLI using native installer
# Note: npm installation is deprecated as of 2025
# See: https://code.claude.com/docs/en/setup
#######################################
install_claude_cli() {
    log "Installing Claude CLI (native)..."

    # Run the native installer as the code user (with retries for transient
    # network failures). `set -o pipefail` inside the su login shell is what
    # makes the retry work: without it the pipeline's status is bash's, which
    # exits 0 on the empty stdin a failed curl leaves behind — so a transient
    # network failure would "succeed", skip the retries, and hard-fail the
    # build at the binary check below.
    local attempt
    for attempt in 1 2 3; do
        if su - "$CODE_USER" -c 'set -o pipefail; curl -4 -fsSL https://claude.ai/install.sh | bash'; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: Claude CLI installation failed after 3 attempts."
            exit 1
        fi
        log "Claude CLI install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    # Verify that the installer actually created the Claude CLI binary
    local CLAUDE_PATH="/home/$CODE_USER/.local/bin/claude"
    if [[ ! -x "$CLAUDE_PATH" ]]; then
        log "ERROR: Claude CLI binary not found at $CLAUDE_PATH after installation."
        log "Installation may have failed or installed to an unexpected location."
        exit 1
    fi

    # Create a global symlink so it's accessible system-wide
    ln -sf "$CLAUDE_PATH" /usr/local/bin/claude

    log "Claude CLI $(claude --version 2>/dev/null || echo 'installed')"
}

#######################################
# Map the host CPU architecture to the opencode release asset suffix.
# opencode publishes opencode-linux-x64.tar.gz and opencode-linux-arm64.tar.gz.
# Installing the x86_64 build on an arm64 host fails at runtime with
# "qemu-x86_64: Could not open '/lib64/ld-linux-x86-64.so.2'" (issue #506).
# Echoes the suffix on stdout; returns non-zero for unsupported architectures.
#######################################
opencode_asset_arch() {
    case "$(uname -m)" in
        x86_64 | amd64) echo "x64" ;;
        aarch64 | arm64) echo "arm64" ;;
        *) return 1 ;;
    esac
}

#######################################
# Print the newest stable OpenCode v1.x release tag (vMAJOR.MINOR.PATCH).
# OpenCode v2 ships through npm, so following GitHub "latest" would switch
# majors silently once upstream moves it. git ls-remote uses the git endpoint,
# not api.github.com, so it is not subject to API rate limits. If the lookup
# fails, prints OPENCODE_FALLBACK_VERSION.
#######################################
opencode_v1_release_tag() {
    local tag
    tag="$(timeout 30 env GIT_TERMINAL_PROMPT=0 git ls-remote --tags --refs \
        https://github.com/anomalyco/opencode 'v1.*' 2>/dev/null |
        sed -n 's|.*refs/tags/\(v1\.[0-9][0-9]*\.[0-9][0-9]*\)$|\1|p' |
        sort -V | tail -n 1 || true)"
    if [[ -z "$tag" ]]; then
        log "WARNING: could not list opencode v1 tags, using $OPENCODE_FALLBACK_VERSION" >&2
        tag="$OPENCODE_FALLBACK_VERSION"
    fi
    echo "$tag"
}

#######################################
# Install opencode (OpenCode v1; opt-in: add "opencode" to
# [container.build] agents)
# See: https://opencode.ai
#######################################
install_opencode() {
    log "Installing opencode..."

    # Select the release asset for the host architecture (issue #506).
    local OPENCODE_ARCH
    if ! OPENCODE_ARCH="$(opencode_asset_arch)"; then
        log "ERROR: unsupported CPU architecture '$(uname -m)' for opencode."
        exit 1
    fi

    # Download the binary from a release tag, not /latest/ (see
    # opencode_v1_release_tag). The release download URL does NOT hit the
    # GitHub API and is not subject to rate limits (unlike the official
    # installer which calls api.github.com). A new tag can exist before its
    # assets are uploaded, so a failed download falls back to the known tag.
    local OPENCODE_VERSION
    OPENCODE_VERSION="$(opencode_v1_release_tag)"
    local INSTALL_DIR="/home/$CODE_USER/.opencode/bin"
    local OPENCODE_PATH="$INSTALL_DIR/opencode"

    mkdir -p "$INSTALL_DIR"
    chown "$CODE_USER:$CODE_USER" "$INSTALL_DIR"

    local version attempt installed=""
    for version in "$OPENCODE_VERSION" "$OPENCODE_FALLBACK_VERSION"; do
        local DOWNLOAD_URL="https://github.com/anomalyco/opencode/releases/download/${version}/opencode-linux-${OPENCODE_ARCH}.tar.gz"
        for attempt in 1 2 3; do
            if curl -fsSL "$DOWNLOAD_URL" | tar xz -C "$INSTALL_DIR"; then
                chmod +x "$OPENCODE_PATH"
                chown "$CODE_USER:$CODE_USER" "$OPENCODE_PATH"
                installed=1
                break 2
            fi
            if [ "$attempt" -lt 3 ]; then
                log "opencode $version download failed (attempt $attempt/3), retrying in 10s..."
                sleep 10
            fi
        done
        if [ "$version" = "$OPENCODE_FALLBACK_VERSION" ]; then
            break
        fi
        log "WARNING: opencode $version download failed, falling back to $OPENCODE_FALLBACK_VERSION"
    done

    if [ -z "$installed" ]; then
        log "ERROR: opencode installation failed after 3 attempts per tag."
        exit 1
    fi

    if [[ ! -x "$OPENCODE_PATH" ]]; then
        log "ERROR: opencode binary not found at $OPENCODE_PATH after installation."
        exit 1
    fi

    ln -sf "$OPENCODE_PATH" /usr/local/bin/opencode

    log "opencode $(opencode --version 2>/dev/null || echo 'installed')"
}

#######################################
# Install OpenCode v2 as opencode2 (a default agent), with mise from its
# GitHub releases (#964): `mise upgrade`-style updates work, unlike for a
# binary unpacked by hand, which upstream's `opencode upgrade` cannot place.
# It gets its own mise data dir (~/.local/share/coi/opencode2-mise) and is
# not in the global mise config: its binary is also called `opencode`, which
# belongs to the v1 install when that is selected, and mise makes a shim for
# each installed binary in its data dir; the default shims dir is on PATH.
# /usr/local/bin/opencode2 runs the newest installed 2.x instead, and handles
# `opencode2 upgrade [version]` itself (upstream's fails with "Could not
# detect the installation method"): it installs the newest 2.x, or the given
# version, and removes the other installed versions.
#######################################
install_opencode2() {
    log "Installing opencode2..."

    local tool="github:anomalyco/opencode" version attempt installed=""
    # --raw: without a TTY, mise's progress display shows a step only when a
    # sample falls in it, so the build log can miss the checksum and
    # attestation lines.
    for version in 2 "$OPENCODE2_FALLBACK_VERSION"; do
        for attempt in 1 2 3; do
            if su - "$CODE_USER" -c "MISE_DATA_DIR=\$HOME/.local/share/coi/opencode2-mise mise install --raw --yes $tool@$version"; then
                installed=1
                break 2
            fi
            if [ "$attempt" -lt 3 ]; then
                log "opencode2 $version install failed (attempt $attempt/3), retrying in 10s..."
                sleep 10
            fi
        done
        if [ "$version" = "$OPENCODE2_FALLBACK_VERSION" ]; then
            break
        fi
        log "WARNING: opencode2 $version install failed, falling back to $OPENCODE2_FALLBACK_VERSION"
    done

    if [ -z "$installed" ]; then
        log "ERROR: opencode2 installation failed after 3 attempts per version."
        exit 1
    fi

    cat > /usr/local/bin/opencode2 << 'OPENCODE2_EOF'
#!/bin/bash
# OpenCode v2, installed by coi with mise (#964), in its own mise data dir:
# a shim named opencode in the default one would shadow OpenCode v1.
export MISE_DATA_DIR=${XDG_DATA_HOME:-$HOME/.local/share}/coi/opencode2-mise
tool=github:anomalyco/opencode
if [ "${1:-}" = upgrade ]; then
    target=${2:-2}
    target=${target#v}
    case "$target" in
        2.0 | 2.0.* | 2.1 | 2.1.*)
            echo "opencode2 upgrade: versions before 2.2.0 have no GitHub release" >&2
            exit 2
            ;;
        2 | 2.*) ;;
        *)
            echo "usage: opencode2 upgrade [2.x version]" >&2
            exit 2
            ;;
    esac
    mise install --yes "$tool@$target" || exit
    keep=$(mise latest --installed "$tool@$target") || exit
    for v in $(mise ls --installed --json "$tool" | jq -r '.[].version'); do
        [ "$v" = "$keep" ] || mise uninstall --yes "$tool@$v" || exit
    done
    exec "$0" --version
fi
dir=$(mise where "$tool@2" 2>/dev/null) ||
    { mise install --yes "$tool@2" && dir=$(mise where "$tool@2"); } || exit
# Run it through a symlink named opencode2, as opencode2: the process is then
# called opencode2 (coi checks for a running tool with pgrep -x).
link=${XDG_DATA_HOME:-$HOME/.local/share}/coi/opencode2
if [ "$(readlink "$link" 2>/dev/null)" != "$dir/opencode" ]; then
    mkdir -p "${link%/*}" && ln -sfn "$dir/opencode" "$link.$$" && mv -fT "$link.$$" "$link" || exit
fi
exec -a opencode2 "$link" "$@"
OPENCODE2_EOF
    chmod 755 /usr/local/bin/opencode2

    if ! su - "$CODE_USER" -c 'opencode2 --version' | grep -q '^opencode v2\.'; then
        log "ERROR: opencode2 does not run OpenCode v2 after installation."
        exit 1
    fi

    log "opencode2 $(su - "$CODE_USER" -c 'opencode2 --version')"
}

#######################################
# Install pi (AI coding agent)
# See: https://pi.dev
#
# Installed via the official install script from https://pi.dev/install.sh
#######################################
install_pi() {
    log "Installing pi..."

    # Install as the code user via the official installer. `set -o pipefail`
    # makes a failed curl actually trigger the retries — see install_claude_cli.
    local attempt
    for attempt in 1 2 3; do
        if su - "$CODE_USER" -c 'set -o pipefail; curl -fsSL https://pi.dev/install.sh | sh'; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: pi installation failed after 3 attempts."
            exit 1
        fi
        log "pi install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    # Ensure pi is available system-wide. The installer's managed launcher
    # lives in ~/.pi/agent/bin; fall back to the login PATH for other layouts
    # (PI_CODING_AGENT_DIR, PI_LEGACY_INSTALL's npm install).
    local PI_BIN="/home/$CODE_USER/.pi/agent/bin/pi"
    if [[ ! -x "$PI_BIN" ]]; then
        PI_BIN="$(su - "$CODE_USER" -c 'which pi' 2>/dev/null || true)"
    fi
    if [[ -z "$PI_BIN" ]]; then
        log "ERROR: pi binary not found in /home/$CODE_USER/.pi/agent/bin or on PATH after installation."
        exit 1
    fi
    ln -sf "$PI_BIN" /usr/local/bin/pi

    log "pi $(su - "$CODE_USER" -c 'pi --version' 2>/dev/null || echo 'installed')"
}

#######################################
# Install OpenAI Codex CLI using native installer
# See: https://developers.openai.com/codex/cli
#
# Not in the default agent set — opt in via [container.build]
# agents = ["claude", "codex"] before building (issue #698).
#######################################
install_codex() {
    log "Installing Codex CLI (native)..."

    # Run the native installer as the code user (with retries for transient
    # network failures). `set -o pipefail` inside the su login shell is
    # required for the retry to work at all: without it the pipeline's status
    # is sh's, and sh exits 0 on the empty stdin a failed curl leaves behind —
    # so a transient network failure would "succeed", skip the retries, and
    # hard-fail the build at the binary check below.
    local attempt
    for attempt in 1 2 3; do
        if su - "$CODE_USER" -c 'set -o pipefail; CODEX_NON_INTERACTIVE=1 curl -4 -fsSL https://chatgpt.com/codex/install.sh | sh'; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: Codex CLI installation failed after 3 attempts."
            exit 1
        fi
        log "Codex CLI install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    # Verify that the installer actually created the Codex CLI binary
    local CODEX_PATH="/home/$CODE_USER/.local/bin/codex"
    if [[ ! -x "$CODEX_PATH" ]]; then
        log "ERROR: Codex CLI binary not found at $CODEX_PATH after installation."
        log "Installation may have failed or installed to an unexpected location."
        exit 1
    fi

    # Create a global symlink so it's accessible system-wide
    ln -sf "$CODEX_PATH" /usr/local/bin/codex

    log "Codex CLI $(codex --version 2>/dev/null || echo 'installed')"

    # Smoke-check the resume grammar coi's codex integration depends on. coi
    # renders `codex resume <id> "$(cat prompt)"` (CodexTool.BuildCommandLaunch),
    # which requires the `resume` subcommand to accept a trailing [PROMPT]
    # positional. codex is unpinned (latest at build time), so fail the build
    # loudly if a release drops it — instead of silently shipping a broken
    # resume+prompt path (coi#755). Run as the code user (login shell, so codex
    # is on PATH with its HOME); --help is offline and needs no auth.
    local resume_help
    resume_help="$(su - "$CODE_USER" -c 'codex resume --help' 2>&1 || true)"
    if ! printf '%s' "$resume_help" | grep -qi '\[prompt\]'; then
        log "ERROR: 'codex resume' no longer advertises a [PROMPT] positional."
        log "coi's resume+prompt rendering (internal/tool/codex.go, coi#755) would break;"
        log "update CodexTool.BuildCommandLaunch to match the current codex grammar."
        exit 1
    fi
}

#######################################
# Install Oh My Pi (omp) using the native installer
# See: https://github.com/can1357/oh-my-pi
#
# Not in the default agent set — opt in via [container.build]
# agents = ["claude", "omp"] before building (issue #699).
#######################################
install_omp() {
    log "Installing omp..."

    # Install as the code user via the official installer. `set -o pipefail`
    # makes a failed curl actually trigger the retries — see install_pi.
    local attempt
    for attempt in 1 2 3; do
        if su - "$CODE_USER" -c 'set -o pipefail; curl -fsSL https://omp.sh/install | sh'; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: omp installation failed after 3 attempts."
            exit 1
        fi
        log "omp install failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    # Ensure omp is available system-wide for non-login/non-interactive shells
    local OMP_BIN
    OMP_BIN="$(su - "$CODE_USER" -c 'which omp' 2>/dev/null || true)"
    if [[ -z "$OMP_BIN" ]]; then
        log "ERROR: omp binary not found after installation."
        exit 1
    fi
    ln -sf "$OMP_BIN" /usr/local/bin/omp

    log "omp $(su - "$CODE_USER" -c 'omp --version' 2>/dev/null || echo 'installed')"
}

#######################################
# Install goose from its pinned release tarball
# See: https://goose-docs.ai
#
# Not in the default agent set — opt in via [container.build]
# agents = ["claude", "goose"] before building (issue #970).
#######################################
install_goose() {
    log "Installing goose $GOOSE_VERSION..."

    local GOOSE_ARCH GOOSE_SHA256
    case "$(uname -m)" in
        x86_64) GOOSE_ARCH="x86_64"; GOOSE_SHA256="$GOOSE_SHA256_X86_64" ;;
        aarch64|arm64) GOOSE_ARCH="aarch64"; GOOSE_SHA256="$GOOSE_SHA256_AARCH64" ;;
        *)
            log "ERROR: unsupported CPU architecture '$(uname -m)' for goose."
            exit 1
            ;;
    esac

    local URL="https://github.com/aaif-goose/goose/releases/download/${GOOSE_VERSION}/goose-${GOOSE_ARCH}-unknown-linux-gnu.tar.gz"
    local TMP_DIR
    TMP_DIR="$(mktemp -d)"
    local TARBALL="$TMP_DIR/goose.tar.gz"

    local attempt
    for attempt in 1 2 3; do
        if curl -fsSL -o "$TARBALL" "$URL"; then
            break
        fi
        if [ "$attempt" -eq 3 ]; then
            log "ERROR: goose download failed after 3 attempts."
            exit 1
        fi
        log "goose download failed (attempt $attempt/3), retrying in 10s..."
        sleep 10
    done

    if ! echo "$GOOSE_SHA256  $TARBALL" | sha256sum -c --quiet -; then
        log "ERROR: goose tarball sha256 mismatch (want $GOOSE_SHA256)."
        exit 1
    fi

    tar xzf "$TARBALL" -C "$TMP_DIR" ./goose
    install -m 0755 "$TMP_DIR/goose" /usr/local/bin/goose
    rm -rf "$TMP_DIR"

    # Lowest-precedence config: the user's copied ~/.config/goose/config.yaml
    # still wins. Any config file also skips goose's first-time setup.
    mkdir -p /etc/goose
    cat > /etc/goose/config.yaml << 'EOF'
GOOSE_TELEMETRY_ENABLED: false
GOOSE_DISABLE_KEYRING: true
EOF

    log "goose $(goose --version 2>/dev/null || echo 'installed')"
}

#######################################
# Install dummy (test stub for testing)
#######################################
install_dummy() {
    log "Installing dummy (test stub for testing)..."

    # dummy MUST be pushed to /tmp/dummy before running this script
    if [[ ! -f /tmp/dummy ]]; then
        log "ERROR: /tmp/dummy not found!"
        log "The dummy script must be pushed to the container before building."
        log "Make sure you're running the build from the project root directory."
        exit 1
    fi

    cp /tmp/dummy /usr/local/bin/dummy
    chmod +x /usr/local/bin/dummy
    rm /tmp/dummy
    log "dummy $(dummy --version 2>/dev/null || echo 'installed')"
}

#######################################
# Install Docker CE
#######################################
install_docker() {
    log "Installing Docker..."

    # Add Docker GPG key
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg

    # Add Docker repository
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null

    # Install Docker
    apt_get update -qq
    apt_get install -y -qq \
        docker-ce docker-ce-cli containerd.io \
        docker-buildx-plugin docker-compose-plugin

    # Add code user to docker group (belt-and-suspenders, may not be sufficient
    # on its own — see daemon config below for the reliable fix)
    usermod -aG docker "$CODE_USER"

    # Make the Docker socket accessible to the code user's PRIMARY group.
    #
    # Why: incus exec may not call initgroups() when --group is specified,
    # so supplementary groups (including 'docker') may not be active in the
    # session. The user's primary group ($CODE_USER, GID $CODE_UID) is always active
    # regardless of how the session was started.
    #
    # Two layers of config are needed:
    #
    # 1. daemon.json "group": "$CODE_USER" — Docker daemon chowns the socket to
    #    root:$CODE_USER on startup (works when Docker creates the socket itself).
    #
    # 2. docker.socket systemd drop-in SocketGroup=$CODE_USER — Ubuntu's Docker
    #    package uses systemd socket activation: systemd creates
    #    /var/run/docker.sock before the daemon starts using the group from
    #    the socket unit (default: docker). The daemon.json setting alone is
    #    not enough when systemd socket activation is in play; this drop-in
    #    ensures the socket is created with root:$CODE_USER (0660) from the start.
    #
    # "bip" and "default-address-pools" keep Docker's bridges off its default
    # 172.17-172.29 pool, which overlaps many corporate VPNs and cloud subnets.
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json << EOF
{
    "group": "$CODE_USER",
    "bip": "172.30.0.1/24",
    "default-address-pools": [
        {"base": "172.31.0.0/16", "size": 24}
    ]
}
EOF

    mkdir -p /etc/systemd/system/docker.socket.d
    cat > /etc/systemd/system/docker.socket.d/override.conf << EOF
[Socket]
SocketGroup=$CODE_USER
EOF

    # Start Docker on demand: docker.socket stays enabled, and the first
    # connection to it starts dockerd, which pulls in containerd. Enabled,
    # both daemons start on every boot, competing with the session start.
    # Not masked: a masked unit cannot be started by the socket.
    systemctl disable docker.service containerd.service

    log "Docker $(docker --version 2>/dev/null || echo 'installed')"
}

#######################################
# Install GitHub CLI
#######################################
install_github_cli() {
    log "Installing GitHub CLI..."

    # Add GitHub CLI GPG key
    curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | dd of=/usr/share/keyrings/githubcli-archive-keyring.gpg
    chmod go+r /usr/share/keyrings/githubcli-archive-keyring.gpg

    # Add GitHub CLI repository
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" | tee /etc/apt/sources.list.d/github-cli.list > /dev/null

    # Install
    apt_get update -qq
    apt_get install -y -qq gh

    log "GitHub CLI $(gh --version 2>/dev/null | head -1 || echo 'installed')"
}

#######################################
# Configure /tmp auto-cleanup
#
# Two rules keep /tmp from filling up without pulling files out from under
# long-running agents (Claude Code keeps its scratchpad and task output in
# /tmp and may not touch them for hours):
#   1. Age: files not used for 7 days (default) are removed by Ubuntu's daily
#      systemd-tmpfiles-clean.timer (stock is 30 days).
#   2. Size: every 15 minutes coi-tmp-cleanup measures /tmp (du walks the
#      whole tree, so not more often) and, once it holds more than 4 GiB
#      (default), removes the least recently used files until it holds
#      under half of that, so the next cleanup is not due at once. Files
#      used in the last hour are kept.
#
# coi rewrites both limits at each session start from [limits.disk]
# tmp_max_age and tmp_max_size (Manager.SetTmpCleanup).
#
# This complements the tmpfs size cap set by Coi for [limits.disk]
# tmpfs_size (with a smaller tmpfs, the tmpfs fills up first).
#######################################
configure_tmp_cleanup() {
    log "Configuring /tmp auto-cleanup..."

    # Age threshold. The 'D' type removes the directory contents but keeps
    # /tmp itself.
    cat > /etc/tmpfiles.d/coi-tmp-cleanup.conf << 'EOF'
# Coi: [limits.disk] tmp_max_age
D /tmp 1777 root root 7d
EOF

    # Enable the timer (it is masked in some minimal Ubuntu images)
    systemctl enable systemd-tmpfiles-clean.timer 2>/dev/null || true

    # Size threshold. Freed space is counted from allocated blocks (%b)
    # rather than measured again after each delete. TMP_MAX_BYTES=0 is off.
    echo "TMP_MAX_BYTES=$((4 << 30))" > /etc/default/coi-tmp-cleanup
    mkdir -p /usr/local/libexec
    cat > /usr/local/libexec/coi-tmp-cleanup << 'SCRIPT_EOF'
#!/bin/bash
high=${TMP_MAX_BYTES:-0} low=$((${TMP_MAX_BYTES:-0} / 2)) grace_min=60
[ "$high" -gt 0 ] || exit 0
used=$(du -sx -B1 /tmp 2>/dev/null | cut -f1)
[ "${used:-0}" -gt "$high" ] || exit 0
excess=$((used - low))
freed=0 count=0
while IFS=' ' read -r -d '' _ blocks path; do
    rm -f -- "$path" || continue
    freed=$((freed + blocks * 512)) count=$((count + 1))
    [ "$freed" -ge "$excess" ] && break
done < <(find /tmp -xdev -type f -amin +"$grace_min" \
    ! -path '/tmp/systemd-private-*' ! -path '/tmp/snap-private-tmp/*' \
    -printf '%A@ %b %p\0' 2>/dev/null | sort -zn)
echo "/tmp held $((used >> 20)) MiB: removed $count files, $((freed >> 20)) MiB"
SCRIPT_EOF
    chmod 755 /usr/local/libexec/coi-tmp-cleanup

    cat > /etc/systemd/system/coi-tmp-cleanup.service << 'UNIT_EOF'
[Unit]
Description=Free /tmp when it holds more than [limits.disk] tmp_max_size

[Service]
Type=oneshot
EnvironmentFile=-/etc/default/coi-tmp-cleanup
ExecStart=/usr/local/libexec/coi-tmp-cleanup
Nice=19
IOSchedulingClass=idle
UNIT_EOF

    cat > /etc/systemd/system/coi-tmp-cleanup.timer << 'UNIT_EOF'
[Unit]
Description=Check /tmp size every 15 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
UNIT_EOF
    systemctl enable coi-tmp-cleanup.timer

    # Ubuntu 25.10+ enables systemd's tmp.mount, a RAM-backed /tmp of 50% RAM.
    # It mounts over workspace paths under /tmp and over the sized tmp.mount
    # coi installs for [limits.disk] tmpfs_size. Keep /tmp disk-backed;
    # SetTmpfsSize replaces the mask with its own unit.
    systemctl mask tmp.mount ||
        { log "ERROR: could not mask tmp.mount"; exit 1; }

    log "/tmp cleanup configured (7d age threshold, 4 GiB size threshold)"
}

#######################################
# Configure tmux scrollback history and mouse
#
# `coi shell` runs the interactive session inside a tmux session so
# that an exit of the inner CLI (e.g. Ctrl-C out of opencode) does not
# tear down the shell. Tmux's default `history-limit` is 2000 lines,
# which silently truncates the beginning of long command outputs
# (e.g. `bin/setup` in a Rails app) so the user cannot scroll back to
# the start. Bump the default high enough to cover realistic build
# logs. Users who want a different value can override this by writing
# their own `~/.tmux.conf` — tmux loads it after `/etc/tmux.conf` so
# per-user settings always win.
#######################################
configure_tmux() {
    log "Configuring tmux..."

    cat > /etc/tmux.conf << 'EOF'
# Coi default: large scrollback so long build outputs (bin/setup, npm ci,
# cargo build, etc.) are fully retrievable. Override in ~/.tmux.conf —
# tmux loads the per-user file after this one, so your value wins.
set -g history-limit 50000

# Reduce escape-time from the default 500ms to 10ms so that the Escape key
# is delivered promptly to applications (e.g. vim, opencode) even when the
# container tmux is nested inside one or more outer tmux sessions on the
# host. With the default, each nesting layer adds up to 500ms of latency,
# making Esc feel completely broken. 10ms is enough to distinguish Esc from
# the start of an escape sequence without noticeable delay.
set -g escape-time 10

# Let tmux handle the mouse so the wheel scrolls the scrollback. With mouse
# off, many terminals send the wheel as Up/Down keys and the shell steps
# through its history instead. A plain drag selects in tmux copy mode; hold
# Shift (Option in some macOS terminals) for the terminal's own selection.
set -g mouse on

# The wheel goes to a pane in a mode or to a program that tracks the mouse,
# as in tmux's default. A full-screen program without mouse support gets
# Up/Down keys, 3 lines per notch, like a terminal's alternate scroll. So does
# a pager in the foreground that stays off the alternate screen (git log and
# systemctl run less with -X). Elsewhere wheel-up enters copy mode.
bind -n WheelUpPane {
    if -F '#{||:#{pane_in_mode},#{mouse_any_flag}}' { send -M } {
        if -F '#{alternate_on}' { send -N 3 Up } {
            if 'ps -o stat=,comm= -t #{pane_tty} | grep -qE "^[^ ]*[+] +(less|pager)$"' {
                send -N 3 Up
            } { copy-mode -e }
        }
    }
}
bind -n WheelDownPane {
    if -F '#{||:#{pane_in_mode},#{mouse_any_flag}}' { send -M } {
        if -F '#{alternate_on}' { send -N 3 Down } {
            if 'ps -o stat=,comm= -t #{pane_tty} | grep -qE "^[^ ]*[+] +(less|pager)$"' {
                send -N 3 Down
            }
        }
    }
}
EOF
    chmod 644 /etc/tmux.conf

    log "tmux configured: history-limit=50000, escape-time=10ms, mouse=on, wheel bindings in /etc/tmux.conf"
}

#######################################
# Cleanup
#######################################
# unset_build_apt_mirror: a build-time apt mirror (COI_APT_MIRROR) is a build
# speed-up, not part of the image — put the stock sources back so containers
# use the standard Ubuntu archive, and drop the backup copies.
unset_build_apt_mirror() {
    if [ "${APT_MIRROR_ACTIVE:-0}" = 1 ]; then
        restore_default_apt_sources
    fi
    rm -rf "${COI_APT_BACKUP_DIR:-/var/lib/coi/apt-sources-orig}"
}

cleanup() {
    log "Cleaning up..."
    unset_build_apt_mirror
    apt-get clean
    rm -rf /var/lib/apt/lists/*
    log "Cleanup complete"
}

#######################################
# Main
#######################################
# install_selected_agents installs the AI agents named in $COI_AGENTS (comma- or
# space-separated). When COI_AGENTS is unset/empty it installs the default agents,
# preserving the historical behavior (issue #454). codex (issue #698), omp and
# goose are supported but opt-in only — request them explicitly to include
# them. Unknown names are warned and skipped (coi validates the list host-side
# before build, so this is defense-in-depth).
install_selected_agents() {
    local agents="${COI_AGENTS:-claude opencode2 pi}"
    for agent in ${agents//,/ }; do
        case "$agent" in
            claude) install_claude_cli ;;
            opencode) install_opencode ;;
            opencode2) install_opencode2 ;;
            pi) install_pi ;;
            codex) install_codex ;;
            omp) install_omp ;;
            goose) install_goose ;;
            "") ;;
            *) log "WARNING: unknown agent '$agent' in COI_AGENTS, skipping" ;;
        esac
    done
}

#######################################
# Boot: own the network config and disable cloud-init (by default)
#
# The base is Ubuntu's cloud image, where cloud-init runs on EVERY boot and
# cloud-init-local is ordered before the network comes up — so each start of
# a coi container waits for it before DHCP can begin, and coi's network setup
# waits for that lease. coi containers don't need cloud-init: Incus sets the
# hostname, and the DHCP config below replaces the netplan file cloud-init
# would otherwise (re)generate. Keep it with [container.build] cloud_init =
# true (COI_CLOUD_INIT=1); in an existing container, re-enable it with
# `sudo rm /etc/cloud/cloud-init.disabled`.
#######################################
configure_boot() {
    log "Writing coi network config (eth0 DHCP)..."
    mkdir -p /etc/netplan
    if [[ ! -f /etc/netplan/01-coi-dhcp.yaml ]]; then
        cat > /etc/netplan/01-coi-dhcp.yaml <<'NETPLAN_EOF'
network:
  version: 2
  ethernets:
    eth0:
      dhcp4: true
      dhcp6: false
NETPLAN_EOF
    fi
    chmod 600 /etc/netplan/01-coi-dhcp.yaml

    if [[ "${COI_CLOUD_INIT:-}" == "1" ]]; then
        log "Keeping cloud-init enabled ([container.build] cloud_init = true)"
        rm -f /etc/cloud/cloud-init.disabled
        return
    fi
    if [[ -d /etc/cloud ]] || command -v cloud-init >/dev/null 2>&1; then
        log "Disabling cloud-init (faster container boot; set [container.build] cloud_init = true to keep it)..."
        mkdir -p /etc/cloud
        touch /etc/cloud/cloud-init.disabled
        # cloud-init rendered this for the BUILD container and would re-render
        # it per instance; disabled, it goes stale — and netplan merges it with
        # the eth0 entry above, so a leftover MAC match would keep every new
        # container from getting a lease. The coi file is the only config.
        rm -f /etc/netplan/50-cloud-init.yaml
    fi
}

main() {
    log "Starting coi image build..."

    configure_network_ipv4
    configure_apt_mirror
    configure_dns_if_needed
    install_base_dependencies
    disable_host_only_services
    remove_snapd
    install_nodejs
    create_code_user
    install_mise
    configure_mise_tools
    configure_hostname_fix
    configure_power_wrappers
    configure_tmp_cleanup
    configure_tmux
    configure_boot
    install_selected_agents
    install_dummy
    install_docker
    install_github_cli
    cleanup

    log "coi image build complete!"
}

main "$@"
