#!/usr/bin/env bash
# The colour variables (escape codes only) go in printf format strings, as in
# Homebrew's installer.
# shellcheck disable=SC2059
# Coi installer for macOS: sets up a Lima VM that runs Coi, and a `coi`
# command on the Mac that forwards to it. Run with --help for usage.
#
# Coi needs Linux (Incus, nftables, Linux capabilities), so on a Mac it runs
# inside a Lima VM. This script:
#   1. checks macOS, free disk space and installs Lima with Homebrew,
#   2. creates (or reuses) a Lima VM named "coi": Ubuntu 24.04, native arch,
#      Apple Virtualization.framework (vz), your home folder (or
#      COI_VM_SHARE) shared writable at the same path over virtiofs,
#   3. runs the regular Linux install.sh inside the VM, unattended,
#   4. restarts the VM once so the incus-admin group is active, and builds
#      the coi image,
#   5. installs a `coi` command on the Mac that runs coi in the VM, in the
#      current directory.
#
# Written for the bash 3.2 that ships with macOS.
set -euo pipefail

REPO="coipond/coi"
VM_NAME="${COI_VM_NAME:-coi}"
# The Mac folder the VM sees, at the same path (as Lima sees it: unresolved).
SHARE="${COI_VM_SHARE:-$HOME}"
SHARE="${SHARE%/}"
BIN_DIR="${COI_BIN_DIR:-/usr/local/bin}"
WRAPPER="${BIN_DIR}/coi"
# Marker so we never overwrite or delete a `coi` we did not write.
WRAPPER_MARKER="# coi-macos-wrapper"
MIN_MACOS_MAJOR=13 # vz + virtiofs need macOS 13 (Ventura)
# Free space a new VM needs on the Mac: the raw Ubuntu disk (~3.5 GiB) plus
# Incus, the Coi image and room for containers. The VM disk is sparse.
MIN_FREE_GIB=15
# While steps run, stop when the Mac gets this low, before the VM's disk
# fills up and breaks (it does not recover well from that).
MIN_FREE_DURING_GIB=2
DISK_WATCH_INTERVAL="${COI_DISK_WATCH_INTERVAL:-5}"

ASSUME_YES=0
SKIP_BUILD=0
VERBOSE=0
ACTION="install"
LOG_FILE="${COI_LOG_FILE:-${HOME}/Library/Logs/coi-install-macos.log}"

# ---------------------------------------------------------------- UI
# Homebrew-style output: "==>" step headers, underlined Warning/Error labels,
# colours only on a terminal.

if [ -t 1 ]; then
    tty_escape() { printf "\033[%sm" "$1"; }
else
    tty_escape() { :; }
fi
tty_mkbold() { tty_escape "1;$1"; }
tty_blue="$(tty_mkbold 34)"
tty_green="$(tty_mkbold 32)"
tty_red="$(tty_mkbold 31)"
tty_yellow="$(tty_mkbold 33)"
tty_bold="$(tty_mkbold 39)"
tty_dim="$(tty_escape 2)"
tty_reset="$(tty_escape 0)"

ohai() { printf "${tty_blue}==>${tty_bold} %s${tty_reset}\n" "$*"; }
ok() { printf "${tty_green}✔${tty_reset} %s\n" "$*"; }
note() { printf "    %s\n" "$*"; }
warn() { printf "${tty_yellow}Warning${tty_reset}: %s\n" "$*" >&2; }
die() {
    printf "${tty_red}Error${tty_reset}: %s\n" "$*" >&2
    exit 1
}

SPIN_PID=""          # the running step, leader of its own process group
CURRENT_STEP=""      # its label, for the interrupt message
DISK_LOW=0
LOW_FREE_KIB=0
SUDO_KEEPALIVE_PID=""
CREATING_VM=0

# Stop the running step: its whole process group, so a step that is a shell
# function (and the limactl/ssh/curl it started) stops too.
stop_step() {
    [ -n "$SPIN_PID" ] || return 0
    kill -TERM -- "-$SPIN_PID" 2>/dev/null || kill -TERM "$SPIN_PID" 2>/dev/null || true
    wait "$SPIN_PID" 2>/dev/null || true
    SPIN_PID=""
}

start_sudo_keepalive() {
    local interval="${COI_SUDO_KEEPALIVE_INTERVAL:-60}" parent="$$"
    # Refresh the sudo timestamp until this script ends, so the sudo needed at
    # the end still works after a long VM setup (as Homebrew's installer does).
    # Off the script's output: its sleep outlives the kill in cleanup, and must not
    # hold a pipe like `| tee install.log` open after the installer ends.
    (while sleep "$interval"; do
        kill -0 "$parent" 2>/dev/null || exit 0
        sudo -n -v 2>/dev/null || exit 0
    done) </dev/null >/dev/null 2>&1 &
    SUDO_KEEPALIVE_PID=$!
}

cleanup() {
    stop_step
    if [ -n "$SUDO_KEEPALIVE_PID" ]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
        SUDO_KEEPALIVE_PID=""
    fi
    [ -t 1 ] && printf "\033[?25h" # show the cursor again
    return 0
}

on_interrupt() {
    trap - INT TERM
    stop_step
    [ -t 1 ] && printf "\r\033[K"
    if [ -n "$CURRENT_STEP" ]; then
        printf "${tty_red}✘${tty_reset} %s ${tty_dim}(interrupted)${tty_reset}\n" "$CURRENT_STEP"
    fi
    if [ "$CREATING_VM" = "1" ]; then
        # The VM was being created: do not leave half of it behind.
        limactl delete --force "$VM_NAME" >/dev/null 2>&1 || true
    fi
    cleanup
    echo
    printf "${tty_red}Error${tty_reset}: %s\n" "Interrupted." >&2
    exit 130
}
trap cleanup EXIT
trap on_interrupt INT TERM

fmt_secs() {
    local s="$1"
    if [ "$s" -ge 60 ]; then echo "$((s / 60))m $((s % 60))s"; else echo "${s}s"; fi
}

free_kib() { df -Pk "$HOME" 2>/dev/null | awk 'NR == 2 {print $4}'; }

gib() { # gib KIB: "3.4"
    awk -v k="$1" 'BEGIN {printf "%.1f", k / 1048576}'
}

# disk_low: true when the Mac is below MIN_FREE_DURING_GIB.
disk_low() {
    local kib
    kib="$(free_kib)"
    [ -n "$kib" ] || return 1
    LOW_FREE_KIB="$kib"
    [ "$kib" -lt $((MIN_FREE_DURING_GIB * 1024 * 1024)) ]
}

# The disk ran low during a step, which was stopped: explain and exit.
disk_full_exit() {
    printf "${tty_red}Error${tty_reset}: %s\n" "Your Mac is almost out of disk space ($(gib "$LOW_FREE_KIB") GiB free), so the install stopped before the VM's disk filled up and broke." >&2
    if [ "$CREATING_VM" = "1" ]; then
        limactl delete --force "$VM_NAME" >/dev/null 2>&1 || true
        note "Free some space (the VM needs about ${MIN_FREE_GIB} GiB), then re-run install-macos.sh." >&2
    else
        note "Free some space, then re-run install-macos.sh: it reuses the VM and picks up where it stopped." >&2
        note "To start over instead: install-macos.sh uninstall" >&2
    fi
    note "Memory the VM uses can also make macOS swap to disk; a smaller VM helps (COI_VM_MEMORY=4)." >&2
    exit 1
}

# fail MESSAGE: an error once the VM exists; says how to go on.
fail() {
    printf "${tty_red}Error${tty_reset}: %s\n" "$1" >&2
    note "Fix the problem above, then re-run install-macos.sh: it reuses the VM and picks up where it stopped." >&2
    note "To start over instead: install-macos.sh uninstall" >&2
    exit 1
}

ESC="$(printf '\033')"

# latest_line FILE MAXLEN: the last line FILE's command printed, as plain
# ASCII (no colour codes, no emoji: those are double width and would break the
# width maths), cut to MAXLEN characters. Progress bars rewrite their line
# with \r: the text after the last \r is what is on screen.
latest_line() {
    tail -n 3 "$1" 2>/dev/null | tr '\r' '\n' | sed "s/${ESC}\[[0-9;?]*[a-zA-Z]//g" |
        LC_ALL=C tr -cd '\11\12\40-\176' | tr '\t' ' ' | sed 's/  */ /g; s/^ //; s/ $//' |
        awk 'NF {line = $0} END {print line}' | cut -c "1-$2"
}

term_cols() {
    local c="${COLUMNS:-}"
    case "$c" in "" | *[!0-9]*) c="$(tput cols 2>/dev/null || true)" ;; esac
    case "$c" in "" | *[!0-9]* | 0) c=80 ;; esac
    echo "$c"
}

# run_step LABEL COMMAND...
# Runs a long command in the background, in its own process group, while
# watching the Mac's free disk space. On a terminal it shows a spinner, and
# the output goes to $LOG_FILE (shown only if the step fails); with
# --verbose, or with no terminal, the output streams under a "==>" header.
run_step() {
    local label="$1" rc=0 started="$SECONDS" out streaming=0
    shift
    # Each step writes to its own file, appended to $LOG_FILE afterwards, so a
    # failure shows this step's output and not an earlier run's.
    out="$(mktemp)"
    CURRENT_STEP="$label"
    if [ "$VERBOSE" = "1" ] || [ ! -t 1 ]; then
        streaming=1
        ohai "$label"
    fi

    # set -m: the step gets its own process group, which stop_step kills.
    # </dev/null: under `curl | bash` stdin is this script itself.
    set -m
    "$@" >"$out" 2>&1 </dev/null &
    SPIN_PID=$!
    set +m

    local frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏) i=0 shown=0 size cols elapsed room log=""
    cols="$(term_cols)"
    local next_check=$((SECONDS + DISK_WATCH_INTERVAL))
    [ "$streaming" = "1" ] || printf "\033[?25l" # hide the cursor while spinning
    while kill -0 "$SPIN_PID" 2>/dev/null; do
        if [ "$streaming" = "1" ]; then
            size="$(wc -c <"$out" | tr -d ' ')"
            if [ "$size" -gt "$shown" ]; then
                tail -c +"$((shown + 1))" "$out" | head -c "$((size - shown))"
                shown="$size"
            fi
            sleep 0.2
        else
            elapsed="$(fmt_secs $((SECONDS - started)))"
            # The step's latest output, dimmed after the label, so it is visible
            # whether the step is moving or stuck. Refreshed twice a second.
            # Width: frame, space, label, space, time, two spaces, log; one
            # column spare so the line never wraps.
            room=$((cols - ${#label} - ${#elapsed} - 6))
            if [ "$room" -lt 10 ]; then
                log=""
            elif [ $((i % 5)) -eq 0 ]; then
                log="$(latest_line "$out" "$room")"
            fi
            if [ -n "$log" ]; then
                printf "\r${tty_blue}%s${tty_reset} ${tty_bold}%s${tty_reset} ${tty_dim}%s${tty_reset}  ${tty_dim}%s${tty_reset}\033[K" \
                    "${frames[i % 10]}" "$label" "$elapsed" "$log"
            else
                printf "\r${tty_blue}%s${tty_reset} ${tty_bold}%s${tty_reset} ${tty_dim}%s${tty_reset}\033[K" \
                    "${frames[i % 10]}" "$label" "$elapsed"
            fi
            i=$((i + 1))
            sleep 0.1
        fi
        if [ "$SECONDS" -ge "$next_check" ]; then
            next_check=$((SECONDS + DISK_WATCH_INTERVAL))
            if disk_low; then
                DISK_LOW=1
                stop_step
                break
            fi
        fi
    done
    if [ "$DISK_LOW" = "1" ]; then
        rc=1
    else
        wait "$SPIN_PID" || rc=$?
    fi
    SPIN_PID=""
    if [ "$streaming" = "1" ]; then
        tail -c +"$((shown + 1))" "$out"
    else
        printf "\r\033[K\033[?25h"
    fi
    CURRENT_STEP=""
    { printf "\n==> %s\n$ %s\n" "$label" "$*"; cat "$out"; } >>"$LOG_FILE" 2>/dev/null || true

    local took
    took="$(fmt_secs $((SECONDS - started)))"
    if [ "$rc" -eq 0 ]; then
        rm -f "$out"
        printf "${tty_green}✔${tty_reset} %s ${tty_dim}(%s)${tty_reset}\n" "$label" "$took"
        return 0
    fi
    printf "${tty_red}✘${tty_reset} %s ${tty_dim}(%s)${tty_reset}\n" "$label" "$took"
    if [ "$DISK_LOW" = "1" ]; then
        rm -f "$out"
        disk_full_exit
    fi
    # Lima logs logrus lines; its fatal message is the one that explains.
    local fatal
    fatal="$(grep -o 'level=fatal msg=.*' "$out" | tail -n 1 | sed 's/^level=fatal msg=//; s/^"//; s/"$//')"
    if [ -n "$fatal" ]; then
        printf "    ${tty_red}%s${tty_reset}\n" "$fatal"
    elif [ "$streaming" != "1" ]; then
        echo "${tty_dim}--- last lines of the output ---${tty_reset}"
        tail -n 20 "$out" | sed 's/^/    /'
    fi
    rm -f "$out"
    return "$rc"
}

# Kept in the script body (not read from $0) so it also works under curl | bash.
usage() {
    cat <<'USAGE'
Coi installer for macOS: runs Coi in a Lima VM and installs a `coi` command
on the Mac that forwards to it, in the current directory.

Usage:
  install-macos.sh [install]      set up or update (default)
  install-macos.sh status         show the VM and the coi command
  install-macos.sh uninstall      delete the VM and the coi command

Options:
  -y, --yes        do not stop to confirm the plan (unattended)
  --skip-build     do not run `coi build` at the end
  -v, --verbose    stream every command's output instead of spinners
  -h, --help       show this help

Environment:
  COI_VM_NAME      Lima instance name                 (default: coi)
  COI_VM_CPUS      vCPUs                              (default: half the Mac's, 2..8)
  COI_VM_MEMORY    memory in GiB                      (default: a quarter of the Mac's, 4..16)
  COI_VM_DISK      disk in GiB                        (default: 60)
  COI_VM_SHARE     the Mac folder the VM can see, read-write, at the same
                   path; projects must be under it    (default: your home folder)
  COI_VM_TYPE      Lima vmType                        (default: vz; Linux CI uses qemu)
  COI_BIN_DIR      where the Mac-side coi goes        (default: /usr/local/bin)
  COI_VERSION      coi release to install in the VM   (default: latest)
  COI_INSTALL_URL  Linux installer to run in the VM   (default: install.sh next to
                   this script if the VM can see it, else the one on GitHub master)
  COI_SKIP_DISK_CHECK=1  create the VM even with less than 15 GiB free
  COI_LOG_FILE     install log    (default: ~/Library/Logs/coi-install-macos.log)

The VM size, type and shared folder apply when the VM is created.
USAGE
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            install | status | uninstall) ACTION="$1" ;;
            -y | --yes) ASSUME_YES=1 ;;
            --skip-build) SKIP_BUILD=1 ;;
            -v | --verbose) VERBOSE=1 ;;
            -h | --help)
                usage
                exit 0
                ;;
            *) die "Unknown argument: $1 (see --help)" ;;
        esac
        shift
    done
}

# ---------------------------------------------------------------- checks

check_macos() {
    [ "$(uname -s)" = "Darwin" ] || die "This installer is for macOS. On Linux, use install.sh."

    MACOS_VERSION="$(sw_vers -productVersion)"
    if [ "${MACOS_VERSION%%.*}" -lt "$MIN_MACOS_MAJOR" ]; then
        die "macOS $MACOS_VERSION is too old: macOS ${MIN_MACOS_MAJOR} or newer is needed for the vz VM type."
    fi

    case "$(uname -m)" in
        arm64) LIMA_ARCH="aarch64"; IMG_ARCH="arm64" ;;
        x86_64) LIMA_ARCH="x86_64"; IMG_ARCH="amd64" ;;
        *) die "Unsupported CPU: $(uname -m)" ;;
    esac
}

check_free_space() {
    local free_gib
    free_gib="$(($(df -Pk "$HOME" | awk 'NR == 2 {print $4}') / 1024 / 1024))"
    [ "$free_gib" -ge "$MIN_FREE_GIB" ] && return 0
    [ "${COI_SKIP_DISK_CHECK:-0}" = "1" ] && {
        warn "Only ${free_gib} GiB free; continuing because COI_SKIP_DISK_CHECK=1."
        return 0
    }
    die "Only ${free_gib} GiB free on this Mac; the VM needs at least ${MIN_FREE_GIB} GiB. Free some space and re-run (or set COI_SKIP_DISK_CHECK=1)."
}

check_share() {
    [ -d "$SHARE" ] || die "COI_VM_SHARE=${SHARE} is not a folder."
    case "$SHARE" in
        /*) ;;
        *) die "COI_VM_SHARE must be an absolute path (got: ${SHARE})." ;;
    esac
}

# share_path DIR: DIR (resolved) as the VM sees it, under $SHARE; fails when
# DIR is outside the shared folder. Handles a symlinked home or share.
share_path() {
    local dir="$1" share_real
    share_real="$(cd "$SHARE" 2>/dev/null && pwd -P)" || return 1
    case "$dir/" in
        "$share_real"/*) echo "${SHARE}${dir#"$share_real"}" ;;
        *) return 1 ;;
    esac
}

have_lima() { command -v limactl >/dev/null 2>&1; }

# Press RETURN to go on, anything else aborts (Homebrew's wait_for_user).
wait_for_user() {
    [ "$ASSUME_YES" = "1" ] && return 0
    if ! { true </dev/tty; } 2>/dev/null; then
        die "No terminal to confirm on: re-run with --yes."
    fi
    local c
    echo
    printf "Press ${tty_bold}RETURN${tty_reset}/${tty_bold}ENTER${tty_reset} to continue or any other key to abort: "
    IFS= read -r -s -n 1 c </dev/tty || c="x"
    echo
    [ -z "$c" ] || die "Aborted."
}

# ---------------------------------------------------------------- VM

# Output is captured before matching: "cmd | grep -q" under pipefail fails at
# random when grep exits before cmd has written everything (SIGPIPE).
vm_exists() {
    local names
    have_lima || return 1
    names="$(limactl list -q 2>/dev/null || true)"
    grep -qx -- "$VM_NAME" <<<"$names"
}

vm_status() {
    limactl list --format '{{.Status}}' "$VM_NAME" 2>/dev/null | head -n1
}

clamp() { # clamp VALUE MIN MAX
    local v="$1"
    if [ "$v" -lt "$2" ]; then v="$2"; fi
    if [ "$v" -gt "$3" ]; then v="$3"; fi
    echo "$v"
}

require_number() { # require_number NAME VALUE
    case "$2" in
        "" | *[!0-9]* | 0*) die "$1 must be a whole number (got: $2)." ;;
    esac
}

vm_resources() {
    local ncpu mem_gib
    [ -z "${COI_VM_CPUS+x}" ] || require_number COI_VM_CPUS "$COI_VM_CPUS"
    [ -z "${COI_VM_MEMORY+x}" ] || require_number COI_VM_MEMORY "$COI_VM_MEMORY"
    [ -z "${COI_VM_DISK+x}" ] || require_number COI_VM_DISK "$COI_VM_DISK"
    ncpu="$(sysctl -n hw.ncpu)"
    mem_gib="$(($(sysctl -n hw.memsize) / 1024 / 1024 / 1024))"
    VM_CPUS="${COI_VM_CPUS:-$(clamp $((ncpu / 2)) 2 8)}"
    # A quarter of the Mac's memory: the VM tends to keep what it is given
    # (Linux fills spare memory with file cache), and a bigger share makes
    # macOS swap to disk.
    VM_MEMORY="${COI_VM_MEMORY:-$(clamp $((mem_gib / 4)) 4 16)}"
    VM_DISK="${COI_VM_DISK:-60}"
    VM_TYPE="${COI_VM_TYPE:-vz}"
}

write_template() {
    local MOUNT_LOCATION="~"
    [ "$SHARE" = "${HOME%/}" ] || MOUNT_LOCATION="$SHARE"
    cat >"$1" <<EOF
# Lima VM for Coi on macOS, written by install-macos.sh.
# Coi runs Incus containers inside this VM; the shared folder has the same
# path on the Mac and in the VM, so project paths match.
vmType: ${VM_TYPE}
arch: ${LIMA_ARCH}
images:
  - location: "https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-${IMG_ARCH}.img"
    arch: ${LIMA_ARCH}
cpus: ${VM_CPUS}
memory: "${VM_MEMORY}GiB"
disk: "${VM_DISK}GiB"
mountType: virtiofs
mounts:
  # Writable: the agent edits your project files through /workspace.
  - location: "${MOUNT_LOCATION}"
    writable: true
# Incus replaces containerd; skip Lima's containerd provisioning.
containerd:
  system: false
  user: false
EOF
}

create_vm() {
    local tmpdir rc=0
    tmpdir="$(mktemp -d)"
    write_template "${tmpdir}/${VM_NAME}.yaml"
    CREATING_VM=1
    run_step "Creating Lima VM '${VM_NAME}' (downloads Ubuntu 24.04, ~600 MB)" \
        limactl start --tty=false --name="$VM_NAME" "${tmpdir}/${VM_NAME}.yaml" || rc=$?
    CREATING_VM=0
    rm -rf "$tmpdir"
    if [ "$rc" -ne 0 ]; then
        # Do not leave a half-created VM that the next run would try to reuse.
        limactl delete --force "$VM_NAME" >/dev/null 2>&1 || true
        die "Could not create the VM. Details: ${LOG_FILE}"
    fi
}

ensure_vm_running() {
    [ "$(vm_status)" = "Running" ] && return 0
    run_step "Starting Lima VM '${VM_NAME}'" limactl start --tty=false "$VM_NAME" ||
        fail "Could not start the VM. Details: ${LOG_FILE}"
}

# Run a command in the VM. Lima shell-quotes the arguments.
in_vm() {
    limactl shell --workdir / "$VM_NAME" "$@" </dev/null
}

# ---------------------------------------------------------------- coi in VM

# Which Linux installer the VM runs. A checkout's own install.sh is preferred
# when the VM can see it (under the shared folder), so a development checkout
# installs with its own installer.
installer_source() {
    if [ -n "${COI_INSTALL_URL:-}" ]; then
        echo "url:${COI_INSTALL_URL}"
        return
    fi
    local src="${BASH_SOURCE[0]:-}" dir vm_dir
    if [ -n "$src" ] && [ -f "$src" ]; then
        dir="$(cd "$(dirname "$src")" && pwd -P)"
        if [ -f "$dir/install.sh" ] && vm_dir="$(share_path "$dir")"; then
            echo "file:$vm_dir/install.sh"
            return
        fi
    fi
    echo "url:https://raw.githubusercontent.com/${REPO}/master/install.sh"
}

guest_install() {
    local source="$1"
    # COI_VERSION, not a generic VERSION some other tool may have exported.
    local env_args=(NONINTERACTIVE=1 COI_ASSUME_YES=1 VERSION="${COI_VERSION:-latest}")
    case "$source" in
        file:*)
            in_vm env "${env_args[@]}" bash "${source#file:}"
            ;;
        url:*)
            # Single quotes on purpose: the script and its $1/$@ expand in the VM.
            # shellcheck disable=SC2016
            in_vm bash -c 'set -euo pipefail
                tmp="$(mktemp)"; trap "rm -f \"$tmp\"" EXIT
                curl -fsSL "$1" -o "$tmp"
                shift
                env "$@" bash "$tmp"' _ "${source#url:}" "${env_args[@]}"
            ;;
    esac
}

restart_vm() {
    limactl stop "$VM_NAME" && limactl start --tty=false "$VM_NAME"
}

install_coi_in_vm() {
    run_step "Installing Incus and Coi in the VM" guest_install "$(installer_source)" ||
        fail "Installing Coi in the VM failed. Details: ${LOG_FILE}"

    # Group membership (incus-admin) only applies to new logins, and Lima
    # reuses one SSH connection; a restart gives every later `coi` call a
    # fresh session with the group active.
    run_step "Restarting the VM to activate the incus-admin group" restart_vm ||
        fail "Could not restart the VM. Details: ${LOG_FILE}"
    local groups
    groups="$(in_vm id -nG 2>/dev/null || true)"
    case " $groups " in
        *" incus-admin "*) ;;
        *) warn "The incus-admin group is not active in the VM. Try: limactl stop ${VM_NAME} && limactl start ${VM_NAME}" ;;
    esac
}

BUILD_FAILED=0
build_image() {
    if [ "$SKIP_BUILD" = "1" ]; then
        return
    fi
    run_step "Building the Coi image (takes a few minutes the first time)" in_vm coi build ||
        BUILD_FAILED=1
}

# ---------------------------------------------------------------- Mac wrapper

wrapper_is_ours() {
    [ -e "$WRAPPER" ] && grep -q "$WRAPPER_MARKER" "$WRAPPER" 2>/dev/null
}

write_wrapper_to() {
    local limactl_path preserve="" label
    limactl_path="$(command -v limactl)"
    # Pass the Mac's environment (COI_* settings, API keys) to coi in the VM,
    # as coi gets it on Linux; Lima's blocklist keeps out PATH, HOME and co.
    local help
    help="$(limactl shell --help 2>/dev/null || true)"
    if grep -q -- '--preserve-env' <<<"$help"; then
        preserve="--preserve-env "
    fi
    label="$SHARE"
    [ "$SHARE" != "${HOME%/}" ] || label="your home folder"
    cat >"$1" <<EOF
#!/usr/bin/env bash
${WRAPPER_MARKER} (written by install-macos.sh; re-run it to update)
# Runs coi inside the '${VM_NAME}' Lima VM, in the same directory as on the Mac.
set -euo pipefail
VM="\${COI_VM_NAME:-${VM_NAME}}"
SHARE="${SHARE}"

# The path found at install time, so coi works with a minimal PATH (IDEs,
# launchd, cron) that lacks Homebrew's bin folder.
LIMACTL="${limactl_path}"
if [ ! -x "\$LIMACTL" ]; then
    LIMACTL="\$(command -v limactl || true)"
fi
if [ -z "\$LIMACTL" ]; then
    echo "coi: limactl not found; install Lima (brew install lima) or re-run install-macos.sh" >&2
    exit 1
fi

status="\$("\$LIMACTL" list --format '{{.Status}}' "\$VM" 2>/dev/null | head -n1 || true)"
case "\$status" in
    Running) ;;
    "") echo "coi: Lima VM '\$VM' not found; run install-macos.sh" >&2; exit 1 ;;
    *)
        echo "coi: starting Lima VM '\$VM'..." >&2
        if ! out="\$("\$LIMACTL" start --tty=false "\$VM" 2>&1)"; then
            echo "coi: could not start Lima VM '\$VM':" >&2
            reason="\$(printf '%s\n' "\$out" | grep -o 'level=fatal msg=.*' | tail -n 1 | sed 's/^level=fatal msg=//; s/^"//; s/"\$//')"
            if [ -n "\$reason" ]; then echo "     \$reason" >&2; else printf '%s\n' "\$out" | tail -n 5 >&2; fi
            exit 1
        fi
        ;;
esac

# Only \$SHARE is shared with the VM, at the same path. Outside it the VM cannot
# see this directory, and coi would mount the wrong folder as /workspace.
dir="\$(pwd -P)"
share_real="\$(cd "\$SHARE" 2>/dev/null && pwd -P || echo "\$SHARE")"
case "\$dir/" in
    "\$share_real"/*) dir="\$SHARE\${dir#"\$share_real"}" ;;
    *)
        echo "coi: \$dir is outside ${label}, which is all the VM can see." >&2
        echo "     cd into a project under \$SHARE." >&2
        exit 1
        ;;
esac

# coi health in the VM sees only the VM's sparse disk; pass the Mac's free
# space (KiB) so it can report the real limit (reaches the VM with
# --preserve-env).
COI_HOST_DISK_FREE_KIB="\$(df -Pk "\$HOME" 2>/dev/null | awk 'NR == 2 {print \$4}' || true)"
export COI_HOST_DISK_FREE_KIB

exec "\$LIMACTL" shell ${preserve}--workdir "\$dir" "\$VM" coi "\$@"
EOF
    chmod 0755 "$1"
}

wrapper_needs_sudo() {
    ! { [ -d "$BIN_DIR" ] && [ -w "$BIN_DIR" ]; }
}

WRAPPER_INSTALLED=0
install_wrapper() {
    if [ -e "$WRAPPER" ] && ! wrapper_is_ours; then
        warn "${WRAPPER} exists and was not written by this installer; leaving it alone."
        note "Set COI_BIN_DIR to another folder to install the coi command there."
        return
    fi
    local tmp
    tmp="$(mktemp)"
    write_wrapper_to "$tmp"
    if wrapper_needs_sudo; then
        sudo mkdir -p "$BIN_DIR"
        sudo install -m 0755 "$tmp" "$WRAPPER"
        rm -f "$tmp"
    else
        mv "$tmp" "$WRAPPER"
    fi
    WRAPPER_INSTALLED=1
    ok "Installed ${WRAPPER}"
}

# ---------------------------------------------------------------- actions

do_install() {
    check_macos
    check_share
    mkdir -p "$(dirname "$LOG_FILE")"
    printf "\n===== install-macos.sh %s =====\n" "$(date)" >>"$LOG_FILE"

    # Work out the plan first, then show it, like Homebrew's installer.
    local need_lima=0 need_vm=0
    have_lima || need_lima=1
    vm_exists || need_vm=1
    if [ "$need_lima" = "1" ] && ! command -v brew >/dev/null 2>&1; then
        die "Lima is not installed and Homebrew is missing. Install Homebrew (https://brew.sh) or Lima (https://lima-vm.io), then re-run."
    fi
    vm_resources
    if [ "$need_vm" = "1" ]; then check_free_space; fi

    if wrapper_needs_sudo && [ ! -e "$WRAPPER" ]; then
        ohai "Checking for \`sudo\` access (needed to write ${BIN_DIR})..."
        sudo -v || die "Need sudo access to write ${BIN_DIR} (or set COI_BIN_DIR)."
        start_sudo_keepalive
    fi

    ohai "This script will install:"
    echo "${WRAPPER}"
    echo "${HOME}/.lima/${VM_NAME}"
    if [ "$need_lima" = "1" ]; then
        ohai "The following new formula will be installed by Homebrew:"
        echo "lima"
    fi
    if [ "$need_vm" = "1" ]; then
        ohai "The following Lima VM will be created:"
        echo "${VM_NAME}: Ubuntu 24.04 (${IMG_ARCH}), ${VM_CPUS} CPUs, ${VM_MEMORY} GiB RAM, ${VM_DISK} GiB disk"
        echo "Shares ${SHARE} read-write at the same path"
    else
        ohai "The existing Lima VM '${VM_NAME}' will be reused and Coi updated in it."
    fi
    ohai "Inside the VM, Coi's Linux installer will set up:"
    echo "Incus, a storage pool, nftables, and the coi command"
    [ "$SKIP_BUILD" = "1" ] || echo "the Coi container image (coi build)"

    wait_for_user
    echo

    ok "macOS ${MACOS_VERSION} ($(uname -m))"
    if [ "$need_lima" = "1" ]; then
        run_step "Installing Lima with Homebrew" brew install lima || die "brew install lima failed. Details: ${LOG_FILE}"
    fi
    ok "Lima $(limactl --version 2>/dev/null | awk '{print $NF}')"

    if [ "$need_vm" = "1" ]; then create_vm; else ensure_vm_running; fi
    install_coi_in_vm
    build_image
    install_wrapper

    if [ "$BUILD_FAILED" = "1" ]; then
        # The VM and the coi command work; only the image is missing.
        local retry="coi build"
        [ "$WRAPPER_INSTALLED" = "1" ] || retry="limactl shell ${VM_NAME} coi build"
        echo
        printf "${tty_red}Error${tty_reset}: %s\n" "Building the Coi image failed (output above). The VM and the coi command are installed." >&2
        note "Retry the build with: ${retry}   (coi health shows what is wrong)" >&2
        note "Or re-run install-macos.sh; to start over: install-macos.sh uninstall" >&2
        exit 1
    fi

    echo
    printf "${tty_green}==>${tty_bold} Installation successful!${tty_reset}\n"
    echo
    # With a foreign coi in the way, name a command that reaches the VM.
    local coi_cmd="coi" where="your home folder"
    [ "$WRAPPER_INSTALLED" = "1" ] || coi_cmd="limactl shell --workdir \"\$PWD\" ${VM_NAME} coi"
    [ "$SHARE" = "${HOME%/}" ] || where="$SHARE"
    ohai "Next steps:"
    echo "- Start a session from any project under ${where}:"
    echo "    ${tty_bold}cd ~/projects/my-app && ${coi_cmd} shell${tty_reset}"
    [ "$SKIP_BUILD" != "1" ] || echo "- Build the image first:  ${tty_bold}${coi_cmd} build${tty_reset}"
    echo "- Check the setup:        ${tty_bold}${coi_cmd} health${tty_reset}"
    echo "- Open a shell in the VM: ${tty_bold}limactl shell ${VM_NAME}${tty_reset}"
    echo "- Stop the VM:            ${tty_bold}limactl stop ${VM_NAME}${tty_reset} (coi starts it again when needed)"
    echo "- Remove everything:      ${tty_bold}install-macos.sh uninstall${tty_reset}"
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *) echo "- Add ${BIN_DIR} to your PATH to use the coi command" ;;
    esac
    echo
    echo "${tty_dim}Install log: ${LOG_FILE}${tty_reset}"
}

do_status() {
    check_macos
    ohai "Coi on macOS"
    if ! have_lima; then
        warn "Lima is not installed"
    elif vm_exists; then
        ok "Lima VM '${VM_NAME}': $(vm_status)"
        if [ "$(vm_status)" = "Running" ]; then
            local v
            if v="$(in_vm coi version 2>/dev/null | head -n1)"; then ok "$v"; else warn "coi is not installed in the VM"; fi
        fi
    else
        warn "Lima VM '${VM_NAME}' does not exist"
    fi
    if wrapper_is_ours; then ok "Wrapper: ${WRAPPER}"; else warn "Wrapper not installed at ${WRAPPER}"; fi
}

do_uninstall() {
    check_macos
    ohai "This script will remove:"
    vm_exists && echo "${HOME}/.lima/${VM_NAME} (the VM, with all Coi containers and images in it)"
    wrapper_is_ours && echo "${WRAPPER}"
    echo "Files in your home folder are not touched; Lima itself stays installed."
    wait_for_user
    echo

    if vm_exists; then
        run_step "Deleting Lima VM '${VM_NAME}'" limactl delete --force "$VM_NAME" ||
            die "Could not delete the VM. Details: ${LOG_FILE}"
    fi
    if wrapper_is_ours; then
        if wrapper_needs_sudo; then sudo rm -f "$WRAPPER"; else rm -f "$WRAPPER"; fi
        ok "Removed ${WRAPPER}"
    fi
    echo
    printf "${tty_green}==>${tty_bold} Uninstall successful!${tty_reset}\n"
    echo "To remove Lima too: ${tty_bold}brew uninstall lima${tty_reset}"
}

main() {
    parse_args "$@"
    case "$ACTION" in
        install) do_install ;;
        status) do_status ;;
        uninstall) do_uninstall ;;
    esac
}

main "$@"
