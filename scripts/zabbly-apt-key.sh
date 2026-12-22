#!/usr/bin/env bash
# Download Zabbly's apt signing key and install it at <dest> (as root, 0644)
# only when it is exactly the key with ZABBLY_KEY_FINGERPRINT: one primary key,
# that fingerprint. Used by scripts/lima-guest-setup.sh and the setup-incus
# action; install.sh carries its own copy of the check (it runs standalone).
#
# Usage: zabbly-apt-key.sh <dest>
# Exit:  0 key installed
#        1 the key could not be downloaded, or gpg is missing; nothing written
#          under /etc/apt (callers may fall back to Ubuntu's package on this
#          code only)
#        2 the key was downloaded but refused (wrong or several keys, or gpg
#          could not read it); nothing written under /etc/apt
set -euo pipefail

# Fingerprint of Zabbly's primary signing key, from the "Repository key" section
# of https://github.com/zabbly/incus (independent of pkgs.zabbly.com).
# Keep identical to install.sh (a test checks it). No override on purpose.
ZABBLY_KEY_FINGERPRINT="4EFC590696CB15B87C73A3AD82CC8797C838DCFD"

DEST="${1:?usage: zabbly-apt-key.sh <dest>}"

if ! command -v gpg >/dev/null 2>&1; then
    echo "ERROR: gpg is missing; cannot check the Zabbly signing key" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -m 700 "$TMP/gnupg"

if ! curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 10 --retry 2 --retry-delay 5 --max-filesize 1048576 \
        https://pkgs.zabbly.com/key.asc -o "$TMP/key.asc" 2>"$TMP/curl.err"; then
    echo "ERROR: could not download the Zabbly signing key: $(tr '\n' ' ' < "$TMP/curl.err")" >&2
    exit 1
fi

show_key() {  # prints gpg's colon listing of $1
    GNUPGHOME="$TMP/gnupg" gpg --batch --show-keys --with-colons "$1" 2>"$TMP/gpg.err"
}
primary_fpr() { awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10; exit}'; }

gpg_err=""
gpgout="$(show_key "$TMP/key.asc")" || gpg_err="gpg: $(tr '\n' ' ' < "$TMP/gpg.err")"
pubs="$(printf '%s\n' "$gpgout" | grep -c '^pub:' || true)"
found="$(printf '%s\n' "$gpgout" | primary_fpr)"
if [ -z "$gpg_err" ] && [ "$pubs" = "1" ] && [ "$found" = "$ZABBLY_KEY_FINGERPRINT" ]; then
    # Re-export the verified key and check the export again; that is what gets
    # installed, so apt reads only what was checked, not the downloaded bytes.
    if GNUPGHOME="$TMP/gnupg" gpg --batch --import "$TMP/key.asc" 2>"$TMP/gpg.err" &&
       GNUPGHOME="$TMP/gnupg" gpg --batch --armor --export "$ZABBLY_KEY_FINGERPRINT" > "$TMP/clean.asc" 2>>"$TMP/gpg.err"; then
        gpgout="$(show_key "$TMP/clean.asc")" || gpg_err="gpg: $(tr '\n' ' ' < "$TMP/gpg.err")"
        pubs="$(printf '%s\n' "$gpgout" | grep -c '^pub:' || true)"
        found="$(printf '%s\n' "$gpgout" | primary_fpr)"
    else
        gpg_err="gpg: $(tr '\n' ' ' < "$TMP/gpg.err")"
    fi
fi
if [ -n "$gpg_err" ] || [ "$pubs" != "1" ] || [ "$found" != "$ZABBLY_KEY_FINGERPRINT" ]; then
    echo "ERROR: refusing the Zabbly signing key: expected one key with fingerprint ${ZABBLY_KEY_FINGERPRINT}, found ${found:-no key} (${pubs} primary keys)${gpg_err:+ - $gpg_err}" >&2
    exit 2
fi

sudo mkdir -p "$(dirname "$DEST")"
sudo install -m 0644 "$TMP/clean.asc" "$DEST"
