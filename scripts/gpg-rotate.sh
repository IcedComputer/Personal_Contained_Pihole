#!/bin/bash
#
# Protected OpenPGP Key Rotation
# File: gpg-rotate.sh
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 1.0.1
#
# Description: Two-stage rotation of the managed OpenPGP certificate and passphrase.
#              Prepares replacement keys before recipient migration
#              Activates the replacement, revokes the old key, and retains history
#
# Usage: sudo bash /scripts/Finished/gpg-rotate.sh COMMAND
#
# Commands:
#   prepare    Generate a protected replacement and export its public key
#   activate   Activate the replacement after recipients have migrated
#   help       Show usage and recovery guidance
#
# Examples:
#   sudo bash /scripts/Finished/gpg-rotate.sh prepare
#   sudo bash /scripts/Finished/gpg-rotate.sh activate
#
# Installed as /scripts/Finished/gpg-rotate.sh.
#

set +x
set -Eeuo pipefail
umask 077

readonly FINISHED="/scripts/Finished"
readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

rotation_error() {
    printf 'GPG ROTATION ERROR: %s\n' "$*" >&2
}

rotation_fingerprint_file() {
    local fingerprint
    [[ -f "$1" ]] && gpg_credentials_private_path "$1" 600 || {
        rotation_error "Missing or unsafe rotation fingerprint: $1"
        return 1
    }
    fingerprint=$(cat "$1") || return 1
    if [[ ! "$fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]]; then
        rotation_error "Invalid rotation fingerprint in $1"
        return 1
    fi
    printf '%s\n' "$fingerprint"
}

rotation_publish_public() {
    local source="$1" destination="$2" temporary
    if [[ ! -s "$source" || -L "$source" || -L "$destination" ||
          ( -e "$destination" && ! -f "$destination" ) ]]; then
        rotation_error "Unsafe or empty public-key export path"
        return 1
    fi
    temporary=$(mktemp "$FINISHED/.gpg-public.XXXXXX") || return 1
    if ! install -o root -g root -m 644 "$source" "$temporary" ||
       ! mv "$temporary" "$destination"; then
        rm -f "$temporary"
        rotation_error "Cannot publish $destination"
        return 1
    fi
}

rotation_is_revoked() {
    local details
    details=$(gpg --batch --with-colons --list-keys "$1") || return 1
    awk -F: '$1 == "pub" { revoked=($2 == "r"); exit } END { exit !revoked }' <<< "$details"
}

rotation_archive_credentials() {
    local source="$1" fingerprint="$2" destination="$GPG_CREDENTIALS_DIR/keys/$2"
    local staging name
    if [[ -e "$destination" || -L "$destination" ]]; then
        gpg_credentials_check "$destination" || return 1
        if [[ "$(gpg_credentials_fingerprint "$destination")" != "$fingerprint" ]]; then
            rotation_error "Historical credential fingerprint mismatch"
            return 1
        fi
        return 0
    fi
    staging=$(mktemp -d "$GPG_CREDENTIALS_DIR/keys/.archive.XXXXXX") || return 1
    for name in fingerprint passphrase passphrase.cred; do
        [[ -f "$source/$name" ]] || continue
        if ! install -o root -g root -m 600 "$source/$name" "$staging/$name"; then
            rm -rf -- "$staging"
            rotation_error "Cannot retain the previous protected credential"
            return 1
        fi
    done
    if ! mv "$staging" "$destination"; then
        rm -rf -- "$staging"
        rotation_error "Cannot publish historical credential storage"
        return 1
    fi
}

rotation_prepare() {
    local current old next recorded
    current=$(gpg_credentials_directory)
    gpg_credentials_check "$current"
    old=$(gpg_credentials_fingerprint "$current")
    rotation_archive_credentials "$current" "$old"
    if [[ ! -e "$GPG_CREDENTIALS_DIR/rotation" ]]; then
        install -d -o root -g root -m 700 "$work_dir/journal"
        printf '%s\n' "$old" > "$work_dir/journal/old-fingerprint"
        mv "$work_dir/journal" "$GPG_CREDENTIALS_DIR/rotation"
    fi
    gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/rotation" 700
    recorded=$(rotation_fingerprint_file "$GPG_CREDENTIALS_DIR/rotation/old-fingerprint")
    if [[ "$recorded" != "$old" ]]; then
        rotation_error "Activation is already in progress; rerun activate instead of preparing another key"
        return 1
    fi
    if [[ -e "$GPG_CREDENTIALS_DIR/rotation/new-fingerprint" ||
          -L "$GPG_CREDENTIALS_DIR/rotation/new-fingerprint" ]]; then
        next=$(rotation_fingerprint_file "$GPG_CREDENTIALS_DIR/rotation/new-fingerprint")
        if [[ -e "$GPG_CREDENTIALS_DIR/keys/$next" ]]; then
            rotation_error "Activation is already in progress; rerun activate"
            return 1
        fi
    fi
    gpg_credentials_setup "$GPG_CREDENTIALS_DIR/rotation/new/public-key.gpg" \
        "$GPG_CREDENTIALS_DIR/rotation/new"
    next=$(gpg_credentials_fingerprint "$GPG_CREDENTIALS_DIR/rotation/new")
    if [[ "$next" == "$old" ]]; then
        rotation_error "Replacement fingerprint must differ from the current key"
        return 1
    fi
    printf '%s\n' "$next" > "$work_dir/new-fingerprint"
    mv "$work_dir/new-fingerprint" "$GPG_CREDENTIALS_DIR/rotation/new-fingerprint"
    rotation_publish_public "$GPG_CREDENTIALS_DIR/rotation/new/public-key.gpg" \
        "$FINISHED/server-public-key.next.gpg"
    printf '\nReplacement prepared: %s\nCurrent key remains:  %s\nPublic key: %s/server-public-key.next.gpg\n' \
        "$next" "$old" "$FINISHED"
    printf '%s\n' \
        'Back up BOTH private keys, their separate passphrases, and revocation certificates offline.' \
        'Give the replacement public key to list maintainers and verify files encrypted to it decrypt successfully.' \
        'Only then run: sudo bash /scripts/Finished/gpg-rotate.sh activate'
}

rotation_verify_revocation() {
    local old="$1" key_home="${GNUPGHOME:-${HOME}/.gnupg}" source details
    source="$key_home/openpgp-revocs.d/$old.rev"
    if [[ ! -f "$source" ]] || ! gpg_credentials_private_path "$source" 600; then
        rotation_error "Automatic revocation certificate is missing or unsafe: $source"
        return 1
    fi
    awk '
        { sub(/\r$/, "") }
        /^:-----BEGIN PGP PUBLIC KEY BLOCK-----$/ { sub(/^:/, ""); copying=1 }
        copying {
            print
            if ($0 == "-----END PGP PUBLIC KEY BLOCK-----") { complete=1; exit }
        }
        END { if (!complete) exit 1 }
    ' "$source" > "$work_dir/revocation.asc"
    install -d -o root -g root -m 700 "$work_dir/verify"
    gpg --batch --armor --export "$old" > "$work_dir/old-public.gpg"
    # Validate in a public-only keyring before importing an irreversible revocation.
    gpg --no-autostart --homedir "$work_dir/verify" --batch --import "$work_dir/old-public.gpg"
    gpg --no-autostart --homedir "$work_dir/verify" --batch --import "$work_dir/revocation.asc"
    details=$(gpg --no-autostart --homedir "$work_dir/verify" --batch --with-colons --list-keys "$old")
    if ! awk -F: '$1 == "pub" && $2 == "r" { found=1 } END { exit !found }' <<< "$details"; then
        rotation_error "Revocation certificate does not revoke the selected old key"
        return 1
    fi
}

rotation_activate() {
    local old next current candidate confirmation
    gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/rotation" 700
    old=$(rotation_fingerprint_file "$GPG_CREDENTIALS_DIR/rotation/old-fingerprint")
    next=$(rotation_fingerprint_file "$GPG_CREDENTIALS_DIR/rotation/new-fingerprint")
    current=$(gpg_credentials_fingerprint)
    if [[ "$old" == "$next" || ( "$current" != "$old" && "$current" != "$next" ) ]]; then
        rotation_error "Current key does not match the pending rotation"
        return 1
    fi
    gpg_credentials_check "$GPG_CREDENTIALS_DIR/keys/$old"
    if [[ "$(gpg_credentials_fingerprint "$GPG_CREDENTIALS_DIR/keys/$old")" != "$old" ]]; then
        rotation_error "Historical credential does not match the key being revoked"
        return 1
    fi
    if [[ -e "$GPG_CREDENTIALS_DIR/rotation/new" ]]; then
        candidate="$GPG_CREDENTIALS_DIR/rotation/new"
        if [[ -e "$GPG_CREDENTIALS_DIR/keys/$next" || -L "$GPG_CREDENTIALS_DIR/keys/$next" ]]; then
            rotation_error "Conflicting replacement credential directories"
            return 1
        fi
    else
        candidate="$GPG_CREDENTIALS_DIR/keys/$next"
    fi
    gpg_credentials_check "$candidate"
    [[ "$(gpg_credentials_fingerprint "$candidate")" == "$next" ]] || {
        rotation_error "Replacement credential fingerprint mismatch"
        return 1
    }
    gpg_credentials_setup "$candidate/public-key.gpg" "$candidate"
    if ! rotation_is_revoked "$old"; then
        rotation_verify_revocation "$old"
    fi
    printf '\nOld certificate to REVOKE: %s\nReplacement certificate:  %s\n' "$old" "$next"
    printf '%s\n' \
        'Revocation is irreversible. Confirm maintainers have switched recipients and you have verified offline backups.' \
        'Old private keys and protected passphrases will be retained for historical decryption.' >&2
    if ! read -r -p "Type REVOKE ${old} to activate and revoke: " confirmation ||
       [[ "$confirmation" != "REVOKE $old" ]]; then
        rotation_error "Confirmation not received; active key and revocation state were not changed"
        return 1
    fi
    if [[ "$candidate" == "$GPG_CREDENTIALS_DIR/rotation/new" ]]; then
        mv "$candidate" "$GPG_CREDENTIALS_DIR/keys/$next"
        candidate="$GPG_CREDENTIALS_DIR/keys/$next"
    fi
    rotation_publish_public "$candidate/public-key.gpg" "$FINISHED/server-public-key.gpg"
    printf '%s\n' "$next" > "$work_dir/active"
    mv "$work_dir/active" "$GPG_CREDENTIALS_DIR/active"
    if ! rotation_is_revoked "$old"; then
        gpg --batch --import "$work_dir/revocation.asc"
        if ! rotation_is_revoked "$old"; then
            rotation_error "Replacement is active, but old-key revocation failed; rerun activate"
            return 1
        fi
    fi
    gpg --batch --armor --export "$old" > "$work_dir/revoked-public.gpg"
    rotation_publish_public "$work_dir/revoked-public.gpg" \
        "$FINISHED/server-public-key.revoked-${old}.gpg"
    if [[ -e "$candidate/rotation-record" || -L "$candidate/rotation-record" ]]; then
        rotation_error "Rotation record already exists; preserve the pending journal for inspection"
        return 1
    fi
    mv "$GPG_CREDENTIALS_DIR/rotation" "$candidate/rotation-record"
    printf '\nReplacement active: %s\nOld certificate revoked: %s\n' "$next" "$old"
    printf 'Distribute %s/server-public-key.gpg AND %s/server-public-key.revoked-%s.gpg to list maintainers.\n' \
        "$FINISHED" "$FINISHED" "$old"
    printf 'Protected historical credentials remain under %s/keys. Do not delete them while old ciphertext is needed.\n' \
        "$GPG_CREDENTIALS_DIR"
}

main() {
    local command="${1:-help}"
    if [[ $# -gt 1 ]]; then
        rotation_error "Expected one command: prepare, activate, or help"
        return 1
    fi
    case "$command" in
        help|--help|-h)
            printf '%s\n' \
                'Usage: sudo bash /scripts/Finished/gpg-rotate.sh prepare|activate' \
                '  prepare   Create a new protected key and passphrase; do not revoke or switch the active key.' \
                '  activate  Confirm recipient migration/backups, activate the replacement and revoke the old certificate.' \
                'The old private key and protected credential are retained. Nothing is published to external services.'
            return 0
            ;;
        prepare|activate) ;;
        *) rotation_error "Unknown command: $command"; return 1 ;;
    esac
    if [[ $EUID -ne 0 ]]; then
        rotation_error "Run this script as root"
        return 1
    fi
    if [[ ! -f "$SCRIPT_DIR/gpg-credentials.sh" || -L "$SCRIPT_DIR/gpg-credentials.sh" ||
          ! -d "$FINISHED" || -L "$FINISHED" ]]; then
        rotation_error "Install gpg-credentials.sh beside this script in a non-symlinked Finished directory"
        return 1
    fi
    source "$SCRIPT_DIR/gpg-credentials.sh"
    gpg_credentials_private_path "$GPG_CREDENTIALS_DIR" 700
    if [[ -e "$GPG_CREDENTIALS_DIR/rotation" || -L "$GPG_CREDENTIALS_DIR/rotation" ]]; then
        gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/rotation" 700
    fi
    if [[ -e "$GPG_CREDENTIALS_DIR/keys" || -L "$GPG_CREDENTIALS_DIR/keys" ]]; then
        gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/keys" 700
    fi
    if [[ -e "$GPG_CREDENTIALS_DIR/rotation.lock" || -L "$GPG_CREDENTIALS_DIR/rotation.lock" ]]; then
        if [[ ! -f "$GPG_CREDENTIALS_DIR/rotation.lock" ]] ||
           ! gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/rotation.lock" 600; then
            rotation_error "Refusing an unsafe rotation lock"
            return 1
        fi
    fi
    exec 9>"$GPG_CREDENTIALS_DIR/rotation.lock"
    if ! flock -n 9; then
        rotation_error "Another rotation is already running (or flock is unavailable)"
        return 1
    fi
    install -d -o root -g root -m 700 "$GPG_CREDENTIALS_DIR/keys"
    work_dir=$(mktemp -d "$GPG_CREDENTIALS_DIR/.rotation-work.XXXXXX")
    trap 'rm -rf -- "$work_dir"' EXIT
    trap 'rotation_error "Operation failed at line $LINENO; rotation state was retained. Fix the error and rerun the same command."' ERR
    case "$command" in
        prepare) rotation_prepare ;;
        activate) rotation_activate ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
