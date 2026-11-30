#!/bin/bash
#
# Protected OpenPGP Credential Support
# File: gpg-credentials.sh
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 1.0.1
#
# Description: Shared installer/update support for the server's protected OpenPGP key.
#              Provisions protected keys, seals credentials, and supports recovery
#              Decrypts with active, pending, and historical rotation credentials
#
# Usage: source /scripts/Finished/gpg-credentials.sh
#
# This file is sourced; it does not provision keys merely by being loaded.
#

readonly GPG_CREDENTIALS_DIR="/var/lib/pihole-gpg"
readonly GPG_CREDENTIAL_NAME="pihole-gpg-passphrase"

gpg_credentials_error() {
    printf 'GPG ERROR: %s\n' "$*" >&2
}

gpg_credentials_private_path() {
    local path="$1" expected_mode="$2"
    if [[ -L "$path" ]] || [[ "$(stat -c '%u:%a' "$path")" != "0:${expected_mode}" ]]; then
        gpg_credentials_error "Expected a root-owned, non-symlinked mode-${expected_mode} path: $path"
        return 1
    fi
}

gpg_credentials_directory() {
    if [[ -n "${1:-}" ]]; then
        printf '%s\n' "$1"
        return 0
    fi
    if [[ ! -e "$GPG_CREDENTIALS_DIR/active" && ! -L "$GPG_CREDENTIALS_DIR/active" ]]; then
        printf '%s\n' "$GPG_CREDENTIALS_DIR"
        return 0
    fi
    local fingerprint directory stored_fingerprint
    if ! gpg_credentials_private_path "$GPG_CREDENTIALS_DIR" 700 ||
       [[ ! -f "$GPG_CREDENTIALS_DIR/active" ]] ||
       ! gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/active" 600; then
        gpg_credentials_error "Unsafe active GPG credential pointer"
        return 1
    fi
    fingerprint=$(cat "$GPG_CREDENTIALS_DIR/active") || return 1
    if [[ ! "$fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]] ||
       ! gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/keys" 700; then
        gpg_credentials_error "Invalid active GPG key reference"
        return 1
    fi
    directory="$GPG_CREDENTIALS_DIR/keys/$fingerprint"
    if [[ ! -d "$directory" ]] || ! gpg_credentials_private_path "$directory" 700 ||
       ! stored_fingerprint=$(gpg_credentials_fingerprint "$directory") ||
       [[ "$stored_fingerprint" != "$fingerprint" ]]; then
        gpg_credentials_error "Active GPG key directory does not match its fingerprint"
        return 1
    fi
    printf '%s\n' "$directory"
}

gpg_credentials_validate() {
    local directory
    directory=$(gpg_credentials_directory "${1:-}") || return 1
    if [[ ! -d "$directory" ]] ||
       ! gpg_credentials_private_path "$directory" 700; then
        gpg_credentials_error "Protected GPG storage is missing or unsafe"
        return 1
    fi
    local name count=0
    for name in passphrase passphrase.cred; do
        if [[ -e "$directory/$name" || -L "$directory/$name" ]]; then
            if [[ ! -f "$directory/$name" ]] ||
               ! gpg_credentials_private_path "$directory/$name" 600; then
                gpg_credentials_error "Unsafe GPG credential file: $name"
                return 1
            fi
            ((count += 1))
        fi
    done
    if (( count != 1 )); then
        gpg_credentials_error "Expected exactly one GPG credential; recover incomplete setup instead of regenerating keys"
        return 1
    fi
}

gpg_credentials_read_passphrase() (
    set +x
    local directory passphrase
    directory=$(gpg_credentials_directory "${1:-}") || return 1
    gpg_credentials_validate "$directory" || return 1
    if [[ -f "$directory/passphrase.cred" ]]; then
        if ! command -v systemd-creds >/dev/null 2>&1 ||
           ! passphrase=$(systemd-creds decrypt --name="$GPG_CREDENTIAL_NAME" \
               "$directory/passphrase.cred" -); then
            gpg_credentials_error "Cannot unseal GPG passphrase; check TPM/Secure Boot policy or use your offline recovery backup"
            return 1
        fi
    else
        passphrase=$(cat "$directory/passphrase") || return 1
    fi
    if [[ ! "$passphrase" =~ ^[0-9a-f]{64}$ ]]; then
        gpg_credentials_error "Invalid stored GPG passphrase; refusing to continue"
        return 1
    fi
    printf '%s\n' "$passphrase"
)

gpg_with_credential_directory() (
    set +x
    local directory="$1" passphrase
    shift
    passphrase=$(gpg_credentials_read_passphrase "$directory") || return 1
    # Pass secrets through a descriptor, never argv, environment, or a disk temp file.
    gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<< "$passphrase"
)

gpg_with_server_passphrase() {
    local directory
    directory=$(gpg_credentials_directory) || return 1
    gpg_with_credential_directory "$directory" "$@"
}

gpg_credentials_fingerprint() {
    local directory fingerprint
    directory=$(gpg_credentials_directory "${1:-}") || return 1
    if [[ ! -f "$directory/fingerprint" ]] ||
       ! gpg_credentials_private_path "$directory/fingerprint" 600; then
        gpg_credentials_error "Managed GPG fingerprint is missing or unsafe"
        return 1
    fi
    fingerprint=$(cat "$directory/fingerprint") || return 1
    if [[ ! "$fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]]; then
        gpg_credentials_error "Invalid managed GPG fingerprint"
        return 1
    fi
    printf '%s\n' "$fingerprint"
}

gpg_credentials_check() {
    local directory fingerprint
    directory=$(gpg_credentials_directory "${1:-}") || return 1
    gpg_credentials_read_passphrase "$directory" >/dev/null || return 1
    fingerprint=$(gpg_credentials_fingerprint "$directory") || return 1
    if ! gpg --batch --list-secret-keys "$fingerprint" >/dev/null; then
        gpg_credentials_error "Managed private key is missing; restore it rather than replacing the credential"
        return 1
    fi
}

gpg_decrypt_managed_file() (
    set +x
    umask 077
    local directory staging fingerprint
    local -a candidates=()
    local -A seen=()
    directory=$(gpg_credentials_directory) || return 1
    gpg_credentials_validate "$directory" || return 1
    candidates+=("$directory")
    if [[ -e "$GPG_CREDENTIALS_DIR/rotation" || -L "$GPG_CREDENTIALS_DIR/rotation" ]]; then
        gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/rotation" 700 || return 1
        if [[ -e "$GPG_CREDENTIALS_DIR/rotation/new" || -L "$GPG_CREDENTIALS_DIR/rotation/new" ]]; then
            candidates+=("$GPG_CREDENTIALS_DIR/rotation/new")
        fi
    fi
    if [[ -e "$GPG_CREDENTIALS_DIR/keys" || -L "$GPG_CREDENTIALS_DIR/keys" ]]; then
        gpg_credentials_private_path "$GPG_CREDENTIALS_DIR/keys" 700 || return 1
        for directory in "$GPG_CREDENTIALS_DIR/keys"/*; do
            [[ -e "$directory" || -L "$directory" ]] || continue
            candidates+=("$directory")
        done
    fi
    staging=$(mktemp -d "$GPG_CREDENTIALS_DIR/.decrypt.XXXXXX") || return 1
    trap 'rm -rf -- "$staging"' EXIT
    for directory in "${candidates[@]}"; do
        gpg_credentials_validate "$directory" || return 1
        fingerprint=$(gpg_credentials_fingerprint "$directory") || return 1
        [[ -z "${seen[$fingerprint]:-}" ]] || continue
        seen[$fingerprint]=1
        if gpg_with_credential_directory "$directory" --output "$staging/plaintext" \
             --decrypt "$1" >/dev/null 2>> "$staging/errors"; then
            cat "$staging/plaintext"
            return $?
        fi
    done
    cat "$staging/errors" >&2
    gpg_credentials_error "No active, pending, or historical credential could decrypt the file"
    return 1
)

gpg_credentials_confirm_weaker_protection() {
    local reason="$1" choice
    printf '\n%s\n' \
        '======================================================================' \
        '                  GPG PROTECTION WARNING' \
        '======================================================================' \
        "$reason" \
        'Continue only if this reduced protection is acceptable.' \
        '  y) Proceed (default choice; explicit confirmation is required)' \
        '  n) End installation' >&2
    while true; do
        if ! read -r -p "Select y or n: " choice; then
            gpg_credentials_error "No explicit protection choice received; installation stopped"
            return 1
        fi
        case "${choice,,}" in
            y|yes) return 0 ;;
            n|no)
                gpg_credentials_error "Installation stopped by user"
                return 1
                ;;
            *) printf 'Enter y to proceed or n to end installation.\n' >&2 ;;
        esac
    done
}

gpg_credentials_tpm_available() {
    local status=7
    if command -v systemd-creds >/dev/null 2>&1; then
        systemd-creds has-tpm2 --quiet && return 0
        status=$?
    fi
    if [[ -d /sys/class/tpm/tpm0 || -c /dev/tpmrm0 || -c /dev/tpm0 ]] ||
       (( status != 7 )); then
        gpg_credentials_error "TPM detected but credential support is incomplete; fix systemd-creds/TPM access or explicitly approve reduced protection"
        return 2
    fi
    return 1
}

gpg_credentials_secure_boot_enabled() {
    local variable value
    for variable in /sys/firmware/efi/efivars/SecureBoot-*; do
        [[ -f "$variable" ]] || continue
        value=$(od -An -j4 -N1 -tu1 "$variable") || return 1
        [[ "${value//[[:space:]]/}" == 1 ]] && return 0
    done
    return 1
}

gpg_credentials_store_fallback() (
    set +x
    umask 077
    local staging="$1" directory passphrase archived=""
    directory=$(gpg_credentials_directory "${2:-}") || return 1
    if ! IFS= read -r passphrase || [[ ! "$passphrase" =~ ^[0-9a-f]{64}$ ]]; then
        gpg_credentials_error "Cannot store an invalid recovery passphrase"
        return 1
    fi
    if ! printf '%s\n' "$passphrase" > "$staging/passphrase" ||
       ! chmod 600 "$staging/passphrase"; then
        gpg_credentials_error "Cannot prepare root-only fallback storage"
        return 1
    fi
    if [[ -f "$directory/passphrase.cred" ]]; then
        archived=$(mktemp "$directory/passphrase.cred.unusable.XXXXXX") || return 1
        if ! mv "$directory/passphrase.cred" "$archived"; then
            rm -f "$archived"
            gpg_credentials_error "Cannot preserve the unusable sealed credential; no downgrade was saved"
            return 1
        fi
    fi
    if ! mv "$staging/passphrase" "$directory/passphrase"; then
        if [[ -n "$archived" ]] && ! mv "$archived" "$directory/passphrase.cred"; then
            gpg_credentials_error "Could not restore sealed credential; recover it from $archived"
        fi
        gpg_credentials_error "Cannot save root-only fallback storage"
        return 1
    fi
    printf 'Reduced protection explicitly approved: GPG passphrase stored in a root-only file, without TPM protection.\n' >&2
    if [[ -n "$archived" ]]; then
        printf 'Original sealed credential preserved at %s\n' "$archived" >&2
    fi
)

gpg_credentials_recover_fallback() (
    set +x
    set -o pipefail
    local staging="$1" directory
    directory=$(gpg_credentials_directory "${2:-}") || return 1
    local recovery_file passphrase fingerprint details keygrips keygrip response
    gpg_credentials_confirm_weaker_protection \
        'The existing TPM credential cannot be unlocked. Proceeding requires your root-owned mode-600 passphrase backup and stores it without TPM protection. This does NOT protect against disk theft.' ||
        return 1
    if ! read -r -p "Path to passphrase backup file (blank to cancel): " recovery_file ||
       [[ -z "$recovery_file" || ! -f "$recovery_file" ]] ||
       ! gpg_credentials_private_path "$recovery_file" 600; then
        gpg_credentials_error "A safe passphrase backup file is required; sealed credential was not changed"
        return 1
    fi
    passphrase=$(cat "$recovery_file") || return 1
    if [[ ! "$passphrase" =~ ^[0-9a-f]{64}$ ]]; then
        gpg_credentials_error "Invalid recovery passphrase; sealed credential was not changed"
        return 1
    fi
    fingerprint=$(gpg_credentials_fingerprint "$directory") || return 1
    if ! details=$(gpg --batch --with-colons --with-keygrip --list-secret-keys "$fingerprint") ||
       ! keygrips=$(awk -F: '$1 == "grp" { print $10 }' <<< "$details") ||
       [[ -z "$keygrips" ]]; then
        gpg_credentials_error "Cannot inspect the existing private key for recovery"
        return 1
    fi
    # Clear only this key's cached passphrases so a wrong backup cannot pass verification.
    while IFS= read -r keygrip; do
        if [[ ! "$keygrip" =~ ^[A-Fa-f0-9]{40}$ ]] ||
           ! response=$(gpg-connect-agent "CLEAR_PASSPHRASE --mode=normal $keygrip" /bye) ||
           [[ "${response//$'\r'/}" != OK ]]; then
            gpg_credentials_error "Cannot clear the managed key's passphrase cache for recovery verification"
            return 1
        fi
    done <<< "$keygrips"
    printf 'Pi-hole GPG recovery self-test\n' > "$staging/recovery"
    if ! gpg --batch --yes --trust-model always --recipient "$fingerprint" \
         --output "$staging/recovery.gpg" --encrypt "$staging/recovery" ||
       ! gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
         --output "$staging/recovery.out" --decrypt "$staging/recovery.gpg" 3<<< "$passphrase" ||
       ! cmp -s "$staging/recovery" "$staging/recovery.out"; then
        gpg_credentials_error "Recovery passphrase verification failed; sealed credential was not changed"
        return 1
    fi
    gpg_credentials_store_fallback "$staging" "$directory" <<< "$passphrase"
)

gpg_credentials_create_or_upgrade() (
    set +x
    set -o pipefail
    umask 077
    local staging="$1" directory passphrase pcrs tpm_status=0 unsealed
    directory=$(gpg_credentials_directory "${2:-}") || return 1
    if [[ -f "$directory/passphrase.cred" ]]; then
        if gpg_credentials_read_passphrase "$directory" >/dev/null; then
            return 0
        fi
        gpg_credentials_recover_fallback "$staging" "$directory"
        return $?
    fi
    gpg_credentials_tpm_available || tpm_status=$?
    case "$tpm_status" in
        0)
            if gpg_credentials_secure_boot_enabled; then
                pcrs=7
                printf 'GPG passphrase will be sealed to TPM 2.0 and Secure Boot policy (PCR 7).\n' >&2
            else
                gpg_credentials_confirm_weaker_protection \
                    'Secure Boot is disabled or could not be verified. TPM-only protection will not bind unlocking to boot state.' ||
                    return 1
                pcrs=""
            fi
            ;;
        1)
            gpg_credentials_confirm_weaker_protection \
                'No usable TPM 2.0 is available. The passphrase will be stored in a root-only file. This does NOT protect against disk theft.' ||
                return 1
            ;;
        2)
            gpg_credentials_confirm_weaker_protection \
                'TPM credential support reported an error. Proceeding stores the passphrase in a root-only file instead. This does NOT protect against disk theft.' ||
                return 1
            ;;
        *) return 1 ;;
    esac
    if [[ -f "$directory/passphrase" ]]; then
        passphrase=$(gpg_credentials_read_passphrase "$directory") || return 1
    else
        passphrase=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n') || return 1
        if [[ ! "$passphrase" =~ ^[0-9a-f]{64}$ ]]; then
            gpg_credentials_error "Failed to generate a random GPG passphrase"
            return 1
        fi
    fi
    if (( tpm_status == 0 )); then
        # Never use auto/host/null fallback, or an automatically discovered PCR 11 policy.
        if ! systemd-creds encrypt --with-key=tpm2 --tpm2-device=auto \
             --tpm2-pcrs="$pcrs" --tpm2-public-key-pcrs= --name="$GPG_CREDENTIAL_NAME" \
             - "$staging/passphrase.cred" <<< "$passphrase" ||
           ! unsealed=$(systemd-creds decrypt --name="$GPG_CREDENTIAL_NAME" \
             "$staging/passphrase.cred" -) ||
           [[ "$unsealed" != "$passphrase" ]]; then
            gpg_credentials_error "TPM credential sealing/verification failed"
            gpg_credentials_confirm_weaker_protection \
                'TPM sealing or verification failed. Proceeding stores the passphrase in a root-only file instead. This does NOT protect against disk theft.' ||
                return 1
            gpg_credentials_store_fallback "$staging" "$directory" <<< "$passphrase"
            return $?
        fi
        chmod 600 "$staging/passphrase.cred" &&
            mv "$staging/passphrase.cred" "$directory/passphrase.cred" || return 1
        if [[ -f "$directory/passphrase" ]]; then
            rm "$directory/passphrase" || return 1
            printf 'Existing GPG passphrase upgraded to TPM protection; old disk snapshots may still contain the plaintext copy.\n' >&2
        fi
    else
        gpg_credentials_store_fallback "$staging" "$directory" <<< "$passphrase" || return 1
    fi
)

gpg_credentials_setup() (
    set +x
    set -o pipefail
    umask 077
    local export_path="$1" key_home="${GNUPGHOME:-${HOME}/.gnupg}" directory
    directory=$(gpg_credentials_directory "${2:-}") || return 1
    local staging fingerprint details status_file="$directory/keygen.status"
    if [[ $EUID -ne 0 ]]; then
        gpg_credentials_error "Protected GPG setup must run as root"
        return 1
    fi
    if [[ -L "$directory" || -L "$key_home" || -L "$export_path" ]]; then
        gpg_credentials_error "Refusing symlinked GPG storage or export paths"
        return 1
    fi
    if ! install -d -o root -g root -m 700 "$directory" "$key_home"; then
        gpg_credentials_error "Cannot prepare private GPG directories"
        return 1
    fi
    local name has_credential=false
    for name in passphrase passphrase.cred fingerprint keygen.status; do
        if [[ -e "$directory/$name" || -L "$directory/$name" ]]; then
            if [[ ! -f "$directory/$name" ]] ||
               ! gpg_credentials_private_path "$directory/$name" 600; then
                gpg_credentials_error "Unsafe managed GPG file: $name"
                return 1
            fi
        fi
    done
    if [[ -f "$directory/passphrase" || -f "$directory/passphrase.cred" ]]; then
        gpg_credentials_validate "$directory" || return 1
        has_credential=true
    fi
    if [[ "$has_credential" == false && ( -e "$status_file" || -e "$directory/fingerprint" ) ]]; then
        gpg_credentials_error "Managed key state exists but its credential is missing; restore from backup"
        return 1
    fi
    staging=$(mktemp -d "$directory/.setup.XXXXXX") || return 1
    trap 'rm -rf -- "$staging"' EXIT
    gpg_credentials_create_or_upgrade "$staging" "$directory" || return 1

    if [[ -f "$directory/fingerprint" ]]; then
        fingerprint=$(gpg_credentials_fingerprint "$directory") || return 1
    else
        if [[ ! -e "$status_file" ]]; then
            if ! gpg_with_credential_directory "$directory" --status-fd 4 --quick-generate-key \
                 "Pi-hole Server $(hostname) (managed)" ed25519 cert 2y 4>"$status_file"; then
                gpg_credentials_error "Key generation failed; retained credential/state for recovery, not automatic key replacement"
                return 1
            fi
        fi
        if ! fingerprint=$(awk '
            $1 == "[GNUPG:]" && $2 == "KEY_CREATED" && $3 == "P" { print $4; count++ }
            END { if (count != 1) exit 1 }
        ' "$status_file") || [[ ! "$fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]]; then
            gpg_credentials_error "Incomplete key-generation status; inspect keyring and recover the fingerprint before retrying"
            return 1
        fi
        printf '%s\n' "$fingerprint" > "$staging/fingerprint" &&
            mv "$staging/fingerprint" "$directory/fingerprint" || return 1
    fi
    if ! details=$(gpg --batch --with-colons --list-secret-keys "$fingerprint"); then
        gpg_credentials_error "Managed private key is missing; refusing to generate a replacement"
        return 1
    fi
    if ! awk -F: '$1 == "ssb" && $12 ~ /e/ { found=1 } END { exit !found }' <<< "$details"; then
        if ! gpg_with_credential_directory "$directory" --quick-add-key "$fingerprint" cv25519 encr 2y; then
            gpg_credentials_error "Failed to add the encryption subkey; retry setup using the retained primary key"
            return 1
        fi
    fi
    printf 'Pi-hole GPG installation self-test\n' > "$staging/probe"
    if ! gpg --batch --yes --trust-model always --recipient "$fingerprint" \
         --output "$staging/probe.gpg" --encrypt "$staging/probe" ||
       ! gpg_with_credential_directory "$directory" --output "$staging/probe.out" --decrypt "$staging/probe.gpg" ||
       ! cmp -s "$staging/probe" "$staging/probe.out"; then
        gpg_credentials_error "Managed-key encryption/decryption self-test failed; check expiry, keyring and credential"
        return 1
    fi
    if ! gpg --batch --armor --export "$fingerprint" > "$staging/public.gpg" ||
       [[ ! -s "$staging/public.gpg" ]] ||
       ! install -o root -g root -m 644 "$staging/public.gpg" "$export_path"; then
        gpg_credentials_error "Failed to export the managed public key"
        return 1
    fi
    printf 'Managed GPG key verified: %s\nPublic key: %s\nKeep an offline private-key, passphrase and revocation-certificate backup before changing the TPM or Secure Boot policy.\n' \
        "$fingerprint" "$export_path" >&2
)
