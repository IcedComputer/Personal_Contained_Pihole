#!/bin/bash
#
# Script Refresh Manager
# File: refresh.sh
# Created: 2020-07-25
# Last Modified: 2026-11-30
# Version: 1.0.2
#
# Description: Stages matching GPG support before publishing the new update manager.
#              Validates downloads and rolls back failed bundle publication
#
# Usage: sudo bash refresh.sh

set -euo pipefail

readonly FINISHED=/scripts/Finished
readonly TEMPDIR=/scripts/temp
readonly REPO_BASE="https://raw.githubusercontent.com/IcedComputer/Personal_Contained_Pihole/master"
staging=""
retain_staging=false

log() { printf '[%s] %s\n' "$(date +'%Y-%m-%d %H:%M:%S')" "$*"; }
log_error() { log "ERROR: $*" >&2; }

restore_bundle() {
    local name temporary failed=0
    for name in "${installed[@]}"; do
        if [[ -f "$staging/previous/$name" ]]; then
            temporary=$(mktemp "$FINISHED/.restore.XXXXXX") || {
                log_error "Cannot stage rollback for $name"
                failed=1
                continue
            }
            if ! cp -p "$staging/previous/$name" "$temporary" ||
               ! mv -f "$temporary" "$FINISHED/$name"; then
                rm -f "$temporary"
                log_error "Rollback failed for $name"
                failed=1
            fi
        elif ! rm -f "$FINISHED/$name"; then
            log_error "Cannot remove newly installed $name during rollback"
            failed=1
        fi
    done
    if (( failed )); then
        retain_staging=true
        log_error "Recovery files retained at $staging"
        return 1
    fi
}

main() {
    local name temporary mode
    local -a installed=()
    local -a bundle=(gpg-credentials.sh gpg-rotate.sh updates.sh)
    mkdir -p "$TEMPDIR" "$FINISHED/CONFIG/lists"
    staging=$(mktemp -d "$TEMPDIR/bootstrap.XXXXXX")
    trap 'if [[ "$retain_staging" == false ]]; then rm -rf -- "$staging"; fi' EXIT
    mkdir "$staging/previous"
    for name in "${bundle[@]}"; do
        if [[ -L "$FINISHED/$name" ]] ||
           ! curl --tlsv1.3 --fail --location --connect-timeout 10 --max-time 60 \
             --retry 2 -o "$staging/$name" "$REPO_BASE/scripts/$name" ||
           [[ ! -s "$staging/$name" ]] || ! bash -n "$staging/$name"; then
            log_error "Failed to stage $name; installed bundle unchanged"
            return 1
        fi
        if [[ -e "$FINISHED/$name" ]]; then
            cp -p "$FINISHED/$name" "$staging/previous/$name"
        fi
    done
    if ! bash -c 'source "$1"; declare -F gpg_decrypt_managed_file >/dev/null' \
         bash "$staging/gpg-credentials.sh"; then
        log_error "Staged GPG helper lacks the required decryption API"
        return 1
    fi
    # Keep the new consumer last; the helper retains its legacy entry points.
    for name in "${bundle[@]}"; do
        mode=755
        [[ "$name" != gpg-credentials.sh ]] || mode=644
        temporary=""
        if ! temporary=$(mktemp "$FINISHED/.${name}.XXXXXX") ||
           ! install -m "$mode" "$staging/$name" "$temporary" ||
           ! mv -f "$temporary" "$FINISHED/$name"; then
            rm -f "$temporary"
            log_error "Failed to publish $name; restoring the previous bundle"
            restore_bundle || return 1
            return 1
        fi
        installed+=("$name")
        log "Installed: $name"
    done
    rm -rf -- "$staging"
    trap - EXIT
    log "Update manager and matching GPG support refreshed"
    log "Run 'sudo bash $FINISHED/updates.sh refresh' to update the remaining tools"
}

main "$@"
