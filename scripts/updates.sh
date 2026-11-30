#!/bin/bash
#
# Pi-hole Update Manager
# File: updates.sh
# Created: 2020-07-25
# Last Modified: 2026-11-30
# Version: 2.1.2
#
# Description: Automated update manager for Pi-hole configurations
#              Downloads and deploys adlists, regex rules, allow/block lists
#              Supports Pi-hole v6 with GPG encryption
#
# Usage: sudo bash updates.sh [COMMAND] [OPTIONS]
#
# Commands:
#   refresh              Update all script files from repository
#   full-update          Update system packages, scripts, and lists (default)
#   allow-update         Update only allow/whitelist configurations
#   block-regex-update   Update only regex block lists
#   quick-update         Update Pi-hole configs without system upgrade
#   purge-and-update     Back up and replace lists in one database transaction
#   help                 Show detailed help message
#
# Options:
#   --verbose            Enable verbose logging
#   --debug              Enable debug mode (includes verbose + error tracking)
#   --no-reboot          Skip automatic reboot check
#
# Examples:
#   sudo bash updates.sh full-update
#   sudo bash updates.sh allow-update --verbose
#   sudo bash updates.sh purge-and-update --no-reboot
#

set -euo pipefail  # Exit on error, undefined vars, pipe failures

# Trap to ensure cleanup runs on exit, error, or interrupt
trap 'cleanup_on_exit' EXIT ERR INT TERM

cleanup_on_exit() {
    local exit_code=$?
    # Only run cleanup if TEMPDIR is set and exists
    if [[ -n "${TEMPDIR:-}" && -d "${TEMPDIR:-}" ]]; then
        rm -rf "${TEMPDIR:?}"/* 2>/dev/null || true
    fi
    exit $exit_code
}

#======================================================================================
# CONFIGURATION
#======================================================================================

readonly FINISHED=/scripts/Finished
readonly TEMPDIR=/scripts/temp
readonly PIDIR=/etc/pihole
readonly CONFIG=/scripts/Finished/CONFIG
readonly LISTS_DIR=/scripts/Finished/CONFIG/lists
readonly GRAVITY_DB="/etc/pihole/gravity.db"
readonly LOGFILE=/var/log/pihole-updates.log

# Load configuration files
Type=$(<"$CONFIG/type.conf")
test_system=$(<"$CONFIG/test.conf") 
dns_type=$(<"$CONFIG/dns_type.conf")

# Pi-hole version (v6 only supported)
readonly PIHOLE_VERSION="6"

# GitHub base URLs
readonly GH_RAW="https://raw.githubusercontent.com/IcedComputer"
readonly REPO_BASE="${GH_RAW}/Personal_Contained_Pihole/master"
readonly REPO_BASE_BINARY="https://github.com/IcedComputer/Personal_Contained_Pihole/raw/refs/heads/main"

# Options
VERBOSE=0
NO_REBOOT=0
DEBUG=0

# Global error tracking
declare -a DOWNLOAD_ERRORS=()
declare -a GPG_ERRORS=()
declare -a SQL_ERRORS=()
declare -a DEPLOY_ERRORS=()

#======================================================================================
# UTILITY FUNCTIONS
#======================================================================================

log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOGFILE"
}

log_success() {
    printf "\033[0;32m[$(date +'%Y-%m-%d %H:%M:%S')] ✓ %s\033[0m\n" "$*" | tee -a "$LOGFILE"
}

log_error() {
    printf "\033[1;31m[$(date +'%Y-%m-%d %H:%M:%S')] ✗ ERROR: %s\033[0m\n" "$*" | tee -a "$LOGFILE"
}

log_warning() {
    printf "\033[0;33m[$(date +'%Y-%m-%d %H:%M:%S')] ⚠ WARNING: %s\033[0m\n" "$*" | tee -a "$LOGFILE"
}

verbose_log() {
    if [[ $VERBOSE -eq 1 ]]; then log "$*"; fi
}

debug_log() {
    if [[ $DEBUG -eq 1 ]]; then
        echo "[DEBUG $(date +'%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOGFILE"
    fi
}

debug_success() {
    if [[ $DEBUG -eq 1 ]]; then
        printf "\033[0;32m[DEBUG $(date +'%Y-%m-%d %H:%M:%S')] ✓ %s\033[0m\n" "$*" | tee -a "$LOGFILE"
    fi
}

debug_error() {
    if [[ $DEBUG -eq 1 ]]; then
        printf "\033[1;31m[DEBUG $(date +'%Y-%m-%d %H:%M:%S')] ✗ %s\033[0m\n" "$*" | tee -a "$LOGFILE"
    fi
}

check_network() {
    debug_log "Checking network connectivity..."
    if ! ping -c 1 8.8.8.8 &> /dev/null; then
        log "ERROR: No network connectivity detected"
        return 1
    fi
    if ! ping -c 1 raw.githubusercontent.com &> /dev/null; then
        log "ERROR: Cannot reach GitHub (raw.githubusercontent.com)"
        return 1
    fi
    debug_log "Network connectivity OK"
    return 0
}

load_gpg_credentials() {
    if ! declare -F gpg_decrypt_managed_file >/dev/null; then
        if [[ ! -f "$FINISHED/gpg-credentials.sh" || -L "$FINISHED/gpg-credentials.sh" ]] ||
           ! source "$FINISHED/gpg-credentials.sh"; then
            log_error "Managed GPG storage exists, but credential support is missing or unsafe; repair the installation"
            return 1
        fi
    fi
    if ! declare -F gpg_decrypt_managed_file >/dev/null; then
        log_error "GPG credential support is outdated; install the matching gpg-credentials.sh"
        return 1
    fi
}

decrypt_gpg_file() {
    if [[ -e /var/lib/pihole-gpg || -L /var/lib/pihole-gpg ]]; then
        load_gpg_credentials || return 1
        gpg_decrypt_managed_file "$1"
    else
        # Preserve existing keyrings until protected setup is explicitly performed.
        gpg --batch --yes --decrypt "$1"
    fi
}

check_gpg_keys() {
    debug_log "Checking GPG configuration..."
    
    if ! command -v gpg &> /dev/null; then
        log "ERROR: GPG is not installed"
        log "ERROR: Install with: apt-get install gnupg"
        return 1
    fi
    if [[ -e /var/lib/pihole-gpg || -L /var/lib/pihole-gpg ]]; then
        load_gpg_credentials || return 1
        if ! gpg_credentials_check; then
            log_error "Protected GPG credential/key validation failed; refusing encrypted-list updates"
            return 1
        fi
    fi
    
    local key_count
    key_count=$(gpg --list-keys 2>/dev/null | grep -c "^pub" || true)
    debug_log "GPG public keys available: ${key_count:-0}"
    
    local secret_key_count
    secret_key_count=$(gpg --list-secret-keys 2>/dev/null | grep -c "^sec" || true)
    debug_log "GPG secret keys available: ${secret_key_count:-0}"
    
    if [[ "${secret_key_count:-0}" -eq 0 ]]; then
        log "WARNING: No GPG secret keys found"
        log "WARNING: Encrypted file decryption will fail"
        log "WARNING: Import your private key with: gpg --import /path/to/private.key"
        return 1
    fi
    
    debug_log "GPG configuration OK"
    return 0
}

check_and_import_new_keys() {
    log "Checking for new GPG public keys..."
    debug_log "check_and_import_new_keys: Starting"
    
    local keys_cache_dir="$CONFIG/public-gpg-keys"
    if ! mkdir -p "$keys_cache_dir"; then
        log_error "Failed to create public key directory: $keys_cache_dir"
        return 1
    fi
    
    debug_log "Fetching key list from GitHub..."

    local api_url="https://api.github.com/repos/IcedComputer/Personal_Contained_Pihole/contents/installer/public-gpg-keys?ref=main"
    local key_listing
    if ! key_listing=$(curl --tlsv1.3 --fail --location --connect-timeout 10 --max-time 30 \
        --silent --show-error "$api_url" 2>&1); then
        log_error "Failed to list public GPG keys: $key_listing"
        return 1
    fi

    # Discover all .gpg files, regardless of their names.
    local key_urls
    key_urls=$(printf '%s\n' "$key_listing" | grep -oP '"download_url":\s*"\K[^"]+\.gpg(?=")' || true)
    if [[ -z "$key_urls" ]]; then
        debug_log "No public key files found in repository"
        return 0
    fi
    
    local imported_count=0
    local skipped_count=0
    local failed_count=0
    
    # Check each potential key file
    local key_url key_file cache_path download_path key_details new_fingerprints compare_status
    local unchanged current_fingerprints fingerprint already_imported import_pending_path
    while IFS= read -r key_url; do
        key_file="${key_url##*/}"
        cache_path="$keys_cache_dir/${key_file}"
        import_pending_path="$cache_path.import-pending"
        unchanged=0
        
        debug_log "Checking key: $key_file"
        
        if ! download_path=$(mktemp "$keys_cache_dir/.key-download.XXXXXX" 2>>"$LOGFILE"); then
            log_error "Failed to create temporary download file for: $key_file"
            ((++failed_count))
            continue
        fi

        if curl --tlsv1.3 --fail --location --connect-timeout 10 --max-time 30 \
            --silent --show-error -o "$download_path" "$key_url" 2>>"$LOGFILE"; then
            
            debug_success "Downloaded: $key_file"

            if [[ -f "$cache_path" ]]; then
                if cmp -s "$download_path" "$cache_path"; then
                    unchanged=1
                else
                    compare_status=$?
                    if [[ $compare_status -ne 1 ]]; then
                        log_error "Failed to compare cached public key: $key_file"
                        ((++failed_count))
                        rm -f "$download_path"
                        continue
                    fi
                fi
            fi

            if [[ $unchanged -eq 0 ]]; then
                if ! mv -f "$download_path" "$cache_path" 2>>"$LOGFILE"; then
                    log_error "Failed to save public key file to: $cache_path"
                    ((++failed_count))
                    rm -f "$download_path"
                    continue
                fi
                log_success "Saved public key file: $cache_path"
            fi
            rm -f "$download_path"
            
            # Extract fingerprint from downloaded key (without importing)
            if key_details=$(gpg --with-colons --import-options show-only --import "$cache_path" 2>&1); then
                debug_success "Inspected public key file: $key_file"
            else
                local inspection_status=$?
                log_error "GPG inspection failed for $key_file (exit $inspection_status): $key_details"
                ((++failed_count))
                continue
            fi

            if [[ "$key_details" == sec:* || "$key_details" == *$'\nsec:'* ]]; then
                log_error "Refusing to import private key file: $key_file"
                ((++failed_count))
                continue
            fi
            new_fingerprints=$(printf '%s\n' "$key_details" | \
                awk -F: '$1 == "pub" {primary = 1; next} primary && $1 == "fpr" {print $10; primary = 0}')
            if [[ -z "$new_fingerprints" ]]; then
                log_warning "No public key found in: $key_file"
                ((++failed_count))
                continue
            fi

            if [[ $unchanged -eq 1 && ! -e "$import_pending_path" ]]; then
                if ! current_fingerprints=$(gpg --with-colons --list-keys 2>&1); then
                    log_error "Failed to read public keyring: $current_fingerprints"
                    ((++failed_count))
                    continue
                fi
                current_fingerprints=$(printf '%s\n' "$current_fingerprints" | awk -F: '$1 == "fpr" {print $10}')
                already_imported=1
                while IFS= read -r fingerprint; do
                    if ! grep -Fxq "$fingerprint" <<< "$current_fingerprints"; then
                        already_imported=0
                        break
                    fi
                done <<< "$new_fingerprints"
                if [[ $already_imported -eq 1 ]]; then
                    debug_log "Unchanged public key already imported: $cache_path"
                    ((++skipped_count))
                    continue
                fi
            fi

            # Changed content can update an existing key without changing its fingerprint.
            if ! touch "$import_pending_path" 2>>"$LOGFILE"; then
                log_error "Failed to record pending import for: $cache_path"
                ((++failed_count))
                continue
            fi
            if gpg --import "$cache_path" 2>&1 | tee -a "$LOGFILE"; then
                ((++imported_count))
                if ! rm -f "$import_pending_path" 2>>"$LOGFILE"; then
                    log_error "Imported key but failed to clear pending import: $cache_path"
                    ((++failed_count))
                fi
                log_success "Imported public key file: $cache_path"
            else
                log_error "Failed to import: $key_file"
                ((++failed_count))
            fi
        else
            log_error "Failed to download public key file: $key_file"
            ((++failed_count))
        fi
        rm -f "$download_path"
    done <<< "$key_urls"
    
    # Summary
    if [[ $imported_count -gt 0 ]] || [[ $failed_count -gt 0 ]]; then
        log "GPG Key Update Summary:"
        log "  New or updated keys imported: $imported_count"
        log "  Unchanged keys already imported: $skipped_count"
        if [[ $failed_count -gt 0 ]]; then
            log_warning "  Failed imports: $failed_count"
        fi
    else
        debug_log "No new GPG keys to import"
    fi
    
    debug_log "check_and_import_new_keys: Completed"
    [[ $failed_count -eq 0 ]]
}

print_banner() {
    local color="$1"
    local message="$2"
    
    case "$color" in
        green)
            printf '\033[0;32m%s\033[0m\n' "============================================"
            printf '\033[1;32m%s\033[0m\n' "$message"
            printf '\033[0;32m%s\033[0m\n' "============================================"
            ;;
        red)
            printf '\033[0;31m%s\033[0m\n' "============================================"
            printf '\033[1;31m%s\033[0m\n' "$message"
            printf '\033[0;31m%s\033[0m\n' "============================================"
            ;;
        yellow)
            printf '\033[0;33m%s\033[0m\n' "============================================"
            printf '\033[1;33m%s\033[0m\n' "$message"
            printf '\033[0;33m%s\033[0m\n' "============================================"
            ;;
    esac
}

show_error_summary() {
    local total_errors=0
    total_errors=$((${#DOWNLOAD_ERRORS[@]} + ${#GPG_ERRORS[@]} + ${#SQL_ERRORS[@]} + ${#DEPLOY_ERRORS[@]}))
    
    if [[ $total_errors -eq 0 ]]; then
        print_banner green "✓ Update Completed Successfully - No Errors"
        return 0
    fi
    
    # Display big red error summary
    echo ""
    echo ""
    printf '\033[1;41;97m%s\033[0m\n' "╔══════════════════════════════════════════════════════════════════════════════╗"
    printf '\033[1;41;97m%s\033[0m\n' "║                                                                              ║"
    printf '\033[1;41;97m%s\033[0m\n' "║                        ⚠️  ERROR SUMMARY - ATTENTION REQUIRED ⚠️              ║"
    printf '\033[1;41;97m%s\033[0m\n' "║                                                                              ║"
    printf '\033[1;41;97m%s\033[0m\n' "║  Total Errors: $total_errors                                                        ║"
    printf '\033[1;41;97m%s\033[0m\n' "║                                                                              ║"
    printf '\033[1;41;97m%s\033[0m\n' "╚══════════════════════════════════════════════════════════════════════════════╝"
    echo ""
    
    if [[ ${#DOWNLOAD_ERRORS[@]} -gt 0 ]]; then
        printf '\033[1;31m%s\033[0m\n' "📥 DOWNLOAD FAILURES (${#DOWNLOAD_ERRORS[@]}):" 
        for error in "${DOWNLOAD_ERRORS[@]}"; do
            printf '\033[0;31m%s\033[0m\n' "   ✗ $error"
        done
        echo ""
    fi
    
    if [[ ${#GPG_ERRORS[@]} -gt 0 ]]; then
        printf '\033[1;31m%s\033[0m\n' "🔐 GPG DECRYPTION FAILURES (${#GPG_ERRORS[@]}):"
        for error in "${GPG_ERRORS[@]}"; do
            printf '\033[0;31m%s\033[0m\n' "   ✗ $error"
        done
        echo ""
    fi
    
    if [[ ${#SQL_ERRORS[@]} -gt 0 ]]; then
        printf '\033[1;31m%s\033[0m\n' "💾 DATABASE FAILURES (${#SQL_ERRORS[@]}):"
        for error in "${SQL_ERRORS[@]}"; do
            printf '\033[0;31m%s\033[0m\n' "   ✗ $error"
        done
        echo ""
    fi
    
    if [[ ${#DEPLOY_ERRORS[@]} -gt 0 ]]; then
        printf '\033[1;31m%s\033[0m\n' "📦 DEPLOYMENT FAILURES (${#DEPLOY_ERRORS[@]}):"
        for error in "${DEPLOY_ERRORS[@]}"; do
            printf '\033[0;31m%s\033[0m\n' "   ✗ $error"
        done
        echo ""
    fi
    
    printf '\033[1;33m%s\033[0m\n' "💡 RECOMMENDED ACTIONS:"
    printf '\033[0;33m%s\033[0m\n' "   1. Run with --debug flag for detailed diagnostics"
    printf '\033[0;33m%s\033[0m\n' "   2. Check network connectivity to GitHub"
    printf '\033[0;33m%s\033[0m\n' "   3. Review log file: $LOGFILE"
    printf '\033[0;33m%s\033[0m\n' "   4. Verify GPG keys are imported (for GPG errors)"
    printf '\033[0;33m%s\033[0m\n' "   5. Check disk space and permissions"
    echo ""
    
    return 1
}

download_file() {
    local url="$1"
    local output="$2"
    local retries=3
    local error_log staging
    error_log=$(mktemp "$TEMPDIR/curl-error.XXXXXX") || return 1
    staging=$(mktemp "${output}.part.XXXXXX") || {
        rm -f "$error_log"
        return 1
    }
    
    debug_log "Starting download: $url"
    debug_log "Output destination: $output"
    
    local i
    for (( i = 1; i <= retries; i++ )); do
        debug_log "Download attempt $i of $retries for: $url"
        
        if curl --tlsv1.3 --fail --location --connect-timeout 10 --max-time 60 \
            --show-error --silent -o "$staging" "$url" 2>"$error_log"; then
            if [[ ! -s "$staging" ]] || ! mv -f "$staging" "$output"; then
                log_error "Cannot publish non-empty download: $output"
                DOWNLOAD_ERRORS+=("DOWNLOAD FAILED: $url")
                rm -f "$staging" "$error_log"
                return 1
            fi
            verbose_log "Downloaded: $url -> $output"
            debug_success "Downloaded: $url ($(stat -c%s "$output" 2>/dev/null || echo 'unknown') bytes)"
            rm -f "$error_log"
            return 0
        fi
        
        local error_msg=$(cat "$error_log" 2>/dev/null || echo "Unknown error")
        log_warning "Download attempt $i failed for: $url"
        debug_error "Download failed: $error_msg"
        debug_log "Waiting 3 seconds before retry..."
        sleep 3
    done
    
    log_error "Failed to download after $retries attempts"
    log_error "URL: $url"
    log_error "Output: $output"
    if [[ -f "$error_log" ]]; then
        log_error "$(cat "$error_log")"
        rm -f "$error_log"
    fi
    
    # Track error globally
    DOWNLOAD_ERRORS+=("DOWNLOAD FAILED: $url")
    rm -f "$staging"
    
    return 1
}

download_gpg_file() {
    local url="$1"
    local output_base="$2"
    local gpg_error
    gpg_error=$(mktemp "$TEMPDIR/gpg-error.XXXXXX") || return 1
    
    debug_log "Downloading GPG file: $url"
    download_file "$url" "${output_base}.gpg" || {
        rm -f "$gpg_error"
        return 1
    }
    
    # Check if GPG file was actually downloaded and has content
    if [[ ! -f "${output_base}.gpg" ]]; then
        log "ERROR: GPG file was not downloaded: ${output_base}.gpg"
        return 1
    fi
    
    local gpg_size=$(stat -c%s "${output_base}.gpg" 2>/dev/null || echo "0")
    debug_log "Downloaded GPG file size: $gpg_size bytes"
    
    if [[ "$gpg_size" -eq 0 ]]; then
        log "ERROR: Downloaded GPG file is empty: ${output_base}.gpg"
        return 1
    fi
    
    debug_log "Decrypting: ${output_base}.gpg"
    debug_log "Decrypting with the configured server credential (when installed)"
    
    if ! (umask 077; decrypt_gpg_file "${output_base}.gpg" > "$output_base" 2>"$gpg_error"); then
        rm -f "$output_base"
        log_error "Failed to decrypt ${output_base}.gpg"
        log_error "GPG file size: $gpg_size bytes"
        if [[ -f "$gpg_error" ]]; then
            log_error "GPG output: $(cat "$gpg_error")"
            # Check for common GPG errors
            if grep -q "no secret key" "$gpg_error"; then
                log "ERROR: GPG key not found. You may need to import the decryption key."
                log "ERROR: Run: gpg --list-keys to see available keys"
            elif grep -q "decryption failed" "$gpg_error"; then
                log "ERROR: File may be corrupted or encrypted with different key"
            fi
        else
            log "ERROR: No GPG error output available"
        fi
        log "ERROR: Keeping ${output_base}.gpg for manual inspection"
        
        # Track error globally
        GPG_ERRORS+=("GPG DECRYPT FAILED: ${output_base}.gpg")
        
        return 1
    fi
    
    # Check if decrypted file has content
    local decrypted_size=$(stat -c%s "$output_base" 2>/dev/null || echo "0")
    debug_log "Decrypted file size: $decrypted_size bytes"
    
    if [[ "$decrypted_size" -eq 0 ]]; then
        log "ERROR: Decrypted file is empty: $output_base"
        return 1
    fi
    
    if ! sed -i -e "s/\r//g" "$output_base" ||
       ! rm -f "${output_base}.gpg" "$gpg_error"; then
        GPG_ERRORS+=("DECRYPTED FILE PROCESSING FAILED: $output_base")
        return 1
    fi
    verbose_log "Decrypted and cleaned: $output_base"
    debug_success "Decrypted: $output_base ($decrypted_size bytes)"
}

parallel_download() {
    local -n urls=$1
    local pids=()
    local pid_urls=()
    local failed=0
    
    debug_log "Starting ${#urls[@]} parallel downloads"
    
    for item in "${urls[@]}"; do
        IFS='|' read -r url output <<< "$item"
        debug_log "Queuing download: $url"
        download_file "$url" "$output" &
        local pid=$!
        pids+=("$pid")
        pid_urls[$pid]="$url|$output"
    done
    
    # Wait for all downloads to complete and track failures
    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            IFS='|' read -r failed_url failed_output <<< "${pid_urls[$pid]}"
            log_error "Download failed for URL: $failed_url"
            log_error "Expected output: $failed_output"
            DOWNLOAD_ERRORS+=("DOWNLOAD FAILED: $failed_url")
            ((++failed))
        fi
    done
    
    if [[ $failed -gt 0 ]]; then
        log_warning "$failed out of ${#urls[@]} downloads failed"
        return 1
    fi
    
    debug_success "All ${#urls[@]} parallel downloads completed successfully"
    
    debug_log "All parallel downloads completed successfully"
    return 0
}

#======================================================================================
# DATABASE UPDATE FUNCTIONS - PI-HOLE VERSION 6
#======================================================================================

# Bulk-load a CSV file into a SQLite table via the .import dot-command.
# Avoids string interpolation of untrusted values into SQL statements.
#
# Arguments:
#   $1 csv_file   Path to RFC 4180 CSV file (caller is responsible for quoting:
#                 wrap each field in double quotes and double-up embedded quotes)
#   $2 target     Destination table name (must be a trusted identifier)
#   $3 columns    Column list, e.g. "type, domain, enabled"
#   $4 temp_def   Temp staging table column definitions,
#                 e.g. "type INTEGER, domain TEXT, enabled INTEGER"
#   $5 label      Human-readable label used in error messages
#   $6 mode       Optional: "ignore" (default) -> INSERT OR IGNORE,
#                            "replace"          -> INSERT OR REPLACE,
#                            "plain"            -> INSERT
#   $7 clear      Optional: true to replace the target inside the transaction
#
# Returns 0 on success, 1 on failure. Removes its own scratch SQL/err files.
_sqlite_csv_import() {
    local csv_file="$1"
    local target="$2"
    local cols="$3"
    local temp_def="$4"
    local label="$5"
    local mode="${6:-ignore}"
    local clear_table="${7:-false}"
    local insert_kw="INSERT OR IGNORE"

    case "$mode" in
        ignore)  insert_kw="INSERT OR IGNORE" ;;
        replace) insert_kw="INSERT OR REPLACE" ;;
        plain)   insert_kw="INSERT" ;;
        *)
            log "ERROR: _sqlite_csv_import: unknown mode '$mode'"
            return 1
            ;;
    esac

    if [[ ! -s "$csv_file" ]]; then
        debug_log "_sqlite_csv_import: CSV file is empty or missing: $csv_file"
        return 0
    fi

    # Reject embedded single quotes in the path so the .import directive cannot
    # be broken out of. Temp paths under $TEMPDIR should never contain them.
    if [[ "$csv_file" == *\'* ]]; then
        log "ERROR: _sqlite_csv_import: refusing CSV path containing single quote: $csv_file"
        return 1
    fi

    local sql_file="${csv_file%.csv}.sql"
    local sql_error="${csv_file%.csv}.err"
    if [[ -n "${DATABASE_SQL_FILE:-}" ]]; then
        local snapshot
        snapshot=$(mktemp "${DATABASE_SQL_FILE%/*}/rows.XXXXXX") || return 1
        cp "$csv_file" "$snapshot" || return 1
        csv_file="$snapshot"
        sql_file="$DATABASE_SQL_FILE"
    else
        printf '.bail on\n.timeout 10000\nBEGIN IMMEDIATE;\n' > "$sql_file" || return 1
    fi

    {
        printf 'CREATE TEMP TABLE _import_stage (%s);\n' "$temp_def"
        printf '.mode csv\n'
        printf ".import '%s' _import_stage\n" "$csv_file"
        if [[ "$clear_table" == true ]]; then printf 'DELETE FROM %s;\n' "$target"; fi
        printf '%s INTO %s (%s) SELECT %s FROM _import_stage;\n' \
            "$insert_kw" "$target" "$cols" "$cols"
        printf 'DROP TABLE _import_stage;\n'
    } >> "$sql_file" || return 1
    if [[ -n "${DATABASE_SQL_FILE:-}" ]]; then return 0; fi
    printf 'COMMIT;\n' >> "$sql_file" || return 1
    if ! sqlite3 "$GRAVITY_DB" < "$sql_file" 2>"$sql_error"; then
        log "ERROR: Failed bulk-import for $label"
        [[ -s "$sql_error" ]] && log "ERROR: SQL error: $(cat "$sql_error")"
        SQL_ERRORS+=("DATABASE IMPORT FAILED: $label")
        rm -f "$sql_file" "$sql_error"
        return 1
    fi

    rm -f "$sql_file" "$sql_error"
    return 0
}

# Append one CSV row to $1, quoting every remaining argument per RFC 4180.
# Embedded double-quotes are doubled; commas and newlines inside fields are
# preserved safely because each field is wrapped in "...".
_csv_append_row() {
    local file="$1"; shift
    local out="" v escaped first=1
    for v in "$@"; do
        escaped="${v//\"/\"\"}"
        if (( first )); then
            out="\"$escaped\""
            first=0
        else
            out+=",\"$escaped\""
        fi
    done
    printf '%s\n' "$out" >> "$file"
}

# Fast path: stream every non-empty line of $1 into CSV $2 with a constant
# integer prefix and suffix column, e.g. produces:  "<prefix>","<line>","<suffix>"
# Uses a single awk pass instead of a bash while-read loop, which is dramatically
# faster on large lists. Security: line content is data inside RFC 4180 quoting,
# never SQL — embedded quotes are doubled, commas/newlines stay inside the field.
_csv_stage_constcols() {
    local in_file="$1" out_file="$2" prefix="$3" suffix="$4"
    [[ ! -s "$in_file" ]] && { : > "$out_file"; return 0; }
    awk -v p="$prefix" -v s="$suffix" '
        length($0) == 0 { next }
        {
            v = $0
            gsub(/"/, "\"\"", v)
            print "\"" p "\",\"" v "\",\"" s "\""
        }
    ' "$in_file" > "$out_file"
}

# Fast path for adlists: each input line becomes "<id>","<line>","<suffix>"
# id is sequential starting at 1 (matches original behavior of resetting ids
# after DELETE FROM adlist).
_csv_stage_adlist() {
    local in_file="$1" out_file="$2" suffix="$3"
    [[ ! -s "$in_file" ]] && { : > "$out_file"; return 0; }
    awk -v s="$suffix" '
        length($0) == 0 { next }
        {
            v = $0
            gsub(/"/, "\"\"", v)
            id++
            print "\"" id "\",\"" v "\",\"" s "\""
        }
    ' "$in_file" > "$out_file"
}

# Fast path for adlists: each input line becomes "<line>","<suffix>"
_csv_stage_singlecol() {
    local in_file="$1" out_file="$2" suffix="$3"
    [[ ! -s "$in_file" ]] && { : > "$out_file"; return 0; }
    awk -v s="$suffix" '
        length($0) == 0 { next }
        {
            v = $0
            gsub(/"/, "\"\"", v)
            print "\"" v "\",\"" s "\""
        }
    ' "$in_file" > "$out_file"
}

# Filter helper: matches the original `grep -v '#' | grep -v '^$' |
# grep -v '^[[:space:]]*$' | sort -u -f` pipeline exactly:
#   - drops any line containing '#' anywhere (not just leading)
#   - drops empty / whitespace-only lines
#   - sorts unique, case-insensitive
_filter_and_sort() {
    local in_file="$1" out_file="$2"
    awk '
        /#/ { next }
        /^[[:space:]]*$/ { next }
        { print }
    ' "$in_file" | sort -u -f > "$out_file"
}

# Concatenate every file in $1 (a directory, maxdepth 1) matching $2 (a glob)
# into $3, optionally excluding glob $4. Equivalent to:
#   while read -d '' f; do cat "$f" >> "$3"; done < <(find ... -print0)
# but uses one `find -exec cat {} +` instead of one fork per file.
_concat_matching() {
    local dir="$1" glob="$2" out="$3" exclude_glob="${4:-}"
    local -a args=("$dir" -maxdepth 1 -name "$glob")
    if [[ -n "$exclude_glob" ]]; then
        args+=(! -name "${exclude_glob##*/}")
    fi
    debug_log "_concat_matching: Reading $glob in $dir"
    if ! find "${args[@]}" -exec cat {} + > "$out"; then
        log_error "Failed to assemble $glob from $dir"
        return 1
    fi
}

update_allow_regex_v6() {
    local file="$TEMPDIR/final.allow.regex.temp"
    
    debug_log "update_allow_regex_v6: Starting function"
    debug_log "update_allow_regex_v6: Looking for file: $file"
    
    if [[ ! -f "$file" ]]; then
        log "No allow regex file found, skipping"
        debug_log "update_allow_regex_v6: File does not exist, skipping"
        return 0
    fi
    
    # Check if file has content (not empty)
    if [[ ! -s "$file" ]]; then
        log "Allow regex file is empty, skipping"
        debug_log "update_allow_regex_v6: File exists but is empty, skipping"
        return 0
    fi
    
    debug_log "update_allow_regex_v6: File found, size: $(stat -c%s "$file" 2>/dev/null || echo 'unknown') bytes"
    
    print_banner green "Starting Allow Regex List (v6)"
    
    local count=0
    local csv_file="$TEMPDIR/allow_regex_insert.$$.csv"
    debug_log "update_allow_regex_v6: Staging CSV file: $csv_file"
    
    # Type 2 = regex whitelist, enabled = 1. Use awk fast-path; fall back to
    # the bash loop only when verbose logging needs per-line emission.
    if (( VERBOSE )); then
        : > "$csv_file" || return 1
        while IFS= read -r pattern || [[ -n "$pattern" ]]; do
            [[ -z "$pattern" ]] && continue
            _csv_append_row "$csv_file" "2" "$pattern" "1" || return 1
            ((++count))
            verbose_log "Queued allow regex: $pattern"
        done < "$file" || return 1
    else
        _csv_stage_constcols "$file" "$csv_file" "2" "1" || return 1
        count=$(wc -l < "$csv_file" | tr -d ' ') || return 1
        count=${count:-0}
    fi
    
    debug_log "update_allow_regex_v6: Queued $count regex patterns"
    
    if (( count > 0 )); then
        debug_log "update_allow_regex_v6: Executing CSV import"
        if ! _sqlite_csv_import "$csv_file" "domainlist" \
                "type, domain, enabled" \
                "type INTEGER, domain TEXT, enabled INTEGER" \
                "allow regex"; then
            rm -f "$csv_file"
            return 1
        fi
    fi
    
    rm -f "$csv_file"
    log "Prepared $count allow regex patterns"
    debug_success "update_allow_regex_v6: Completed successfully"
    print_banner yellow "Completed Allow Regex List"
}

update_allow_v6() {
    local file="$LISTS_DIR/whitelist.txt"
    
    debug_log "update_allow_v6: Starting function"
    debug_log "update_allow_v6: Looking for file: $file"
    
    if [[ ! -f "$file" ]]; then
        log "No whitelist file found, skipping"
        debug_log "update_allow_v6: File does not exist: $file"
        return 0
    fi
    
    debug_log "update_allow_v6: File found, size: $(stat -c%s "$file" 2>/dev/null || echo 'unknown') bytes"
    
    print_banner green "Starting Allow List (v6)"
    
    # Validate database exists
    if [[ ! -f "$GRAVITY_DB" ]]; then
        log "ERROR: Gravity database not found: $GRAVITY_DB"
        debug_log "update_allow_v6: Database missing, aborting"
        return 1
    fi
    debug_log "update_allow_v6: Database exists: $GRAVITY_DB"
    
    # Stage rows in a CSV file and bulk-load via SQLite's .import for
    # both performance and safe escaping (no SQL string interpolation).
    local count=0
    local csv_file="$TEMPDIR/allow_insert.$$.csv"
    debug_log "update_allow_v6: Staging CSV file: $csv_file"
    
    debug_log "update_allow_v6: Reading domains from $file"
    if (( VERBOSE )); then
        : > "$csv_file" || {
            log "ERROR: Failed to create CSV stage file: $csv_file"
            return 1
        }
        while IFS= read -r domain || [[ -n "$domain" ]]; do
            [[ -z "$domain" ]] && continue
            # Type 0 = exact allowlist, enabled = 1
            _csv_append_row "$csv_file" "0" "$domain" "1" || return 1
            ((++count))
            verbose_log "Queued allow domain: $domain"
        done < "$file" || return 1
    else
        _csv_stage_constcols "$file" "$csv_file" "0" "1" || {
            log "ERROR: Failed to stage CSV: $csv_file"
            return 1
        }
        count=$(wc -l < "$csv_file" | tr -d ' ') || return 1
        count=${count:-0}
    fi
    
    debug_log "update_allow_v6: Queued $count domains for insertion"
    
    local csv_size
    csv_size=$(stat -c%s "$csv_file" 2>/dev/null || echo '0')
    debug_log "update_allow_v6: CSV stage size: $csv_size bytes"
    
    if (( count > 0 )); then
        debug_log "update_allow_v6: Executing CSV import"
        if ! _sqlite_csv_import "$csv_file" "domainlist" \
                "type, domain, enabled" \
                "type INTEGER, domain TEXT, enabled INTEGER" \
                "allow list"; then
            debug_log "update_allow_v6: SQL execution failed, keeping $csv_file for inspection"
            return 1
        fi
    fi
    
    rm -f "$csv_file"
    log "Prepared $count allow domains"
    debug_success "update_allow_v6: Completed successfully"
    print_banner yellow "Completed Allow List"
}

update_regex_v6() {
    local file="$LISTS_DIR/regex.list"
    
    debug_log "update_regex_v6: Starting function"
    debug_log "update_regex_v6: Looking for file: $file"
    
    if [[ ! -f "$file" ]]; then
        log "No regex block file found, skipping"
        debug_log "update_regex_v6: File does not exist, skipping"
        return 0
    fi
    
    debug_log "update_regex_v6: File found, size: $(stat -c%s "$file" 2>/dev/null || echo 'unknown') bytes"
    
    print_banner green "Starting Regex Block List (v6)"
    
    local count=0
    local csv_file="$TEMPDIR/block_regex_insert.$$.csv"
    debug_log "update_regex_v6: Staging CSV file: $csv_file"
    
    # Type 3 = regex blacklist, enabled = 1. Awk fast path; bash loop only
    # when verbose logging is requested.
    if (( VERBOSE )); then
        : > "$csv_file" || return 1
        while IFS= read -r pattern || [[ -n "$pattern" ]]; do
            [[ -z "$pattern" ]] && continue
            _csv_append_row "$csv_file" "3" "$pattern" "1" || return 1
            ((++count))
            verbose_log "Queued block regex: $pattern"
        done < "$file" || return 1
    else
        _csv_stage_constcols "$file" "$csv_file" "3" "1" || return 1
        count=$(wc -l < "$csv_file" | tr -d ' ') || return 1
        count=${count:-0}
    fi
    
    debug_log "update_regex_v6: Queued $count block regex patterns"
    
    if (( count > 0 )); then
        debug_log "update_regex_v6: Executing CSV import"
        if ! _sqlite_csv_import "$csv_file" "domainlist" \
                "type, domain, enabled" \
                "type INTEGER, domain TEXT, enabled INTEGER" \
                "block regex"; then
            rm -f "$csv_file"
            return 1
        fi
    fi
    
    rm -f "$csv_file"
    log "Prepared $count block regex patterns"
    debug_success "update_regex_v6: Completed successfully"
    print_banner yellow "Completed Regex Block List"
}

#======================================================================================
# DATABASE UPDATE FUNCTIONS - VERSION INDEPENDENT
#======================================================================================

update_adlists() {
    local file="$LISTS_DIR/adlists.list"
    
    if [[ ! -s "$file" ]]; then
        log_error "Adlist replacement is missing or empty; retaining the existing database"
        return 1
    fi
    
    print_banner green "Starting Adlist Database Update"
    
    # Format and prepare adlist (single awk pass instead of grep|grep|sort).
    # Matches original `grep -v '#' | grep '/'`: drop any line containing '#'
    # anywhere, keep only lines containing '/'.
    awk '/#/ { next } /\// { print }' "$file" 2>/dev/null \
        | sort -u -f > "$TEMPDIR/formatted_adlist.temp" || {
        log_error "Failed to prepare adlists"
        return 1
    }
    
    # Stage URLs in a CSV file and bulk-load via SQLite's .import. This
    # avoids per-row sqlite3 invocations and SQL string interpolation.
    # Keep explicit IDs while replacing rows inside the import transaction.
    local count=0
    local csv_file="$TEMPDIR/adlist_insert.$$.csv"
    if (( VERBOSE )); then
        : > "$csv_file" || return 1
        local id=1
        while IFS= read -r url || [[ -n "$url" ]]; do
            [[ -z "$url" ]] && continue
            _csv_append_row "$csv_file" "$id" "$url" "1" || return 1
            ((++count))
            ((++id))
            verbose_log "Added adlist: $url"
        done < "$TEMPDIR/formatted_adlist.temp" || return 1
    else
        _csv_stage_adlist "$TEMPDIR/formatted_adlist.temp" "$csv_file" "1" || return 1
        count=$(wc -l < "$csv_file" | tr -d ' ') || return 1
        count=${count:-0}
    fi
    
    if (( count == 0 )); then
        log_error "Adlist replacement contains no URLs; retaining the existing database"
        rm -f "$csv_file"
        return 1
    fi
    if (( count > 0 )); then
        if ! _sqlite_csv_import "$csv_file" "adlist" \
                "id, address, enabled" \
                "id INTEGER, address TEXT, enabled INTEGER" \
                "adlists" \
                "plain" true; then
            rm -f "$csv_file"
            return 1
        fi
    fi
    rm -f "$csv_file"    
    log "Prepared $count replacement adlists"
    print_banner yellow "Completed Adlist Database Update"
}

#======================================================================================
# DATABASE UPDATE DISPATCHER FUNCTIONS
#======================================================================================

update_allow() {
    log "Updating allow lists..."
    debug_log "update_allow: Calling update_allow_v6"
    update_allow_v6
    local result=$?
    debug_log "update_allow: update_allow_v6 returned: $result"
    return $result
}

update_allow_regex() {
    log "Updating allow regex..."
    debug_log "update_allow_regex: Calling update_allow_regex_v6"
    update_allow_regex_v6
    local result=$?
    debug_log "update_allow_regex: update_allow_regex_v6 returned: $result"
    return $result
}

update_block_regex() {
    log "Updating block regex..."
    debug_log "update_block_regex: Calling update_regex_v6"
    update_regex_v6
    local result=$?
    debug_log "update_block_regex: update_regex_v6 returned: $result"
    return $result
}

#======================================================================================
# DATABASE UPDATE WRAPPER FUNCTIONS
#======================================================================================

apply_database_update() (
    umask 077
    local scope="$1" purge="${2:-false}" staging backup temporary
    if [[ ! -f "$GRAVITY_DB" ]]; then
        log_error "Gravity database is missing: $GRAVITY_DB"
        return 1
    fi
    staging=$(mktemp -d "$TEMPDIR/database.XXXXXX") || return 1
    trap 'rm -rf -- "$staging"' EXIT
    local DATABASE_SQL_FILE="$staging/update.sql"
    printf '.bail on\n.timeout 10000\nBEGIN IMMEDIATE;\n' > "$DATABASE_SQL_FILE" || return 1
    if [[ "$purge" == true ]]; then purge_database || return 1; fi
    case "$scope" in
        all)
            update_allow || return 1
            update_allow_regex || return 1
            update_adlists || return 1
            update_block_regex || return 1
            ;;
        allow) update_allow || return 1; update_allow_regex || return 1 ;;
        regex) update_block_regex || return 1 ;;
        *) log_error "Unknown database update scope: $scope"; return 1 ;;
    esac
    printf 'COMMIT;\n' >> "$DATABASE_SQL_FILE" || return 1
    if [[ "$purge" == true ]]; then
        backup="$CONFIG/backups"
        if [[ -L "$backup" ]] || ! install -d -m 700 "$backup"; then
            log_error "Cannot prepare private database backup directory"
            return 1
        fi
        temporary=$(mktemp "$backup/.gravity.XXXXXX") || return 1
        if [[ "$temporary" == *\'* ]] ||
           ! sqlite3 -cmd ".timeout 10000" "$GRAVITY_DB" ".backup '$temporary'" ||
           ! mv -f "$temporary" "$backup/gravity-before-purge.db"; then
            rm -f "$temporary"
            log_error "Database backup failed; purge was not started"
            return 1
        fi
        log "Pre-purge database backup: $backup/gravity-before-purge.db"
    fi
    if ! sqlite3 "$GRAVITY_DB" < "$DATABASE_SQL_FILE" 2>"$staging/errors"; then
        log_error "Database transaction failed; uncommitted changes were rolled back"
        if [[ -s "$staging/errors" ]]; then log_error "$(cat "$staging/errors")"; fi
        return 1
    fi
    log_success "Database transaction committed"
)

update_pihole_database() {
    if ! apply_database_update all "${1:-false}"; then
        SQL_ERRORS+=("FULL DATABASE TRANSACTION FAILED")
        return 1
    fi
    return 0
}

update_pihole_database_allow_only() {
    log "=== Starting allow list database update ==="
    log "Pi-hole version: $PIHOLE_VERSION"
    
    if ! apply_database_update allow; then
        SQL_ERRORS+=("ALLOW DATABASE TRANSACTION FAILED")
        return 1
    fi
    
    log "=== Allow list database update completed ==="
}

update_pihole_database_regex_only() {
    log "=== Starting regex block database update ==="
    log "Pi-hole version: $PIHOLE_VERSION"
    
    if ! apply_database_update regex; then
        SQL_ERRORS+=("REGEX DATABASE TRANSACTION FAILED")
        return 1
    fi
    
    log "=== Regex block database update completed ==="
}

#======================================================================================
# CORE FUNCTIONS
#======================================================================================

system_update() {
    log "Starting system update..."
    apt-get update || return 1
    apt-get dist-upgrade -y || return 1
    apt autoremove -y || return 1
    log "System update completed"
}

download_scripts() {
    log "Downloading configuration and scripts..."
    debug_log "download_scripts: Starting script downloads"
    
    local downloads=(
        "${REPO_BASE}/scripts/refresh.sh|$TEMPDIR/refresh.sh"
        "${REPO_BASE}/scripts/Research.sh|$TEMPDIR/Research.sh"
        "${REPO_BASE}/scripts/wireguard-manager.sh|$TEMPDIR/wireguard-manager.sh"
        "${REPO_BASE}/scripts/ssh-yubikey.sh|$TEMPDIR/ssh-yubikey.sh"
        "${REPO_BASE}/scripts/gpg-credentials.sh|$TEMPDIR/gpg-credentials.sh"
        "${REPO_BASE}/scripts/gpg-rotate.sh|$TEMPDIR/gpg-rotate.sh"
    )
    
    debug_log "download_scripts: Downloading ${#downloads[@]} files"
    if ! parallel_download downloads; then
        log_error "Script download failed; retaining installed scripts"
        debug_log "download_scripts: parallel_download returned error, checking which files succeeded"
        
        # Log which files were successfully downloaded
        for item in "${downloads[@]}"; do
            IFS='|' read -r url output <<< "$item"
            if [[ -f "$output" ]]; then
                debug_success "download_scripts: $output exists"
            else
                log_warning "Failed to download: $output"
                debug_error "download_scripts: $output does not exist"
            fi
        done
        return 1
    else
        debug_success "All ${#downloads[@]} scripts downloaded successfully"
    fi
    
    debug_log "download_scripts: Making scripts executable"
    local item script
    for item in "${downloads[@]}"; do
        script="${item#*|}"
        if ! bash -n "$script"; then
            DOWNLOAD_ERRORS+=("INVALID SCRIPT: ${script##*/}")
            log_error "Downloaded script failed syntax validation: $script"
            return 1
        fi
    done
    debug_log "download_scripts: Completed"
}

deploy_scripts() {
    local script mode temporary
    local -a scripts=(refresh.sh Research.sh wireguard-manager.sh ssh-yubikey.sh gpg-credentials.sh gpg-rotate.sh)
    for script in "${scripts[@]}"; do
        if [[ ! -s "$TEMPDIR/$script" ]] || ! bash -n "$TEMPDIR/$script"; then
            DEPLOY_ERRORS+=("INVALID OR MISSING SCRIPT: $script")
            log_error "Refusing incomplete script deployment: $script"
            return 1
        fi
    done
    for script in "${scripts[@]}"; do
        mode=755
        [[ "$script" != gpg-credentials.sh ]] || mode=644
        temporary=$(mktemp "$FINISHED/.${script}.XXXXXX") || return 1
        if [[ -L "$FINISHED/$script" ]] ||
           ! install -m "$mode" "$TEMPDIR/$script" "$temporary" ||
           ! mv -f "$temporary" "$FINISHED/$script"; then
            rm -f "$temporary"
            DEPLOY_ERRORS+=("DEPLOY FAILED: $script")
            log_error "Failed to install $script"
            return 1
        fi
        log_success "Installed: $script"
    done
}

download_full_config() {
    log "Downloading full configuration..."
    
    # Download adlists
    download_file "${REPO_BASE}/lists/adlists/main.adlist.list" "$TEMPDIR/adlists.list" || {
        log "ERROR: Failed to download adlists"
        return 1
    }
    
    # Download regex lists in parallel
    local regex_files=(
        "${REPO_BASE}/lists/regex/main.regex|$TEMPDIR/main.regex"
        "${REPO_BASE}/lists/regex/oTLD.regex|$TEMPDIR/oTLD.regex"
        "${REPO_BASE}/lists/regex/uslocal.regex|$TEMPDIR/uslocal.regex"
    )
    parallel_download regex_files || {
        log "ERROR: Failed to download regex files"
        return 1
    }
    
    # Clean line endings
    sed -i -e "s/\r//g" $TEMPDIR/*.regex 2>/dev/null || true
    
    # Download encrypted country regex
    download_gpg_file "${REPO_BASE_BINARY}/lists/regex/country.regex.gpg" "$TEMPDIR/country.regex" || {
        log "ERROR: Failed to download/decrypt country.regex.gpg"
        log "ERROR: This is likely a GPG key issue"
        return 1
    }
}

download_security_config() {
    log "Downloading security configuration..."
    debug_log "download_security_config: Starting"
    
    if ! download_file "${REPO_BASE}/lists/adlists/security_basic_adlist.list" "$TEMPDIR/adlists.list"; then
        log_error "Failed to download security adlist"
        return 1
    fi
    
    local security_files=(
        "${REPO_BASE}/lists/regex/basic_security.regex|$TEMPDIR/basic_security.regex"
        "${REPO_BASE}/lists/regex/oTLD.regex|$TEMPDIR/oTLD.regex"
    )
    
    debug_log "download_security_config: Downloading ${#security_files[@]} regex files"
    if ! parallel_download security_files; then
        log_error "Security regex downloads failed; retaining active configuration"
        return 1
    else
        debug_success "All ${#security_files[@]} security regex files downloaded successfully"
    fi
    
    sed -i -e "s/\r//g" $TEMPDIR/*.regex 2>/dev/null || true
    
    # Download encrypted files
    debug_log "download_security_config: Downloading encrypted regex files"
    if ! download_gpg_file "${REPO_BASE_BINARY}/lists/regex/basic_country.regex.gpg" "$TEMPDIR/basic_country.regex"; then
        log_error "Failed to download basic_country.regex.gpg"
        return 1
    fi
    
    if ! download_gpg_file "${REPO_BASE_BINARY}/lists/regex/encrypted.regex.gpg" "$TEMPDIR/encrypted.regex"; then
        log_error "Failed to download encrypted.regex.gpg"
        return 1
    fi
    
    debug_log "download_security_config: Completed"
}

download_test_lists() {
    [[ "$test_system" != "yes" ]] && { debug_log "Test system disabled, skipping test lists"; return 0; }
    
    log "Downloading test lists..."
    debug_log "download_test_lists: Starting"
    
    if ! download_file "${REPO_BASE}/lists/test-files/trial.adlist.list" "$TEMPDIR/adlists.list.trial.temp"; then
        log_warning "Failed to download trial.adlist.list, creating empty file"
        touch "$TEMPDIR/adlists.list.trial.temp" || {
            log_error "Cannot create trial.adlist.list"
            return 1
        }
    fi
    
    debug_log "download_test_lists: Merging trial adlists with main adlists"
    # Matches original `grep -v "#"`: drop any line containing '#' anywhere.
    cat "$TEMPDIR/adlists.list.trial.temp" "$TEMPDIR/adlists.list" 2>/dev/null \
        | awk '/#/ { next } { print }' \
        | sort -u -f > "$TEMPDIR/adlists.list.temp" || {
        log_warning "Failed to merge adlists, using original"
        cp "$TEMPDIR/adlists.list" "$TEMPDIR/adlists.list.temp" 2>/dev/null
    }
    mv "$TEMPDIR/adlists.list.temp" "$TEMPDIR/adlists.list" || log_warning "Failed to update adlists.list"
    
    if ! download_file "${REPO_BASE}/lists/test-files/test.regex" "$TEMPDIR/test.regex"; then
        log_warning "Failed to download test.regex, creating empty file"
        touch "$TEMPDIR/test.regex" || log_error "Cannot create test.regex"
    fi
    
    if ! download_gpg_file "${REPO_BASE_BINARY}/lists/test-files/test.allow.gpg" "$TEMPDIR/test.allow.temp"; then
        log_warning "Failed to download test.allow.gpg, creating empty file"
        touch "$TEMPDIR/test.allow.temp" || log_error "Cannot create test.allow.temp"
    fi
    
    if ! download_gpg_file "${REPO_BASE_BINARY}/lists/test-files/test.block.encrypt.gpg" "$TEMPDIR/test.block.encrypt.temp"; then
        log_warning "Failed to download test.block.encrypt.gpg, creating empty file"
        touch "$TEMPDIR/test.block.encrypt.temp" || log_error "Cannot create test.block.encrypt.temp"
    fi
    
    debug_log "download_test_lists: Completed"
}

download_public_allowlists() {
    log "Downloading public allow lists..."
    debug_log "download_public_allowlists: Starting"
    
    local allow_files=(
        "${REPO_BASE}/lists/allow/basic.allow|$TEMPDIR/basic.allow.temp"
        "${REPO_BASE}/lists/allow/adlist.allow|$TEMPDIR/adlist.allow.temp"
    )
    
    debug_log "download_public_allowlists: Downloading ${#allow_files[@]} files"
    if ! parallel_download allow_files; then
        log_error "Allow list downloads failed; retaining active configuration"
        return 1
    else
        debug_success "All ${#allow_files[@]} allow lists downloaded successfully"
    fi
    
    # Add newlines and copy local config
    echo " " >> "$TEMPDIR/basic.allow.temp" 2>/dev/null || log "WARNING: Cannot append to basic.allow.temp"
    echo " " >> "$TEMPDIR/adlist.allow.temp" 2>/dev/null || log "WARNING: Cannot append to adlist.allow.temp"
    cp "$CONFIG/perm_allow.conf" "$TEMPDIR/perm.allow.temp" 2>/dev/null || {
        debug_log "download_public_allowlists: perm_allow.conf not found or cannot copy"
        touch "$TEMPDIR/perm.allow.temp" || log "WARNING: Cannot create perm.allow.temp"
    }
    debug_log "download_public_allowlists: Completed"
}

download_security_allowlists() {
    log "Downloading security allow lists..."
    debug_log "download_security_allowlists: Starting"
    
    if ! download_file "${REPO_BASE}/lists/allow/security_only.allow" "$TEMPDIR/security_only.allow.temp"; then
        log_error "Failed to download security_only.allow"
        return 1
    fi
    
    debug_log "download_security_allowlists: Completed"
}

download_encrypted_allowlists() {
    log "Downloading encrypted allow lists..."
    debug_log "download_encrypted_allowlists: Starting"
    
    local encrypted_lists=(
        encrypt financial civic international medical tech
    )
    
    local pids=() failed=0
    local -A pid_lists=()
    for list in "${encrypted_lists[@]}"; do
        debug_log "download_encrypted_allowlists: Downloading ${list}.allow.gpg"
        (
            if ! download_gpg_file "${REPO_BASE_BINARY}/lists/allow/${list}.allow.gpg" "$TEMPDIR/${list}.allow.temp"; then
                log_error "Failed to download/decrypt ${list}.allow.gpg"
                exit 1
            fi
        ) &
        pids+=("$!")
        pid_lists[${pids[-1]}]="$list"
    done
    
    debug_log "download_encrypted_allowlists: Waiting for ${#pids[@]} downloads to complete"
    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            GPG_ERRORS+=("ENCRYPTED ALLOW LIST FAILED: ${pid_lists[$pid]}")
            ((++failed))
        fi
    done
    (( failed == 0 )) || return 1
    
    debug_log "download_encrypted_allowlists: Completed"
}

download_regex_allowlists() {
    log "Downloading regex allow lists..."
    debug_log "download_regex_allowlists: Starting"
    
    if ! download_file "${REPO_BASE}/lists/allow/regex.allow" "$TEMPDIR/regex.allow.regex.temp"; then
        log_error "Failed to download regex.allow"
        return 1
    fi
    
    if ! cp "$CONFIG/allow_wild.conf" "$TEMPDIR/allow_wild.allow.regex.temp" 2>/dev/null; then
        debug_log "download_regex_allowlists: allow_wild.conf not found, creating empty file"
        touch "$TEMPDIR/allow_wild.allow.regex.temp" || log "WARNING: Cannot create allow_wild.allow.regex.temp"
    fi
    
    if ! download_gpg_file "${REPO_BASE_BINARY}/lists/allow/encrypt.regex.allow.gpg" "$TEMPDIR/encrypt.regex.allow.regex.temp"; then
        log_error "Failed to download/decrypt encrypt.regex.allow.gpg"
        return 1
    fi
    
    debug_log "download_regex_allowlists: Completed"
}

download_encrypted_blocklists() {
    log "Downloading encrypted block lists..."
    debug_log "download_encrypted_blocklists: Starting"
    
    local block_lists=(
        custom propaganda spam media
    )
    
    local pids=() failed=0
    local -A pid_lists=()
    for list in "${block_lists[@]}"; do
        debug_log "download_encrypted_blocklists: Downloading ${list}.block.encrypt.gpg"
        (
            if ! download_gpg_file "${REPO_BASE_BINARY}/lists/blocks/${list}.block.encrypt.gpg" "$TEMPDIR/${list}.block.encrypt.temp"; then
                log_error "Failed to download/decrypt ${list}.block.encrypt.gpg"
                exit 1
            fi
        ) &
        pids+=("$!")
        pid_lists[${pids[-1]}]="$list"
    done
    
    debug_log "download_encrypted_blocklists: Waiting for ${#pids[@]} downloads to complete"
    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            GPG_ERRORS+=("ENCRYPTED BLOCK LIST FAILED: ${pid_lists[$pid]}")
            ((++failed))
        fi
    done
    (( failed == 0 )) || return 1
    
    debug_log "download_encrypted_blocklists: Completed"
}

assemble_and_deploy() {
    local purge="${1:-false}"
    log "Assembling and deploying configurations..."
    debug_log "assemble_and_deploy: Starting file assembly"
    
    # Assemble allow regex files with proper glob handling
    debug_log "assemble_and_deploy: Assembling allow regex lists"
    : > "$TEMPDIR/final.allow.regex.temp"
    
    _concat_matching "$TEMPDIR" '*.allow.regex.temp' "$TEMPDIR/final.allow.regex.temp.raw" || return 1
    
    if [[ -f "$TEMPDIR/final.allow.regex.temp.raw" && -s "$TEMPDIR/final.allow.regex.temp.raw" ]]; then
        _filter_and_sort "$TEMPDIR/final.allow.regex.temp.raw" "$TEMPDIR/final.allow.regex.temp" || return 1
        rm -f "$TEMPDIR/final.allow.regex.temp.raw"
        debug_log "assemble_and_deploy: Allow regex assembled: $(wc -l < "$TEMPDIR/final.allow.regex.temp" 2>/dev/null || echo 0) entries"
    else
        debug_log "assemble_and_deploy: No allow regex files found"
    fi
    
    # Assemble allow lists with proper glob handling
    debug_log "assemble_and_deploy: Assembling allow lists"
    : > "$TEMPDIR/final.allow.temp"
    
    _concat_matching "$TEMPDIR" '*.allow.temp' "$TEMPDIR/final.allow.temp.raw" '*.allow.regex.temp' || return 1
    
    if [[ -f "$TEMPDIR/final.allow.temp.raw" && -s "$TEMPDIR/final.allow.temp.raw" ]]; then
        _filter_and_sort "$TEMPDIR/final.allow.temp.raw" "$TEMPDIR/final.allow.temp" || return 1
        rm -f "$TEMPDIR/final.allow.temp.raw"
        debug_log "assemble_and_deploy: Allow list assembled: $(wc -l < "$TEMPDIR/final.allow.temp" 2>/dev/null || echo 0) entries"
    else
        debug_log "assemble_and_deploy: No allow files found"
    fi
    
    # Assemble regex block lists with proper glob handling
    debug_log "assemble_and_deploy: Assembling regex block lists"
    : > "$TEMPDIR/regex.list"
    
    _concat_matching "$TEMPDIR" '*.regex' "$TEMPDIR/regex.list.raw" || return 1
    
    if [[ -f "$TEMPDIR/regex.list.raw" && -s "$TEMPDIR/regex.list.raw" ]]; then
        _filter_and_sort "$TEMPDIR/regex.list.raw" "$TEMPDIR/regex.list" || return 1
        rm -f "$TEMPDIR/regex.list.raw"
        debug_log "assemble_and_deploy: Regex list assembled: $(wc -l < "$TEMPDIR/regex.list" 2>/dev/null || echo 0) entries"
    else
        debug_log "assemble_and_deploy: No regex files found"
    fi
    
    # Assemble encrypted block lists with proper glob handling
    debug_log "assemble_and_deploy: Assembling encrypted block lists"
    : > "$CONFIG/encrypt.list"
    
    _concat_matching "$TEMPDIR" '*.block.encrypt.temp' "$CONFIG/encrypt.list.raw" || return 1
    
    if [[ -f "$CONFIG/encrypt.list.raw" && -s "$CONFIG/encrypt.list.raw" ]]; then
        _filter_and_sort "$CONFIG/encrypt.list.raw" "$CONFIG/encrypt.list" || return 1
        rm -f "$CONFIG/encrypt.list.raw"
        debug_log "assemble_and_deploy: Encrypt list assembled: $(wc -l < "$CONFIG/encrypt.list" 2>/dev/null || echo 0) entries"
    else
        debug_log "assemble_and_deploy: No encrypted block files found"
    fi
    
    # Deploy files to CONFIG/lists/ (Pi-hole v6 reads from gravity.db, these are our source-of-truth copies)
    debug_log "assemble_and_deploy: Deploying configuration files to $LISTS_DIR"
    mkdir -p "$LISTS_DIR"
    mv "$TEMPDIR/regex.list" "$LISTS_DIR/regex.list" || {
        log "WARNING: Failed to deploy regex.list"
        DEPLOY_ERRORS+=("DEPLOY FAILED: regex.list to $LISTS_DIR/regex.list")
        return 1
    }
    mv "$TEMPDIR/final.allow.temp" "$LISTS_DIR/whitelist.txt" || {
        log "WARNING: Failed to deploy whitelist.txt"
        DEPLOY_ERRORS+=("DEPLOY FAILED: whitelist.txt to $LISTS_DIR/whitelist.txt")
        return 1
    }
    mv "$TEMPDIR/adlists.list" "$LISTS_DIR/adlists.list" || {
        log "WARNING: Failed to deploy adlists.list"
        DEPLOY_ERRORS+=("DEPLOY FAILED: adlists.list to $LISTS_DIR/adlists.list")
        return 1
    }
    
    # CFconfig is now generated locally during installation, not downloaded
    debug_log "assemble_and_deploy: CFconfig generation handled by installer"
    
    deploy_scripts || return 1
    
    # Update database directly (integrated functionality)
    debug_log "assemble_and_deploy: Starting database update"
    update_pihole_database "$purge" || return 1
    debug_log "assemble_and_deploy: Completed"
}

assemble_and_deploy_regex_only() {
    log "Assembling and deploying regex configurations..."
    debug_log "assemble_and_deploy_regex_only: Starting"
    
    # Assemble only regex block lists with proper glob handling
    : > "$TEMPDIR/regex.list"
    
    _concat_matching "$TEMPDIR" '*.regex' "$TEMPDIR/regex.list.raw"
    
    if [[ -f "$TEMPDIR/regex.list.raw" && -s "$TEMPDIR/regex.list.raw" ]]; then
        _filter_and_sort "$TEMPDIR/regex.list.raw" "$TEMPDIR/regex.list"
        rm -f "$TEMPDIR/regex.list.raw"
        debug_log "assemble_and_deploy_regex_only: Assembled $(wc -l < "$TEMPDIR/regex.list" 2>/dev/null || echo 0) entries"
    else
        log_warning "No regex files found to assemble"
    fi
    
    # Deploy regex file to CONFIG/lists/ (Pi-hole v6 reads from gravity.db, this is our source-of-truth copy)
    if [[ -f "$TEMPDIR/regex.list" && -s "$TEMPDIR/regex.list" ]]; then
        mkdir -p "$LISTS_DIR"
        mv "$TEMPDIR/regex.list" "$LISTS_DIR/regex.list" || {
            log_error "Failed to deploy regex.list"
            DEPLOY_ERRORS+=("DEPLOY FAILED: regex.list")
        }
    else
        log_warning "No regex content to deploy"
    fi
    
    # Update database with regex only (integrated functionality)
    update_pihole_database_regex_only
    
    debug_log "assemble_and_deploy_regex_only: Completed"
}

restart_services() {
    log "Restarting Pi-hole services..."
    
    # Update gravity database (Pi-hole v6 command, includes DNS reload)
    pihole updateGravity || return 1
    
    log "Pi-hole services restarted"
}

cleanup() {
    log "Cleaning up temporary files..."
    debug_log "cleanup: Removing all files from $TEMPDIR"
    
    # Original code ran 9 explicit `rm -f *.ext` calls and then this same
    # `rm -rf "$TEMPDIR"/*` — so the explicit calls were redundant. Keep the
    # final, equivalent step (matches original glob: does NOT touch dotfiles).
    if [[ -n "${TEMPDIR:-}" && -d "$TEMPDIR" ]]; then
        rm -rf "${TEMPDIR:?}"/* 2>/dev/null || true
    fi
    
    debug_log "cleanup: Temp directory cleaned"
}

purge_database() {
    if [[ -z "${DATABASE_SQL_FILE:-}" ]]; then
        log_error "Refusing an unstaged database purge"
        return 1
    fi
    # Adlists are replaced by their validated import in the same transaction.
    printf 'DELETE FROM domainlist;\n' >> "$DATABASE_SQL_FILE"
}

#======================================================================================
# COMMAND FUNCTIONS
#======================================================================================

cmd_refresh() {
    log "=== Starting script refresh ==="
    download_scripts || return 1
    deploy_scripts || return 1
    log "Script refresh completed"
    
    # Cleanup temp files
    cleanup
    
    # Show error summary
    show_error_summary
}

cmd_full_update() {
    local purge="${1:-false}"
    log "=== Starting full update ==="
    debug_log "cmd_full_update: Comprehensive update with all components"
    
    # Check and import new GPG keys
    check_and_import_new_keys || log_warning "GPG key check had issues"
    
    # System update
    if ! system_update; then
        DEPLOY_ERRORS+=("SYSTEM PACKAGE UPDATE FAILED")
        log_warning "System package update failed; continuing list maintenance"
    fi
    
    # Download scripts
    download_scripts || return 1
    
    # Download configurations based on type
    if [[ "$Type" == "security" ]]; then
        download_security_config || return 1
        download_security_allowlists || return 1
    else
        download_full_config || return 1
        download_test_lists || return 1
    fi
    
    # Download all allow and block lists (comprehensive)
    download_public_allowlists || return 1
    download_regex_allowlists || return 1
    download_encrypted_allowlists || return 1
    download_encrypted_blocklists || return 1
    
    # Deploy and update database
    assemble_and_deploy "$purge" || {
        log_error "Assembly and deployment failed"
        show_error_summary
        return 1
    }
    
    # Restart services
    if ! restart_services; then
        DEPLOY_ERRORS+=("PI-HOLE GRAVITY/RELOAD FAILED")
        log_error "Pi-hole gravity update/reload failed"
    fi
    
    # Cleanup
    cleanup
    
    log "=== Full update completed ==="
    
    # Show error summary
    show_error_summary
}

cmd_allow_update() {
    log "=== Starting allow list update ==="
    debug_log "cmd_allow_update: Starting"
    
    if [[ "$Type" == "security" ]]; then
        download_security_allowlists
    fi
    
    download_public_allowlists
    download_regex_allowlists
    download_encrypted_allowlists
    
    # Assemble allow regex lists with proper glob handling
    debug_log "cmd_allow_update: Assembling allow regex lists"
    
    # Initialize empty final file
    : > "$TEMPDIR/final.allow.regex.temp"
    
    # Use find to safely handle glob patterns (avoids issues when no files match)
    _concat_matching "$TEMPDIR" '*.allow.regex.temp' "$TEMPDIR/final.allow.regex.temp.raw"
    
    # Filter and dedupe if we have content
    if [[ -f "$TEMPDIR/final.allow.regex.temp.raw" && -s "$TEMPDIR/final.allow.regex.temp.raw" ]]; then
        _filter_and_sort "$TEMPDIR/final.allow.regex.temp.raw" "$TEMPDIR/final.allow.regex.temp"
        rm -f "$TEMPDIR/final.allow.regex.temp.raw"
        debug_log "cmd_allow_update: Allow regex patterns assembled: $(wc -l < "$TEMPDIR/final.allow.regex.temp") entries"
    else
        debug_log "cmd_allow_update: No allow regex files found to assemble"
    fi
    
    # Assemble regular allow lists with proper glob handling
    debug_log "cmd_allow_update: Assembling allow lists"
    
    # Initialize empty final file
    : > "$TEMPDIR/final.allow.temp"
    
    # Use find to safely handle glob patterns
    _concat_matching "$TEMPDIR" '*.allow.temp' "$TEMPDIR/final.allow.temp.raw" '*.allow.regex.temp'
    
    # Filter and dedupe if we have content
    if [[ -f "$TEMPDIR/final.allow.temp.raw" && -s "$TEMPDIR/final.allow.temp.raw" ]]; then
        _filter_and_sort "$TEMPDIR/final.allow.temp.raw" "$TEMPDIR/final.allow.temp"
        rm -f "$TEMPDIR/final.allow.temp.raw"
        debug_log "cmd_allow_update: Allow domains assembled: $(wc -l < "$TEMPDIR/final.allow.temp") entries"
    else
        debug_log "cmd_allow_update: No allow files found to assemble"
    fi
    
    # Deploy allow lists to CONFIG/lists/ (Pi-hole v6 reads from gravity.db, this is our source-of-truth copy)
    if [[ -f "$TEMPDIR/final.allow.temp" && -s "$TEMPDIR/final.allow.temp" ]]; then
        mkdir -p "$LISTS_DIR"
        mv "$TEMPDIR/final.allow.temp" "$LISTS_DIR/whitelist.txt" || {
            log_error "Failed to deploy whitelist.txt"
            DEPLOY_ERRORS+=("DEPLOY FAILED: whitelist.txt")
        }
    else
        log_warning "No allow list content to deploy"
    fi
    
    # Update database with allow lists only (integrated functionality)
    update_pihole_database_allow_only
    
    # Reload lists only — purely additive, do not rebuild gravity
    log "Reloading Pi-hole lists (additive update)..."
    pihole reloadlists
    
    cleanup
    
    log "=== Allow list update completed ==="
    debug_log "cmd_allow_update: Completed"
    
    # Show error summary
    show_error_summary
}

cmd_quick_update() {
    log "=== Starting quick update (no system upgrade) ==="
    
    download_scripts
    
    if [[ "$Type" == "security" ]]; then
        download_security_config
        download_security_allowlists
    else
        download_full_config
        download_test_lists
    fi
    
    download_public_allowlists
    download_regex_allowlists
    download_encrypted_allowlists
    download_encrypted_blocklists
    
    assemble_and_deploy
    restart_services
    cleanup
    
    log "=== Quick update completed ==="
    
    # Show error summary
    show_error_summary
}

cmd_purge_and_update() {
    log "=== Starting purge and full update ==="
    log "WARNING: This will clear all existing Pi-hole lists and rebuild from scratch"
    
    cmd_full_update true
}

cmd_block_regex_update() {
    log "=== Starting block regex update ==="
    
    if [[ "$Type" == "security" ]]; then
        download_security_config
    else
        download_full_config
        download_test_lists
    fi
    
    assemble_and_deploy_regex_only
    
    # Reload lists only — purely additive, do not rebuild gravity
    log "Reloading Pi-hole lists (additive update)..."
    pihole reloadlists
    
    cleanup
    
    log "=== Block regex update completed ==="
    
    # Show error summary
    show_error_summary
}

show_help() {
    cat << 'EOF'
Pi-hole Update Script - Fully Integrated & Optimized Version

DESCRIPTION:
    Combines update/download functionality with database management in a single script.
    No separate database update script needed - all functionality is integrated.

USAGE:
    ./updates.sh [command] [options]

COMMANDS:
    refresh             Update all script files from repository
    full-update         Update system packages, scripts, and lists (default)
    allow-update        Update only allow/whitelist configurations
    block-regex-update  Update only regex block lists
    quick-update        Update Pi-hole configs without system upgrade
    purge-and-update    Back up and replace lists in one database transaction
    help                Show this help message

OPTIONS:
    --verbose       Enable verbose logging
    --debug         Enable debug mode (includes verbose + detailed error tracking)
    --no-reboot     Skip automatic reboot check

EXAMPLES:
    # Full update (default behavior)
    ./updates.sh full-update

    # Update only allow lists
    ./updates.sh allow-update

    # Update only block regex lists
    ./updates.sh block-regex-update

    # Purge all lists and rebuild (use when lists are corrupted)
    ./updates.sh purge-and-update

    # Refresh scripts with verbose output
    ./updates.sh refresh --verbose

CRON EXAMPLES:
    # Daily full update at 3 AM
    0 3 * * * /scripts/Finished/updates.sh full-update >> /var/log/pihole-cron.log 2>&1

    # Update allow lists every 6 hours
    0 */6 * * * /scripts/Finished/updates.sh allow-update

    # Update block regex lists every 4 hours
    0 */4 * * * /scripts/Finished/updates.sh block-regex-update

    # Refresh the update manager weekly on Sunday at 2 AM
    0 2 * * 0 bash /scripts/Finished/refresh.sh

    # Quick update twice daily
    0 8,20 * * * /scripts/Finished/updates.sh quick-update

    # Monthly purge and rebuild (first Sunday at 4 AM)
    0 4 1-7 * 0 /scripts/Finished/updates.sh purge-and-update

NOTES:
    - Requires Pi-hole v6
    - All database updates are handled internally
    - Logs to /var/log/pihole-updates.log

EOF
}

#======================================================================================
# MAIN EXECUTION
#======================================================================================

main() {
    # Parse options
    local command="${1:-full-update}"
    shift || true
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --verbose)
                VERBOSE=1
                log "Verbose mode enabled"
                ;;
            --debug)
                DEBUG=1
                VERBOSE=1
                log "Debug mode enabled (includes verbose)"
                ;;
            --no-reboot)
                NO_REBOOT=1
                ;;
            *)
                log "Unknown option: $1"
                show_help
                exit 1
                ;;
        esac
        shift
    done
    
    # Create temp directory if needed
    mkdir -p "$TEMPDIR"
    
    # Check network connectivity if downloading
    if [[ "$command" != "help" ]] && [[ "$command" != "--help" ]] && [[ "$command" != "-h" ]]; then
        check_network || {
            log "ERROR: Network check failed, cannot proceed with $command"
            exit 1
        }
        
        # Check GPG configuration for commands that need decryption
        if [[ "$command" == "full-update" || "$command" == "quick-update" ||
              "$command" == "purge-and-update" || "$command" == "allow-update" ||
              "$command" == "block-regex-update" ]]; then
            check_gpg_keys || {
                log "ERROR: GPG check failed - encrypted files cannot be decrypted"
                log "ERROR: Either import your GPG private key or skip encrypted files"
                exit 1
            }
        fi
    fi
    
    # Execute command
    case "$command" in
        refresh)
            cmd_refresh
            ;;
        full-update)
            cmd_full_update
            ;;
        allow-update)
            cmd_allow_update
            ;;
        block-regex-update)
            cmd_block_regex_update
            ;;
        quick-update)
            cmd_quick_update
            ;;
        purge-and-update)
            cmd_purge_and_update
            ;;
        help|--help|-h)
            show_help
            exit 0
            ;;
        *)
            log "Unknown command: $command"
            show_help
            exit 1
            ;;
    esac
}

# Run main function with all arguments
main "$@"
