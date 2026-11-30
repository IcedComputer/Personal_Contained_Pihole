# Pi-hole + WireGuard VPN Installer

**File:** README.md  
**Version:** 2.0.3  
**Created:** 2025-12-07  
**Last Updated:** 2026-11-30

**Repository:** Personal_Contained_Pihole

---

## Overview

Automated installer for Pi-hole DNS ad-blocking with WireGuard VPN on Raspberry Pi, Ubuntu Server, and Azure VMs. Includes comprehensive security hardening, encrypted list support, and automated maintenance.

### Key Features

- ✅ **Pi-hole v6 Support** - Direct gravity.db manipulation with SQL transactions
- ✅ **One-Command Installation** - Interactive or fully unattended setup
- ✅ **Recursive DNS** - Unbound for maximum privacy (no third-party logging)
- ✅ **WireGuard VPN** - Optional VPN with easy client management
- ✅ **Security Hardening** - SSH hardening, Fail2Ban with progressive banning, MFA support
- ✅ **Automated Updates** - Scheduled list updates and maintenance scripts
- ✅ **Encrypted Lists** - GPG-encrypted custom blocklists/allowlists with auto key management
- ✅ **Multiple Profiles** - Full protection, security-only, or basic configurations
- ✅ **Debug & Diagnostics** - Verbose/debug modes with categorized error summaries

---

## Quick Start

### One-Line Installation

```bash
curl --tlsv1.3 -sSL https://raw.githubusercontent.com/IcedComputer/Personal_Contained_Pihole/master/installer/install-pihole-vpn.sh | sudo bash
```

### Interactive Installation (Step-by-Step)

```bash
# Download installer
curl --tlsv1.3 -sSL -o install-pihole-vpn.sh \
  https://raw.githubusercontent.com/IcedComputer/Personal_Contained_Pihole/master/installer/install-pihole-vpn.sh

# Make executable and run
chmod +x install-pihole-vpn.sh
sudo bash install-pihole-vpn.sh
```

### Repair/Resume Failed Installation

If installation fails or is interrupted, resume from where it stopped:

```bash
# Resume installation, skipping completed steps
sudo bash install-pihole-vpn.sh --repair
```

The installer stops on failed commands or recorded installation errors, retains
completed-step state in `/var/log/pihole-vpn-install.state`, and reports the failed
line/exit status. Repair skips completed steps; the state file is removed only
after successful completion.

### Unattended Installation

```bash
# Download installer and config template
curl --tlsv1.3 -sSL -o install-pihole-vpn.sh \
  https://raw.githubusercontent.com/IcedComputer/Personal_Contained_Pihole/master/installer/install-pihole-vpn.sh
  
curl --tlsv1.3 -sSL -o installer.conf.template \
  https://raw.githubusercontent.com/IcedComputer/Personal_Contained_Pihole/master/installer/installer.conf.template

# Create and edit configuration
cp installer.conf.template installer.conf
vim installer.conf  # Configure your settings

# Run unattended installation
sudo bash install-pihole-vpn.sh
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [INSTALL.md](docs/INSTALL.md) | Complete installation guide with all options |
| [WIREGUARD-SECURITY.md](docs/WIREGUARD-SECURITY.md) | VPN security best practices and hardening |
| [SSH-YUBIKEY.md](docs/SSH-YUBIKEY.md) | YubiKey FIDO2 SSH setup, enrollment, enforcement, and recovery |
| [AI-CONTEXT.md](docs/AI-CONTEXT.md) | Technical reference for AI assistants |
| [installer.conf.template](installer/installer.conf.template) | Configuration file reference |

---

## Repository Structure

```
Personal_Contained_Pihole/
├── installer/
│   ├── install-pihole-vpn.sh       # Main installer script
│   └── installer.conf.template      # Configuration template
├── scripts/
│   ├── updates.sh                   # Main update script (list management, v2.1.2)
│   ├── refresh.sh                   # Bootstrap script (GPG support, then updates.sh)
│   ├── Research.sh                  # Pi-hole query research tool
│   ├── wireguard-manager.sh         # VPN client management
│   └── ssh-yubikey.sh               # Standalone FIDO2 SSH setup and enrollment
├── lists/
│   ├── adlists/                     # Blocklist sources
│   ├── regex/                       # Regex filtering rules
│   ├── allow/                       # Domain allowlists
│   └── blocks/                      # Additional blocklists
└── docs/
    ├── INSTALL.md                   # Installation guide
    ├── AI-CONTEXT.md                # AI assistant context
    ├── WIREGUARD-SECURITY.md        # VPN security guide
    └── SSH-YUBIKEY.md               # FIDO2 SSH setup and recovery guide
```

### Deployed File Locations (on server)

```
/scripts/Finished/
├── CONFIG/
│   ├── lists/                       # Source-of-truth list copies
│   │   ├── whitelist.txt            # Assembled allowlist
│   │   ├── regex.list               # Assembled regex patterns
│   │   └── adlists.list             # Blocklist URLs
│   ├── encrypt.list                 # Assembled encrypted blocklists
│   ├── type.conf                    # Server type (full/security/basic)
│   ├── test.conf                    # Test mode flag
│   └── dns_type.conf                # DNS resolver type
├── updates.sh
├── refresh.sh
├── Research.sh
├── wireguard-manager.sh
└── ssh-yubikey.sh
```

---

## System Requirements

### Supported Platforms

- **Raspberry Pi** - Raspberry Pi OS (Bookworm)
- **Ubuntu Server** - 20.04 LTS, 22.04 LTS, 24.04 LTS
- **Azure VMs** - Ubuntu Server images
- **Generic Linux** - Debian-based distributions

### Minimum Hardware

- **CPU:** 1 core (2+ recommended)
- **RAM:** 512 MB (1 GB+ recommended)
- **Storage:** 4 GB free space
- **Network:** Internet connection for installation

### Software Requirements

- **OS:** Fresh or existing Linux installation
- **Access:** Root/sudo privileges
- **SSH:** Enabled with key-based authentication recommended

---

## Installation Profiles

### Full Protection (Recommended)

- All blocklists (malware, ads, tracking, telemetry)
- Comprehensive regex filters
- Encrypted country-specific lists
- Maximum protection, possible false positives

```bash
SERVER_TYPE="full"
```

### Security Only

- Malware and phishing protection
- Basic tracking prevention
- Minimal false positives
- Ideal for servers and business use

```bash
SERVER_TYPE="security"
```

### Basic

- Essential blocking only
- Minimal resource usage
- Good for testing or limited hardware

```bash
SERVER_TYPE="basic"
```

---

## DNS Configuration

### Unbound Recursive DNS

- **Local recursive DNS resolver**
- **Port:** 5335 (localhost only)
- **Privacy:** Queries go directly to root DNS servers
- **No third-party logging**
- **Best for:** Maximum privacy and control

Unbound is automatically installed and configured. No configuration needed.

---

## Automated Maintenance

All maintenance scripts are automatically installed to `/scripts/Finished/`:

### Update Scripts

```bash
# Full update - All lists, scripts, and database (default if no command given)
sudo bash /scripts/Finished/updates.sh full-update

# Purge and rebuild - Stage lists, back up, and replace in one SQL transaction
sudo bash /scripts/Finished/updates.sh purge-and-update

# Allow list update only
sudo bash /scripts/Finished/updates.sh allow-update

# Regex update only
sudo bash /scripts/Finished/updates.sh block-regex-update

# Bootstrap refresh - Update GPG support and the update manager
sudo bash /scripts/Finished/refresh.sh

# Tool refresh - Update the remaining management scripts
sudo bash /scripts/Finished/updates.sh refresh

# Quick update - Lists only, no scripts
sudo bash /scripts/Finished/updates.sh quick-update

# Show detailed help
sudo bash /scripts/Finished/updates.sh help
```

### Update Script Options

All commands accept the following flags:

```bash
# Enable verbose logging
sudo bash /scripts/Finished/updates.sh full-update --verbose

# Enable debug mode (verbose + error tracking)
sudo bash /scripts/Finished/updates.sh full-update --debug

# Skip automatic reboot check
sudo bash /scripts/Finished/updates.sh full-update --no-reboot
```

### Error Summary & Diagnostics

When running with `--debug`, updates.sh provides a categorized error summary at the end of each run:

- **Download Errors** - Failed file downloads with URLs
- **GPG Errors** - Decryption failures for encrypted lists
- **SQL Errors** - Database operation failures
- **Deploy Errors** - File deployment failures

If errors occur, the summary includes recommended troubleshooting steps.

### GPG Key Auto-Management

Installation creates a passphrase-protected Ed25519 certification key with a Curve25519 encryption subkey (two-year expiration). The random passphrase is sealed to TPM 2.0 when available, with PCR 7 binding when Secure Boot is enabled. TPM-only operation without verified Secure Boot requires approval. Missing TPM support or a TPM setup error displays a prominent stop-or-downgrade choice. Downgrading stores the passphrase in a root-only file without hardware protection and requires explicit approval. If an existing sealed credential cannot be unlocked, a verified passphrase backup is also required. Scheduled updates never prompt or downgrade automatically.

Root-run updates retrieve the credential automatically. Repair runs reuse and verify the managed key; existing keys are preserved. Only the public key is exported automatically. See [GPG storage, offline backup and recovery](docs/INSTALL.md#gpg-key-security) before changing Secure Boot policy or replacing/resetting a TPM.

For staged key **and passphrase** rotation, run `sudo bash /scripts/Finished/gpg-rotate.sh prepare`, distribute `server-public-key.next.gpg` and verify offline backups and the recipient switch. Then run `sudo bash /scripts/Finished/gpg-rotate.sh activate` and confirm the old fingerprint to revoke. Protected historical credentials and old private keys are retained for decryption. Distribute the exported revoked certificate as well; revocation is not published automatically. See [rotation instructions](docs/INSTALL.md#two-stage-gpg-key-rotation).

During `full-update` and `purge-and-update`, the update script automatically:

- Checks the repository for new GPG public keys
- Downloads keys from `installer/public-gpg-keys/`
- Saves downloaded `.gpg` files to `/scripts/Finished/CONFIG/public-gpg-keys/` before import
- Skips identical same-named cached files when their keys are already imported
- Keeps downloaded files available even if validation or import fails

### Cron Jobs

Installer automatically configures randomized cron schedules:

- **Full Update:** ~3:30 AM ±45 minutes (daily)
- **Allow Update:** Every 8 hours
- **Script Refresh:** `refresh.sh`, 1-3 hours before full update

Times are randomized per installation to reduce load on sources.
Installer repair migrates existing `updates.sh refresh` cron commands to `refresh.sh` without changing their schedules. This refreshes the update manager and its GPG support, not Pi-hole gravity.

### Safe Updates and Dependency Policy

Script downloads are staged and syntax-checked before publication. Required
download failures stop list deployment, and database changes share one SQLite
transaction. Purge runs first retain a private, consistent database backup.
See [update safety and recovery](docs/INSTALL.md#update-safety-and-recovery) for
backup location, disk-space requirements, rollback, and remaining concurrency limits.

OS packages use supported distribution repositories. **Pi-hole Core/FTL/Web
application upgrades remain manual** so compatibility can be validated first;
maintenance does not automatically run `pihole -up`.

### Script Refresh Behavior

`refresh.sh` downloads `gpg-credentials.sh`, `gpg-rotate.sh`, and `updates.sh`
into a temporary staging directory. It requires successful, nonempty downloads,
checks Bash syntax, and verifies that the helper provides the decryption API.
Only after all checks pass does it publish the helper, rotation tool, and updater,
in that order. Existing files are backed up for rollback if publication fails;
failed rollback retains recovery files and reports their location.

The bootstrap does not refresh itself or the other management tools. Run
`updates.sh refresh` afterward to download and install `refresh.sh`, `Research.sh`,
`wireguard-manager.sh`, `ssh-yubikey.sh`, `gpg-credentials.sh`, and `gpg-rotate.sh`.
Full and purge updates also refresh these tools. Files are staged and
syntax-checked before installation into `/scripts/Finished/`; the sourced GPG
helper uses mode 644 and executable tools use mode 755.

Refreshing downloads code only: it does not rotate keys, enforce SSH policies,
run list/database maintenance, or upgrade Pi-hole applications. Publication is
per-file, not a simultaneous atomic replacement of every tool.

---

## WireGuard VPN Management

If you installed WireGuard (`INSTALL_VPN="yes"`), use the management script:

```bash
# Launch interactive VPN manager
sudo bash /scripts/Finished/wireguard-manager.sh
```

### VPN Manager Features

- ✅ Add new clients (QR code + config file)
- ✅ List all clients with status
- ✅ Remove clients
- ✅ Show client configurations
- ✅ Display QR codes for mobile setup
- ✅ Revoke client access
- ✅ Display connection statistics
- ✅ Restart WireGuard service
- ✅ Backup all configurations
- ✅ Show file locations

### VPN Network

- **Server IP:** 10.7.0.1/24
- **Client Range:** 10.7.0.2 - 10.7.0.254
- **DNS:** Pi-hole (automatic for VPN clients)
- **Hostname Resolution:** VPN hostnames resolve through Pi-hole; client-to-client traffic remains isolated
- **Hosts File:** `/etc/wireguard-dns/hosts` (root-owned, readable by FTL; keys remain private)
- **Port:** 51820 UDP (configurable)

The manager repairs missing WireGuard DNS files and directories without exposing private keys. If public-IP detection fails while adding a client, it prompts for an endpoint instead of exiting silently. See [VPN hostname resolution and permissions](docs/INSTALL.md#vpn-client-hostname-resolution) for recovery details.

---

## Security Features

### Progressive Fail2Ban

- SSH and repeat-offender jails are enabled. The Pi-hole web jail is **opt-in** because FTL v6.9 access logging requires API debugging; see [configuration and logging precautions](docs/INSTALL.md#fail2ban).
- **First Ban:** 3 failed attempts → 25 minutes
- **Second Level:** 3 bans in 90 days → 7 days
- **Permanent Ban:** 2 recidive bans in one year → permanent

### Compatibility checks

The scripts target FTL v6.9 / Core v6.6 / Web v6.6.1. Run isolated regression tests with Python 3 and Bash:

```bash
python -m unittest discover -s tests -v
```

Tests use temporary files and mocked system services; they do not install Pi-hole or change the host's network configuration. On Windows, Git Bash is detected automatically, or set `TEST_BASH` to its executable. Live Linux DNS, service and Fail2Ban checks are still required.

Optionally set `FAIL2BAN_TEST_SOURCE` to a Fail2Ban source checkout to also validate filter includes and interpolation using its configuration parser.

### SSH Hardening

- Root login disabled
- User-based access control (`AllowUsers`)
- Config backup and validation
- Optional MFA with Google Authenticator

### YubiKey FIDO2 SSH Authentication

Configure an Azure Ubuntu VM or a local Raspberry Pi independently of the main installer:

```bash
# Administrator:
sudo bash scripts/ssh-yubikey.sh setup

# Then, back in the SAME account's shell WITHOUT adding sudo:
bash scripts/ssh-yubikey.sh configure --host your-server-address
bash scripts/ssh-yubikey.sh enroll --public-key ~/yubikey.pub
```

Root setup installs/configures OpenSSH; regular users configure enrollment
details and register their own keys without sudo. Setup preserves the original
sudo caller as the target; no second account is needed. Register a client-generated FIDO2 public
key, test a new session, then optionally enforce YubiKey-only login for that
account. Existing login methods remain available until explicit enforcement.
See [SSH-YUBIKEY.md](docs/SSH-YUBIKEY.md) for client setup and recovery.

### Unattended Security Updates

- Automatic security patches
- No manual intervention required
- System stays current with security fixes

---

## Troubleshooting

### Check Service Status

```bash
# Pi-hole FTL
sudo systemctl status pihole-FTL

# Unbound DNS resolver
sudo systemctl status unbound

# WireGuard (if installed)
sudo systemctl status wg-quick@wg0
```

### View Logs

```bash
# Pi-hole update logs
sudo tail -f /var/log/pihole-updates.log

# Installation log
sudo tail -f /var/log/pihole-vpn-install.log

# Pi-hole FTL log
sudo tail -f /var/log/pihole/FTL.log
```

### DNS Testing

```bash
# Test Pi-hole DNS
dig @127.0.0.1 google.com

# Test with known blocked domain
dig @127.0.0.1 ads.google.com

# Check upstream resolution
dig @127.0.0.1 example.com +trace
```

### Network Connectivity

```bash
# Verify Pi-hole is listening on port 53
sudo netstat -tulpn | grep :53

# Check Unbound
sudo netstat -tulpn | grep :5335

# WireGuard status
sudo wg show
```

---

## Uninstallation

To completely remove Pi-hole and all components:

```bash
# Pi-hole uninstaller
pihole uninstall

# Remove directories
sudo rm -rf /scripts
sudo rm -rf /etc/wireguard

# Remove cron jobs
sudo crontab -r

# Optional: Remove remaining packages
sudo apt-get remove --purge unbound wireguard fail2ban
```

---

## Support

### Documentation

- Full installation guide: [docs/INSTALL.md](docs/INSTALL.md)
- VPN security guide: [docs/WIREGUARD-SECURITY.md](docs/WIREGUARD-SECURITY.md)
- Technical reference: [docs/AI-CONTEXT.md](docs/AI-CONTEXT.md)

### Community Resources

- **Pi-hole Discourse:** https://discourse.pi-hole.net/
- **WireGuard Docs:** https://www.wireguard.com/
- **Unbound Wiki:** https://nlnetlabs.nl/documentation/unbound/

---

## License

This project consolidates and enhances multiple Pi-hole deployment tools into a single, maintainable repository.

**Created:** 2020-07-03  
**Organized:** 2025-12-07  
**Maintained by:** IcedComputer

---

## Changelog

### Version 2.0.1 (2026-04-04)

- ✅ Pi-hole v6 exclusive support with direct gravity.db SQL transactions
- ✅ Command-line flags: `--verbose`, `--debug`, `--no-reboot`
- ✅ `help` command with detailed usage information
- ✅ Categorized error tracking and summary (download, GPG, SQL, deploy errors)
- ✅ Automatic GPG public key detection and import from repository
- ✅ Network connectivity pre-flight checks
- ✅ Parallel downloads with detailed failure reporting
- ✅ Lists directory (`/scripts/Finished/CONFIG/lists`) for source-of-truth copies
- ✅ Migration support for systems installed before LISTS_DIR change
- ✅ Debug logging with timestamped trace output

### Version 1.0.0 (2025-12-07)

- ✅ Repository consolidation (Personal-Pi-Hole-configs + Azure-Pihole-VPN-setup)
- ✅ Comprehensive installer with interactive and unattended modes
- ✅ Repair mode for resuming failed installations (--repair flag)
- ✅ Automatic configuration file generation for update scripts
- ✅ Streamlined update process (refresh.sh → updates.sh → all scripts)
- ✅ Progressive Fail2Ban (25min → 7day → permanent)
- ✅ Enhanced documentation with step-by-step guides
- ✅ Config template with detailed examples
- ✅ WireGuard VPN with hostname resolution (addn-hosts)
- ✅ VPN client manager with 10 menu options including file locations
- ✅ Three installation profiles (full, security, basic)
- ✅ Unbound recursive DNS for privacy
- ✅ Security hardening (SSH, MFA, unattended-upgrades)
- ✅ Automated maintenance with randomized cron schedules
- ✅ TLS 1.3 enforcement for all downloads

---

## File Headers, Dates, and Versions

Apply these rules to every future changeset, including AI-assisted changes:

- Every maintained script, test, document, configuration, and template must have
  a format-appropriate header containing its title, `File`, `Created`,
  `Last Modified` (or `Last Updated`), and `Version`. Include a concise description
  and usage instructions where applicable. Keep shell shebangs on the first line.
- Preserve the original creation date. When adding a file, use its creation date;
  when editing a file, update its modification date to today's `YYYY-MM-DD`.
- Increment the file's patch version whenever it changes, including header-only,
  configuration, and template changes: for example, `1.0.0` becomes `1.0.1`.
  Keep runtime version constants and repeated version/date metadata consistent
  with the header. Dependency versions are separate and must not be changed merely
  to satisfy this rule.
- Do not add the Universal Constants/UC-001 through UC-004 boilerplate to headers.
- Exclude blocklist/allowlist/regex data and binary/encrypted assets from header
  insertion; do not corrupt their formats or cryptographic contents.
- Before finishing, verify header completeness, current modification dates, and
  version increments for every edited maintained file, then run relevant checks.

### Development-only Verification

The `tests/` directory is for local AI/development verification only, not a
deployment payload or runtime dependency. Installers, bootstrap/updater downloads,
cron jobs, deployed scripts, and generated system scripts must not download,
copy, invoke, or link to these test files or their runners. Keep future deployment
manifests limited to production tools and required configuration/data.

Bash syntax validation of downloaded production scripts is an installation
safety check, not execution of the development test suite. The optional
`test.conf`/trial-list setting controls DNS list data, not these local tests.

---

**Happy Pi-holing! 🎯🔒**
