#!/usr/bin/env bash
#
# CyberPatriot Linux hardening helper - Version 2 (merged final.sh)
# Primary target: Debian 12. Additional APT/systemd paths cover Linux Mint 20-22,
# Debian 11-12 and Ubuntu 20.04/22.04/24.04. This is not an RPM-based distro script.
#
# Run: sudo bash final.sh
#
# This script is intentionally interactive. It backs up edited configuration files,
# does not automatically delete user accounts or arbitrary files, does not stop SSH
# or the CCS Client, and asks before package removal and other risky actions.

set -Eeuo pipefail
IFS=$'\n\t'

LOG="/var/log/cyberpatriot-hardening-v2-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR="/var/backups/cyberpatriot-hardening-v2-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
touch "$LOG"
chmod 600 "$LOG"

say()  { printf '\n\033[1;34m[INFO]\033[0m %s\n' "$*" | tee -a "$LOG"; }
warn() { printf '\n\033[1;33m[REVIEW]\033[0m %s\n' "$*" | tee -a "$LOG"; }
ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*" | tee -a "$LOG"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" | tee -a "$LOG" >&2; }

confirm() {
    local answer
    read -r -p "$1 [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]]
}

backup_file() {
    local file="$1"
    if [[ -e "$file" ]]; then
        mkdir -p "$BACKUP_DIR$(dirname "$file")"
        cp -a "$file" "$BACKUP_DIR$file"
        say "Backed up $file"
    fi
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        err "Run this script with sudo: sudo bash $0"
        exit 1
    fi
}

has_package() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

is_service_present() {
    systemctl list-unit-files --type=service --no-legend 2>/dev/null |
        awk '{print $1}' | grep -Fxq "$1.service"
}

set_login_defs_min_age() {
    local file="/etc/login.defs"
    backup_file "$file"
    if grep -Eq '^[[:space:]]*PASS_MIN_DAYS[[:space:]]+' "$file"; then
        sed -i -E 's/^[[:space:]]*PASS_MIN_DAYS[[:space:]]+.*/PASS_MIN_DAYS   7/' "$file"
    else
        printf '\nPASS_MIN_DAYS   7\n' >> "$file"
    fi
    ok "Set default PASS_MIN_DAYS to 7 in /etc/login.defs"
}

configure_pwquality() {
    say "The Debian answer key sets a minimum password length of 12."
    if ! has_package libpam-pwquality; then
        if confirm "Install libpam-pwquality?"; then
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y libpam-pwquality
        else
            warn "Skipped password-quality package."
            return
        fi
    fi

    local file="/etc/pam.d/common-password"
    backup_file "$file"

    if grep -Eq '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so' "$file"; then
        if grep -Eq '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so.*minlen=' "$file"; then
            sed -i -E '/^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so/ s/minlen=[0-9]+/minlen=12/' "$file"
        else
            sed -i -E '/^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so/ s/[[:space:]]*$/ minlen=12/' "$file"
        fi
    else
        warn "Could not find the expected pam_pwquality line. No PAM line was inserted automatically."
        warn "Inspect /etc/pam.d/common-password manually."
        return
    fi
    ok "Configured pam_pwquality minimum length 12"
}

configure_faillock() {
    warn "PAM account lockout changes can lock users out if configured incorrectly."
    if ! confirm "Configure the faillock PAM profiles from the Debian answer key?"; then
        warn "Skipped PAM faillock configuration."
        return
    fi

    local p1="/usr/share/pam-configs/faillock"
    local p2="/usr/share/pam-configs/faillock_reset"
    local p3="/usr/share/pam-configs/faillock_notify"

    for f in "$p1" "$p2" "$p3"; do backup_file "$f"; done

    cat > "$p1" <<'EOF'
Name: Lockout on failed logins
Default: no
Priority: 0
Auth-Type: Primary
Auth:
    [default=die] pam_faillock.so authfail
EOF

    cat > "$p2" <<'EOF'
Name: Reset lockout on success
Default: no
Priority: 0
Auth-Type: Additional
Auth:
    required pam_faillock.so authsucc
EOF

    cat > "$p3" <<'EOF'
Name: Notify on account lockout
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
    requisite pam_faillock.so preauth
EOF

    chmod 644 "$p1" "$p2" "$p3"
    if pam-auth-update --enable faillock_notify --enable faillock --enable faillock_reset; then
        ok "Enabled faillock PAM profiles."
    else
        err "pam-auth-update reported a problem. Review PAM configuration before logging out."
        return 1
    fi
}

remove_nullok() {
    local file="/etc/pam.d/common-auth"
    backup_file "$file"
    if grep -q 'pam_unix\.so.*nullok' "$file"; then
        sed -i -E '/pam_unix\.so/ s/[[:space:]]nullok([[:space:]]|$)/\1/g' "$file"
        ok "Removed nullok from pam_unix entries in common-auth"
    else
        say "No pam_unix nullok option found in common-auth."
    fi
}

configure_sysctl() {
    local file="/etc/sysctl.d/99-cyberpatriot-hardening.conf"
    backup_file "$file"
    {
        printf '%s\n' '# CyberPatriot Debian 12 training baseline' 'net.ipv4.tcp_syncookies=1'
        if is_critical router forwarding ip_forward vpn docker; then
            printf '%s\n' '# IPv4 forwarding is preserved because the README requires routing/VPN/Docker networking.'
        else
            printf '%s\n' 'net.ipv4.ip_forward=0'
        fi
    } > "$file"
    if is_critical router forwarding ip_forward vpn docker; then
        warn "README-required routing/VPN/Docker networking detected; preserving IPv4 forwarding."
    fi
    chmod 644 "$file"
    BASE_SYSCTL_CONFIGURED=1
    sysctl --system
    if is_critical router forwarding ip_forward vpn docker; then
        ok "Enabled TCP SYN cookies and preserved README-required IPv4 forwarding."
    else
        ok "Enabled TCP SYN cookies and disabled IPv4 forwarding."
    fi
}

configure_ufw() {
    if ! has_package ufw; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y ufw
    fi

    # The README explicitly requires remote SSH access. Add the SSH rule before
    # enabling UFW so a remote administrator is less likely to be locked out.
    if has_package openssh-server || systemctl is-active --quiet ssh 2>/dev/null; then
        ufw allow OpenSSH || true
    fi

    # Add README-required service ports and firewall defaults before enabling
    # UFW, so a required remote service is not accidentally blocked at activation.
    if confirm "Apply additional UFW defaults, IPv6 protection and logging before enabling?"; then
        run_hardening_section extend_firewall_security
    fi

    if ufw status | grep -q '^Status: active'; then
        ok "UFW is already active."
    elif confirm "Enable UFW now? (OpenSSH will be allowed first if available)"; then
        ufw --force enable
        ok "UFW enabled."
    else
        warn "Skipped enabling UFW."
    fi
}

fix_shadow_permissions() {
    if [[ -e /etc/shadow ]]; then
        chmod 640 /etc/shadow
        ok "Set /etc/shadow permissions to 640."
    fi
}

configure_ssh_root_login() {
    if ! command -v sshd >/dev/null 2>&1; then
        warn "sshd was not found; skipped SSH configuration."
        return
    fi

    local dir="/etc/ssh/sshd_config.d"
    local file="$dir/00-cyberpatriot-hardening.conf"
    mkdir -p "$dir"
    backup_file "$file"
    printf '%s\n' 'PermitRootLogin no' > "$file"
    chmod 644 "$file"

    if sshd -t; then
        if systemctl is-active --quiet ssh; then
            systemctl reload ssh
        elif systemctl is-active --quiet sshd; then
            systemctl reload sshd
        fi
        ok "Set PermitRootLogin no; SSH service was not stopped or disabled."
    else
        err "SSH configuration validation failed. Restoring previous drop-in."
        if [[ -e "$BACKUP_DIR$file" ]]; then
            cp -a "$BACKUP_DIR$file" "$file"
        else
            rm -f "$file"
        fi
        return 1
    fi
}

enable_daily_update_checks() {
    local file="/etc/apt/apt.conf.d/20auto-upgrades"
    backup_file "$file"
    touch "$file"
    if grep -q 'APT::Periodic::Update-Package-Lists' "$file"; then
        sed -i -E 's|^[[:space:]]*APT::Periodic::Update-Package-Lists.*|APT::Periodic::Update-Package-Lists "1";|' "$file"
    else
        printf '\nAPT::Periodic::Update-Package-Lists "1";\n' >> "$file"
    fi
    ok "Enabled daily APT package-list refresh."
}

disable_unneeded_services() {
    local service
    for service in apache2 vsftpd; do
        if is_critical "$service"; then
            say "Keeping $service because it was marked critical from the README."
            continue
        fi
        if is_service_present "$service"; then
            if confirm "Disable and stop $service? (Only do this if it is not required by the README)"; then
                systemctl disable --now "$service"
                ok "Disabled $service."
            else
                warn "Left $service unchanged."
            fi
        else
            say "$service is not installed as a service."
        fi
    done
}

purge_prohibited_packages() {
    local candidates=()
    local pkg
    for pkg in wireshark wireshark-common wireshark-qt aisleriot; do
        if has_package "$pkg"; then candidates+=("$pkg"); fi
    done

    if ((${#candidates[@]} == 0)); then
        say "No matching Wireshark/AisleRiot packages detected."
        return
    fi

    warn "The Debian answer key identifies Wireshark and AisleRiot as prohibited in its training image."
    printf 'Installed matching packages: %s\n' "${candidates[*]}"
    if confirm "Purge these matching packages?"; then
        apt-get purge -y "${candidates[@]}"
        ok "Purged selected packages."
    else
        warn "Skipped package removal."
    fi
}

review_accounts() {
    say "Authorized accounts listed in this README:"
    printf '%s\n' \
      "pparker tstark ppotts hhogan nfury mhill pcoulson" \
      "bbanner swilson sstrange slang cdanvers okoye kbishop" \
      "ybelova jfoster nleeds mjwatson jtorres pcarter"

    warn "The following UID>=1000 accounts are only an audit list. Some may be legitimate local/service accounts."
    awk -F: '$3 >= 1000 && $3 < 60000 {printf "%-20s uid=%-6s home=%s\n",$1,$3,$6}' /etc/passwd
    warn "Do not delete accounts solely because they are absent from the list above. The README says not to remove authorized users or their home directories."
}

review_mp3_files() {
    say "Searching for MP3 files. The README prohibits non-work-related media, not necessarily every file with this extension."
    mapfile -d '' files < <(find /home -type f -iname '*.mp3' -print0 2>/dev/null || true)
    if ((${#files[@]} == 0)); then
        say "No MP3 files found under /home."
        return
    fi
    printf '%s\n' "${files[@]}"
    warn "Review the files and confirm they are prohibited before deleting anything."
    if confirm "Delete ALL listed MP3 files?"; then
        for f in "${files[@]}"; do
            if confirm "Delete: $f ?"; then
                rm -i -- "$f"
            fi
        done
        ok "Finished the MP3 review."
    else
        warn "No MP3 files were deleted."
    fi
}

review_crontabs() {
    say "Reviewing root's crontab for suspicious scheduled commands (read-only)."
    if crontab -l 2>/dev/null; then
        :
    else
        say "No root crontab found or it could not be read."
    fi
    warn "The Debian answer key describes a netcat backdoor in a training image. This script does not kill processes or delete netcat binaries automatically."
    warn "Investigate any unexpected cron entries and process IDs manually before removal."
    ps auxww | grep -E '[n]c\.traditional|[n]cat|[n]etcat' || true
}

update_packages() {
    warn "Package upgrades can change service/configuration behavior. Review prompts carefully; keeping local config is often safer when unsure."
    if confirm "Run apt update and apt full-upgrade now?"; then
        apt-get update
        # Keep new.sh's full-upgrade command where the installed apt-get supports it.
        # Some Debian apt-get versions expose the equivalent operation as dist-upgrade.
        if apt-get --help 2>&1 | grep -q 'full-upgrade'; then
            apt-get full-upgrade
        else
            warn "This apt-get version uses 'dist-upgrade'; running the equivalent command."
            apt-get dist-upgrade
        fi
        ok "APT upgrade command completed."
    else
        warn "Skipped package upgrades."
    fi
}


# -------------------------- Version 2 audit functions -------------------------

REPORT="/var/log/cyberpatriot-audit-$(date +%Y%m%d-%H%M%S).txt"
ISSUES=0

# Authorized accounts transcribed from the supplied Debian 12 README.
# Review this list against the exact image briefing before relying on it.
AUTHORIZED_USERS=(
  pparker tstark ppotts hhogan nfury mhill pcoulson
  bbanner swilson sstrange slang cdanvers okoye kbishop
  ybelova jfoster nleeds mjwatson jtorres pcarter
)

report_line() {
    printf '%s\n' "$*" | tee -a "$REPORT" "$LOG"
}

flag_issue() {
    ISSUES=$((ISSUES + 1))
    report_line "[REVIEW] $*"
}

is_authorized_user() {
    local wanted="$1" name
    for name in "${AUTHORIZED_USERS[@]}"; do
        [[ "$name" == "$wanted" ]] && return 0
    done
    return 1
}

audit_admin_accounts() {
    report_line ""
    report_line "===== ADMINISTRATOR / PRIVILEGED GROUP AUDIT ====="
    report_line "Privileged groups checked: sudo, docker, lxd, disk, shadow"
    local group member found
    for group in sudo docker lxd disk shadow; do
        if getent group "$group" >/dev/null; then
            member="$(getent group "$group" | awk -F: '{print $4}')"
            report_line "Group $group: ${member:-"(no supplementary members listed)"}"
            IFS=',' read -r -a members <<< "$member"
            for found in "${members[@]}"; do
                [[ -z "$found" ]] && continue
                if ! is_authorized_user "$found"; then
                    flag_issue "User '$found' is in privileged group '$group' but is not in the README authorized-user list. Verify before changing."
                fi
            done
        fi
    done

    # Also report accounts whose primary group is one of the privileged groups.
    while IFS=: read -r user _ uid gid _ _ shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        for group in sudo docker lxd disk shadow; do
            local pgid
            pgid="$(getent group "$group" | awk -F: '{print $3}' 2>/dev/null || true)"
            if [[ -n "$pgid" && "$gid" == "$pgid" ]]; then
                if ! is_authorized_user "$user"; then
                    flag_issue "User '$user' has privileged primary group '$group'. Verify account authorization."
                fi
            fi
        done
    done < /etc/passwd
}

audit_accounts_and_groups() {
    report_line ""
    report_line "===== LOCAL ACCOUNT AND GROUP AUDIT ====="
    report_line "README authorized usernames: ${AUTHORIZED_USERS[*]}"
    local user uid gid home shell group
    while IFS=: read -r user _ uid gid _ home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        if (( uid >= 1000 && uid < 60000 )); then
            report_line "Human-range account: user=$user uid=$uid gid=$gid home=$home shell=$shell"
            if ! is_authorized_user "$user"; then
                flag_issue "Local UID>=1000 account '$user' is not on the README list. It may still be legitimate; verify."
            fi
            if [[ "$shell" == */nologin || "$shell" == */false ]]; then
                report_line "[INFO] '$user' has a non-interactive shell."
            fi
        fi
    done < /etc/passwd

    report_line "-- Accounts with interactive shells --"
    awk -F: '$7 !~ /(nologin|false)$/ && $7 != "" {printf "user=%s uid=%s shell=%s\n",$1,$3,$7}' /etc/passwd | tee -a "$REPORT" "$LOG"

    report_line "-- Groups and memberships --"
    getent group | tee -a "$REPORT" "$LOG"
    report_line "[INFO] Group listings are evidence for manual review, not proof that an account is unauthorized."
}

audit_services() {
    report_line ""
    report_line "===== SERVICE AUDIT ====="
    report_line "Active services:"
    systemctl list-units --type=service --state=running --no-legend 2>/dev/null |
        tee -a "$REPORT" "$LOG" || true

    report_line ""
    report_line "Enabled services:"
    systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null |
        tee -a "$REPORT" "$LOG" || true

    report_line ""
    report_line "Known services to verify against the README:"
    local service state
    for service in ssh lightdm display-manager cron rsyslog ufw apache2 vsftpd smbd nmbd cups avahi-daemon; do
        state="$(systemctl is-active "$service" 2>/dev/null || true)"
        [[ -z "$state" ]] && state="not-found/inactive"
        report_line "$service: $state"
    done

    report_line "[INFO] No additional service is automatically stopped by this audit."
    report_line "[INFO] Preserve SSH, LightDM, Chromium dependencies, and the CyberPatriot CCS Client as required by the README."
}

audit_processes() {
    report_line ""
    report_line "===== PROCESS / NETWORK-LISTENER AUDIT ====="
    report_line "-- Full process snapshot --"
    ps auxww | tee -a "$REPORT" "$LOG"

    report_line ""
    report_line "-- Potentially suspicious tool/process names (manual verification required) --"
    local pattern='(^|/)(nc|nc\.openbsd|nc\.traditional|ncat|netcat|socat|cryptominer|xmrig)([[:space:]]|$)'
    local matches
    matches="$(ps -eo pid,ppid,user,args --no-headers | grep -Ei "$pattern" | grep -v grep || true)"
    if [[ -n "$matches" ]]; then
        printf '%s\n' "$matches" | tee -a "$REPORT" "$LOG"
        flag_issue "Found process name(s) matching common network utility/miner indicators. These can be legitimate; inspect command lines and ownership."
    else
        report_line "No process names matched the basic suspicious-name check."
    fi

    report_line ""
    report_line "-- Listening TCP/UDP sockets --"
    if command -v ss >/dev/null 2>&1; then
        ss -tulpn 2>&1 | tee -a "$REPORT" "$LOG" || true
    else
        report_line "ss command unavailable."
    fi
    report_line "[INFO] Do not kill processes solely because their names match this heuristic."
}

audit_cron_jobs() {
    report_line ""
    report_line "===== SCHEDULED TASK / CRON AUDIT ====="
    local f user
    report_line "-- /etc/crontab --"
    if [[ -r /etc/crontab ]]; then cat /etc/crontab | tee -a "$REPORT" "$LOG"; else report_line "(not present)"; fi

    report_line ""
    report_line "-- /etc/cron.* and /etc/cron.d files --"
    for f in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
        [[ -f "$f" ]] || continue
        report_line "### $f"
        sed -n '1,240p' "$f" | tee -a "$REPORT" "$LOG"
    done

    report_line ""
    report_line "-- Per-user crontabs --"
    while IFS=: read -r user _ _ _ _ _ _; do
        if crontab -u "$user" -l >/tmp/cp-cron-audit.$$ 2>/dev/null; then
            if [[ -s /tmp/cp-cron-audit.$$ ]]; then
                report_line "### crontab for $user"
                cat /tmp/cp-cron-audit.$$ | tee -a "$REPORT" "$LOG"
            fi
        fi
    done < /etc/passwd
    rm -f /tmp/cp-cron-audit.$$

    report_line "[INFO] Review unfamiliar commands, encoded commands, downloads, reverse shells, and jobs running from writable temporary directories."
    report_line "[INFO] This audit does not remove cron entries."
}

final_verification() {
    report_line ""
    report_line "===== FINAL SECURITY VERIFICATION ====="
    local check result
    for check in \
        "SSH service active:systemctl is-active --quiet ssh" \
        "LightDM/display manager active:systemctl is-active --quiet lightdm" \
        "UFW installed:dpkg-query -W ufw" \
        "Root SSH login disabled:sshd -T 2>/dev/null | grep -qi '^permitrootlogin no$'" \
        "IPv4 forwarding disabled:sysctl -n net.ipv4.ip_forward | grep -qx 0" \
        "TCP SYN cookies enabled:sysctl -n net.ipv4.tcp_syncookies | grep -qx 1" \
        "Shadow file exists:test -e /etc/shadow"; do
        local label="${check%%:*}" command="${check#*:}"
        if bash -c "$command" >/dev/null 2>&1; then
            report_line "[PASS] $label"
        else
            report_line "[CHECK] $label"
            ISSUES=$((ISSUES + 1))
        fi
    done

    report_line ""
    report_line "Review flags / checks requiring attention: $ISSUES"
    report_line "Full log: $LOG"
    report_line "Backups: $BACKUP_DIR"
    report_line "Audit report: $REPORT"
    report_line "A [PASS] result is a technical check only; it does not guarantee CyberPatriot scoring."
}

run_read_only_audits() {
    : > "$REPORT"
    chmod 600 "$REPORT"
    report_line "CyberPatriot Debian 12 Version 2 audit"
    report_line "Date: $(date -Is)"
    report_line "Hostname: $(hostname)"
    report_line "Kernel: $(uname -r)"
    report_line "OS: $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
    report_line "This report flags items for review; it does not prove malicious activity."
    audit_accounts_and_groups
    audit_admin_accounts
    audit_services
    audit_processes
    audit_cron_jobs
    final_verification
}




# ============================================================================
# Additional hardening support - retains new.sh's prompt and output conventions
# ============================================================================
RUN_ID=$(date +%Y%m%d-%H%M%S)
WORK_DIR="$BACKUP_DIR"
LOG_FILE="$LOG"
REPORT_FILE="$REPORT"
MODE=apply
ASSUME_YES=0
NO_COLOR=0
APT_OPTS=(-y -q -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

C_DIM=$'\e[2m'
C_YLW=$'\e[33m'
C_RST=$'\e[0m'
RESULTS=()
CURRENT_SECTION="setup"
AUTHORIZED_USER_LIST="pparker tstark ppotts hhogan nfury mhill pcoulson bbanner swilson sstrange slang cdanvers okoye kbishop ybelova jfoster nleeds mjwatson jtorres pcarter"
AUTHORIZED_ADMINS=""
README_USERS_GIVEN=1
README_ADMINS_GIVEN=0
CRITICAL_SERVICES="ssh lightdm chromium ccs"
BASE_SYSCTL_CONFIGURED=0
NEW_PASSWORD=""
ENABLE_LOCKOUT="ask"
FULL_UPGRADE="ask"
SSH_PASSWORD_AUTH="keep"
EXTRA_PORTS=""
HAVE_TTY=0
if { : </dev/tty; } 2>/dev/null; then HAVE_TTY=1; fi
OS_ID="unknown"
OS_NAME="Unknown Linux"
OS_LIKE=""
IS_MINT=0
IS_DEBIAN=0
IS_UBUNTU=0
HAS_SYSTEMD=0
DISPLAY_MANAGER=""
DESKTOP=""
APT_UPDATED=0

_log() { printf '%s %s\n' "$(date '+%H:%M:%S')" "$*" >>"$LOG" 2>/dev/null || true; }
info() { say "$*"; }
why() { say "  why: $*"; }
header() { say "===== $* ====="; }

report_detail() {
  local detail
  for detail in "$@"; do
    printf '        %s\n' "$detail" >>"$REPORT"
  done
}

show_list() {
  local max=${1:-15} count=0 line
  shift || true
  for line in "$@"; do
    count=$((count + 1))
    if ((count <= max)); then say "    $line"; fi
  done
  if ((count > max)); then say "    ... and $((count - max)) more (full list in $REPORT)"; fi
  report_detail "$@"
}

result() {
  local status=$1
  shift
  RESULTS+=("$status|$CURRENT_SECTION|$*")
  case $status in
    OK|CHANGED) ok "$*" ;;
    SKIPPED) say "[SKIPPED] $*" ;;
    WOULD|REVIEW) warn "$*" ;;
    FAILED) err "$*" ;;
    *) say "[$status] $*" ;;
  esac
  _log "$status $*"
  case $status in
    REVIEW|FAILED|WOULD) printf -- '- [ ] %-7s (%s) %s\n' "$status" "$CURRENT_SECTION" "$*" >>"$REPORT" ;;
  esac
}

ask() { confirm "$1"; }

run() {
  _log "RUN $*"
  "$@" >>"$LOG" 2>&1
}

fix() {
  local description=$1
  shift
  if run "$@"; then
    result CHANGED "$description"
    return 0
  fi
  result FAILED "$description (see $LOG)"
  return 1
}

backup() {
  local file
  for file in "$@"; do
    [[ -e $file || -L $file ]] || continue
    [[ -e "$BACKUP_DIR$file" || -L "$BACKUP_DIR$file" ]] && continue
    backup_file "$file"
  done
}

restore() {
  local file=$1
  if [[ -e "$BACKUP_DIR$file" ]]; then
    cp -a "$BACKUP_DIR$file" "$file" && _log "RESTORE $file"
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }
pkg_installed() { has_package "$1"; }

apt_update_once() {
  [[ $APT_UPDATED -eq 1 ]] && return 0
  say "Refreshing APT package lists..."
  if run apt-get "${APT_OPTS[@]}" update; then
    APT_UPDATED=1
    return 0
  fi
  warn "apt-get update failed; check network connectivity and $LOG"
  return 1
}

ensure_pkg() {
  local reason=${*: -1} missing=() package
  for package in "${@:1:$#-1}"; do
    pkg_installed "$package" || missing+=("$package")
  done
  ((${#missing[@]} == 0)) && return 0
  if confirm "Install ${missing[*]} ($reason)?"; then
    apt_update_once || true
    fix "Installed ${missing[*]} ($reason)" apt-get "${APT_OPTS[@]}" install "${missing[@]}"
  else
    result SKIPPED "Installation skipped: ${missing[*]} ($reason)"
    return 1
  fi
}

unit_exists() { [[ $HAS_SYSTEMD -eq 1 ]] && systemctl cat "$1" >/dev/null 2>&1; }
unit_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
unit_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }

normalize_list() {
  local IFS=$' \n\t'
  local value=$*
  value=${value//,/ }
  value=${value//;/ }
  # shellcheck disable=SC2086
  set -- $value
  printf '%s' "$*"
}

in_list() {
  local wanted=$1 item
  shift
  for item in "$@"; do [[ $item == "$wanted" ]] && return 0; done
  return 1
}

is_critical() {
  local IFS=$' \n\t'
  local key service
  for key in "$@"; do
    for service in $CRITICAL_SERVICES; do
      [[ ${service,,} == "${key,,}" ]] && return 0
    done
  done
  return 1
}

list_human_users() {
  local min max
  min=$(awk '/^UID_MIN/{print $2}' /etc/login.defs 2>/dev/null)
  min=${min:-1000}
  max=$(awk '/^UID_MAX/{print $2}' /etc/login.defs 2>/dev/null)
  max=${max:-60000}
  awk -F: -v min="$min" -v max="$max" '$3>=min && $3<=max {print $1}' /etc/passwd
}

detect_os() {
  local key value
  if [[ -r /etc/os-release ]]; then
    while IFS='=' read -r key value; do
      value=${value#\"}
      value=${value%\"}
      case $key in
        ID) OS_ID=$value ;;
        PRETTY_NAME) OS_NAME=$value ;;
        ID_LIKE) OS_LIKE=$value ;;
      esac
    done </etc/os-release
  fi
  case $OS_ID in
    linuxmint) IS_MINT=1 ;;
    ubuntu) IS_UBUNTU=1 ;;
    debian) IS_DEBIAN=1 ;;
    *)
      if [[ $OS_LIKE == *ubuntu* ]]; then IS_UBUNTU=1
      elif [[ $OS_LIKE == *debian* ]]; then IS_DEBIAN=1
      fi ;;
  esac
  [[ -d /run/systemd/system ]] && HAS_SYSTEMD=1
  if [[ -r /etc/X11/default-display-manager ]]; then
    DISPLAY_MANAGER=$(basename "$(cat /etc/X11/default-display-manager)")
  fi
  if pkg_installed cinnamon || pkg_installed cinnamon-core; then DESKTOP=cinnamon
  elif pkg_installed mate-session-manager; then DESKTOP=mate
  elif pkg_installed xfce4-session; then DESKTOP=xfce
  elif pkg_installed gnome-shell; then DESKTOP=gnome
  elif pkg_installed plasma-workspace; then DESKTOP=kde
  fi
}

run_hardening_section() {
  local function_name=$1
  CURRENT_SECTION=$function_name
  # The source toolkit was written without strict shell options. Temporarily
  # disable errexit for its conditional probes; the base script remains strict.
  set +e +u
  local IFS=$' \n\t'
  "$function_name"
  local status=$?
  set -e -u
  CURRENT_SECTION="setup"
  if ((status != 0)); then
    warn "$function_name ended with status $status; inspect $LOG before continuing."
  fi
  return 0
}

# Staged configuration editing. Every committed file is backed up first;
# validators can reject a change and restore the original file.
# ----------------------------------------------------------------------------
# Staged file editing
#   stage_begin FILE          start editing a copy of FILE
#   stage_set ...             change lines in the copy (see below)
#   stage_commit "desc" [VALIDATOR CMD...]
#                             compare copy to the real file:
#                               same     -> OK (already correct)
#                               audit    -> WOULD (lists what would change)
#                               apply    -> back up, write, validate; roll back
#                                           if the validator command fails
# ----------------------------------------------------------------------------
STAGE_FILE=""; STAGE_TMP=""; STAGE_CHANGES=()

stage_begin() {
  STAGE_FILE=$1
  STAGE_TMP=$(mktemp)
  STAGE_CHANGES=()
  if [[ -f $STAGE_FILE ]]; then cat "$STAGE_FILE" >"$STAGE_TMP"; fi
}

# _xf_set_line FILE KEYRE NEWLINE STOPRE COMMENTRE
#   Find the first active line whose lowercase text matches ^\s*KEYRE (before any
#   line matching STOPRE). Replace it with NEWLINE and comment out later
#   duplicates. If there is no active line, replace the first commented one.
#   If there is neither, insert NEWLINE before the STOPRE line, or append.
_xf_set_line() {
  local file=$1 out
  out=$(mktemp)
  KEYRE=$2 NEWLINE=$3 STOPRE=$4 CMT=$5 awk '
    BEGIN { keyre=ENVIRON["KEYRE"]; nl=ENVIRON["NEWLINE"]; stop=ENVIRON["STOPRE"]; cmt=ENVIRON["CMT"]; if (cmt=="") cmt="#" }
    { line[NR]=$0 }
    END {
      limit=NR; stopline=0
      if (stop != "") for (i=1;i<=NR;i++) if (tolower(line[i]) ~ stop) { limit=i-1; stopline=i; break }
      target=0; mode=""
      for (i=1;i<=limit;i++) if (tolower(line[i]) ~ ("^[ \t]*" keyre)) { target=i; mode="active"; break }
      if (!target) for (i=1;i<=limit;i++) if (tolower(line[i]) ~ ("^[ \t]*[" cmt "]+[ \t]*" keyre)) { target=i; mode="comment"; break }
      for (i=1;i<=NR;i++) {
        if (!target && stopline && i==stopline) print nl
        if (i==target) { print nl; continue }
        if (mode=="active" && i>target && i<=limit && tolower(line[i]) ~ ("^[ \t]*" keyre)) { print substr(cmt,1,1) " " line[i] "   " substr(cmt,1,1) " (duplicate, disabled by final.sh)"; continue }
        print line[i]
      }
      if (!target && !stopline) print nl
    }' "$file" >"$out" && cat "$out" >"$file"
  rm -f "$out"
}

# stage_set KEYRE NEWLINE [STOPRE] [COMMENT-CHARS]
#   KEYRE is a lowercase regex for the start of the setting, e.g. "pass_max_days[ \t]"
stage_set() {
  local before
  before=$(md5sum <"$STAGE_TMP")
  _xf_set_line "$STAGE_TMP" "$1" "$2" "${3:-}" "${4:-#}"
  [[ $(md5sum <"$STAGE_TMP") != "$before" ]] && STAGE_CHANGES+=("$2")
}

# stage_ini SECTION KEY VALUE    (for files like lightdm.conf / gdm3 daemon.conf)
stage_ini() {
  local before out
  before=$(md5sum <"$STAGE_TMP")
  out=$(mktemp)
  SEC=$1 KEY=$2 VAL=$3 awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function iskey(l,   k) { k=ENVIRON["KEY"]; sub(/^[ \t]*[#;]*[ \t]*/, "", l); return (index(l, k)==1 && substr(l, length(k)+1) ~ /^[ \t]*=/) }
    BEGIN { sec=ENVIRON["SEC"]; key=ENVIRON["KEY"]; val=ENVIRON["VAL"]; insec=0; done=0 }
    /^[ \t]*\[/ {
      if (insec && !done) { print key "=" val; done=1 }
      insec = (trim($0) == "[" sec "]"); print; next
    }
    insec && !done && iskey($0) { print key "=" val; done=1; next }
    insec && done && $0 !~ /^[ \t]*[#;]/ && iskey($0) { next }
    { print }
    END { if (!done) { if (!insec) { print ""; print "[" sec "]" }; print key "=" val } }
  ' "$STAGE_TMP" >"$out" && cat "$out" >"$STAGE_TMP"
  rm -f "$out"
  [[ $(md5sum <"$STAGE_TMP") != "$before" ]] && STAGE_CHANGES+=("[$1] $2=$3")
}

# stage_replace_all SED-EXPRESSION DESCRIPTION   (free-form edit with sed -E)
stage_sed() {
  local before
  before=$(md5sum <"$STAGE_TMP")
  sed -E -i "$1" "$STAGE_TMP"
  [[ $(md5sum <"$STAGE_TMP") != "$before" ]] && STAGE_CHANGES+=("$2")
}

# stage_content < text    (replace the whole file with stdin)
stage_content() {
  local before
  before=$(md5sum <"$STAGE_TMP")
  cat >"$STAGE_TMP"
  [[ $(md5sum <"$STAGE_TMP") != "$before" ]] && STAGE_CHANGES+=("write $STAGE_FILE")
}

stage_commit() {
  local desc=$1; shift
  local file=$STAGE_FILE changes
  if [[ -f $file ]] && cmp -s "$STAGE_TMP" "$file"; then
    rm -f "$STAGE_TMP"; result OK "$desc"; return 0
  fi
  if [[ ! -f $file && ${#STAGE_CHANGES[@]} -eq 0 ]]; then
    # "printf ... | stage_content" runs in a subshell, so STAGE_CHANGES stays empty:
    # look at the content itself before deciding the new file isn't needed.
    if [[ ! -s $STAGE_TMP ]]; then rm -f "$STAGE_TMP"; result OK "$desc"; return 0; fi
    STAGE_CHANGES+=("write $file")
  fi
  changes=$(printf '%s; ' "${STAGE_CHANGES[@]}"); changes=${changes%; }
  if [[ $MODE == audit ]]; then
    rm -f "$STAGE_TMP"; result WOULD "$desc -> $changes"; return 0
  fi
  backup "$file"
  local existed=1
  [[ -f $file ]] || { existed=0; mkdir -p "$(dirname "$file")"; install -m 644 /dev/null "$file"; }
  cat "$STAGE_TMP" >"$file"
  rm -f "$STAGE_TMP"
  if [[ $# -gt 0 ]] && ! run "$@"; then
    if [[ $existed -eq 1 ]]; then restore "$file"; else rm -f "$file"; fi
    result FAILED "$desc (validation failed, change rolled back - see log)"
    return 1
  fi
  _log "EDITED $file: $changes"
  result CHANGED "$desc -> $changes"
  return 0
}

# ============================================================================
# Service catalog: keywords | packages | systemd units | firewall ports | kind
#   kind: bad         - insecure, remove unless the README needs it
#         situational - fine if the README needs it, otherwise disable
#         careful     - ask, never automatic (SSH)
# ============================================================================
SERVICE_CATALOG=(
  "telnet telnetd|telnetd inetutils-telnetd telnetd-ssl||23/tcp|bad"
  "rsh rlogin rexec|rsh-server rsh-redone-server|||bad"
  "talk talkd|talkd inetutils-talkd|||bad"
  "nis yp ypbind|nis|ypbind ypserv||bad"
  "tftp tftpd|tftpd-hpa atftpd tftpd|tftpd-hpa atftpd|69/udp|bad"
  "inetd xinetd|xinetd openbsd-inetd inetutils-inetd|xinetd openbsd-inetd inetutils-inetd||bad"
  "ftp vsftpd|vsftpd|vsftpd|21/tcp|situational"
  "ftp proftpd|proftpd-basic proftpd-core proftpd|proftpd|21/tcp|situational"
  "ftp pure-ftpd pureftpd|pure-ftpd pure-ftpd-common|pure-ftpd|21/tcp|situational"
  "ssh openssh sshd openssh-server|openssh-server|ssh.socket ssh|22/tcp|careful"
  "apache apache2 httpd web webserver http https|apache2|apache2|80/tcp 443/tcp|situational"
  "nginx web webserver http https|nginx nginx-core nginx-full nginx-light|nginx|80/tcp 443/tcp|situational"
  "lighttpd web webserver http|lighttpd|lighttpd|80/tcp 443/tcp|situational"
  "mysql mariadb database sql db|mysql-server mariadb-server|mysql mariadb|3306/tcp|situational"
  "postgresql postgres database sql db|postgresql|postgresql|5432/tcp|situational"
  "samba smb smbd cifs fileshare|samba|smbd nmbd samba-ad-dc|139/tcp 445/tcp|situational"
  "nfs nfs-server|nfs-kernel-server|nfs-server|2049/tcp|situational"
  "rpcbind portmap nfs|rpcbind|rpcbind rpcbind.socket|111|situational"
  "dns bind bind9 named|bind9|named bind9|53|situational"
  "dnsmasq dns dhcp|dnsmasq|dnsmasq|53 67/udp|situational"
  "dhcp isc-dhcp-server|isc-dhcp-server|isc-dhcp-server|67/udp|situational"
  "mail smtp postfix|postfix|postfix|25/tcp|situational"
  "mail smtp exim exim4|exim4-daemon-light exim4-daemon-heavy|exim4|25/tcp|situational"
  "mail smtp sendmail|sendmail-bin|sendmail|25/tcp|situational"
  "mail imap pop pop3 dovecot|dovecot-core|dovecot|110/tcp 143/tcp 993/tcp 995/tcp|situational"
  "snmp snmpd|snmpd|snmpd|161/udp|situational"
  "cups print printing printer|cups cups-daemon|cups cups.socket cups.path|631/tcp|situational"
  "cups-browsed cups print printing printer|cups-browsed|cups-browsed||situational"
  "avahi mdns zeroconf bonjour|avahi-daemon|avahi-daemon avahi-daemon.socket||situational"
  "vnc x11vnc remote-desktop|x11vnc|x11vnc|5900/tcp|situational"
  "vnc vino remote-desktop|vino|vino-server||situational"
  "rdp xrdp remote-desktop|xrdp|xrdp xrdp-sesman|3389/tcp|situational"
  "squid proxy|squid|squid|3128/tcp|situational"
  "ldap slapd openldap|slapd|slapd|389/tcp 636/tcp|situational"
  "memcached|memcached|memcached|11211/tcp|situational"
  "redis|redis-server|redis-server|6379/tcp|situational"
  "irc ircd|inspircd ngircd ircd-hybrid|inspircd ngircd ircd-hybrid|6667/tcp|situational"
)

catalog_installed_pkgs() { # print installed packages of a catalog entry
  local IFS=$' \n\t'
  local p
  for p in $1; do pkg_installed "$p" && printf '%s ' "$p"; done
}

critical_ports() { # all firewall ports needed by the critical services
  local IFS=$' \n\t'
  local entry kw pk un po kind out=""
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pk un po kind <<<"$entry"
    # shellcheck disable=SC2086
    is_critical $kw || continue
    [[ -n $(catalog_installed_pkgs "$pk") ]] || continue
    out="$out $po"
  done
  normalize_list "$out $EXTRA_PORTS" | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' '
}

prompt_critical_services() {
  local IFS=$' \n\t'
  local entry keywords packages units ports kind name unit
  say "The README decides which network services are required. SSH, LightDM, Chromium and the CCS Client are kept by default."
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r keywords packages units ports kind <<<"$entry"
    [[ $keywords == "ssh openssh sshd openssh-server" ]] && continue
    name=${keywords%% *}
    local installed=""
    for package in $packages; do
      if pkg_installed "$package"; then installed=1; break; fi
    done
    if [[ -z $installed ]]; then
      for unit in $units; do
        if unit_exists "$unit"; then installed=1; break; fi
      done
    fi
    [[ -z $installed ]] && continue
    if confirm "Does the README require the '$name' service to remain available?"; then
      CRITICAL_SERVICES="$CRITICAL_SERVICES $keywords"
    fi
  done
  if confirm "Does the README require IP forwarding, router, VPN or Docker networking?"; then
    CRITICAL_SERVICES="$CRITICAL_SERVICES router forwarding ip_forward vpn docker"
  fi
  CRITICAL_SERVICES=$(normalize_list "${CRITICAL_SERVICES,,}")
  say "README-required services recorded: ${CRITICAL_SERVICES:-none beyond the protected defaults}"
}

sec_users() {
  local IFS=$' \n\t'
  local u g line members m all_auth
  local -a human uid0 hidden
  all_auth=$(normalize_list "$AUTHORIZED_ADMINS $AUTHORIZED_USER_LIST")
  mapfile -t human < <(list_human_users)

  info "Looking for extra 'root' accounts (UID 0)"
  why "Only root should have user ID 0. A second UID-0 account is a hidden copy of root - a classic backdoor."
  mapfile -t uid0 < <(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
  if [[ ${#uid0[@]} -eq 0 ]]; then result OK "Only root has UID 0"; fi
  for u in "${uid0[@]}"; do
    result REVIEW "Account '$u' has UID 0 (it is secretly a root account)"
    warn "Automatic account deletion is disabled by the Debian base script. Verify '$u' against the README and investigate manually."
  done

  info "Comparing user accounts with the README"
  why "Every account that is not in the README is a way in for an attacker."
  if [[ $README_USERS_GIVEN -eq 0 ]]; then
    result SKIPPED "No README user list given - cannot tell which users are unauthorized"
    result REVIEW "Users on this machine: ${human[*]} (compare with the README by hand)"
  else
    for u in "${human[@]}"; do
      in_list "$u" $all_auth && continue
      result REVIEW "User '$u' is NOT in the README"
      warn "No account was deleted. Verify '$u' against the README and inspect its home directory for forensics before deciding what to do."
    done
    for u in $all_auth; do
      id "$u" >/dev/null 2>&1 && continue
      result REVIEW "User '$u' is in the README but does not exist on this machine"
      if ask "Create user '$u'?" y; then
        fix "Created user $u" useradd -m -s /bin/bash "$u"
      fi
    done
  fi

  info "Looking for hidden users (low UID but a real login shell)"
  why "Attackers create accounts with system-looking IDs (below 1000) so they don't show up in normal user lists."
  mapfile -t hidden < <(awk -F: -v min="$(awk '/^UID_MIN/{print $2}' /etc/login.defs)" '
      $3>0 && $3<(min?min:1000) && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7!="" {print $1" (UID "$3", shell "$7", home "$6")"}' /etc/passwd)
  if [[ ${#hidden[@]} -eq 0 ]]; then result OK "No hidden users with login shells"; fi
  for line in "${hidden[@]}"; do
    u=${line%% *}
    if [[ $u == postgres ]]; then continue; fi   # the PostgreSQL account normally has a shell
    result REVIEW "Hidden user with a login shell: $line"
    if ask "Change $u's shell to nologin instead (blocks logins)?"; then
      fix "Set shell of $u to /usr/sbin/nologin" usermod -s /usr/sbin/nologin "$u"
    fi
  done

  info "Checking who has administrator (sudo) rights"
  why "Only the README's administrators should be able to run commands as root."
  local admin_groups=()
  for g in sudo admin wheel; do getent group "$g" >/dev/null && admin_groups+=("$g"); done
  for g in "${admin_groups[@]}"; do
    members=$(getent group "$g" | cut -d: -f4)
    for m in ${members//,/ }; do
      if [[ $README_ADMINS_GIVEN -eq 0 ]]; then result REVIEW "'$m' is in the $g group (no admin list given to compare)"; continue; fi
      if in_list "$m" $AUTHORIZED_ADMINS; then continue; fi
      result REVIEW "'$m' is in the '$g' (admin) group but is NOT an authorized admin"
      if ask "Remove '$m' from the '$g' group?" y; then
        fix "Removed $m from group $g" gpasswd -d "$m" "$g"
      fi
    done
  done
  if getent group sudo >/dev/null; then
    for u in $AUTHORIZED_ADMINS; do
      id "$u" >/dev/null 2>&1 || continue
      if id -nG "$u" | tr ' ' '\n' | grep -qx sudo; then continue; fi
      result REVIEW "Authorized admin '$u' is not in the sudo group"
      if ask "Add '$u' to the sudo group?" y; then
        fix "Added $u to group sudo" usermod -aG sudo "$u"
      fi
    done
    [[ $README_ADMINS_GIVEN -eq 1 ]] && result OK "Admin group membership checked"
  fi

  info "Checking other powerful groups (root, shadow, disk, docker, lxd...)"
  why "Members of these groups can read password hashes, raw disks, or become root another way."
  for g in root shadow disk kmem docker lxd; do
    getent group "$g" >/dev/null || continue
    members=$(getent group "$g" | cut -d: -f4)
    for m in ${members//,/ }; do
      in_list "$m" $AUTHORIZED_ADMINS && continue
      result REVIEW "'$m' is in the powerful '$g' group"
      [[ $README_ADMINS_GIVEN -eq 1 ]] || continue
      if ask "Remove '$m' from '$g'?" y; then fix "Removed $m from group $g" gpasswd -d "$m" "$g"; fi
    done
  done

  info "Checking privileged primary groups"
  while IFS=: read -r u _ uid gid _ _ shell; do
    [[ $uid =~ ^[0-9]+$ ]] || continue
    for g in sudo docker lxd disk shadow; do
      local pgid
      pgid=$(getent group "$g" | awk -F: '{print $3}' 2>/dev/null || true)
      if [[ -n $pgid && $gid == "$pgid" ]] && ! in_list "$u" $AUTHORIZED_ADMINS; then
        result REVIEW "User '$u' has privileged primary group '$g'. Verify account authorization."
      fi
    done
  done </etc/passwd

  info "Looking for accounts with NO password"
  why "An account with an empty password can be logged into by anyone."
  local -a empty
  mapfile -t empty < <(awk -F: '$2=="" {print $1}' /etc/shadow)
  if [[ ${#empty[@]} -eq 0 ]]; then result OK "No accounts with empty passwords"; fi
  for u in "${empty[@]}"; do
    result REVIEW "Account '$u' has an EMPTY password"
    if [[ $README_USERS_GIVEN -eq 1 ]] && ! in_list "$u" $all_auth; then
      if ask "Lock the password of '$u'?" y; then fix "Locked password of $u" passwd -l "$u"; fi
    fi
  done

  warn "Before setting a shared password, verify that the primary auto-login account is not among the selected users."
  if confirm "Set strong passwords for authorized users other than the account running this script?"; then
    set_user_passwords
  else
    result SKIPPED "Authorized-user password changes skipped"
  fi

  info "Checking the root account"
  why "On Ubuntu/Mint/Debian, admins use sudo, so nobody needs to log in as root directly."
  local rstat
  rstat=$(passwd -S root 2>/dev/null | awk '{print $2}')
  if [[ $rstat == L* ]]; then
    result OK "Root password is locked (use sudo instead)"
  elif [[ -z ${SUDO_USER:-} || $SUDO_USER == root ]]; then
    result SKIPPED "Root is not locked, but you ran this as root without sudo - locking root could lock you out"
  elif ! id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qxE 'sudo|admin|wheel'; then
    result SKIPPED "Root is not locked, but $SUDO_USER is not in the sudo group yet - not locking root"
  elif ask "Lock root's password (you will still use sudo)?" y; then
    fix "Locked root's password" passwd -l root
  fi
}

password_is_strong() {
  local p=$1
  [[ ${#p} -ge 12 && $p =~ [A-Z] && $p =~ [a-z] && $p =~ [0-9] && $p =~ [^A-Za-z0-9] ]]
}

detect_autologin_users() {
  local f value
  local -a files=(/etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf)
  for f in "${files[@]}"; do
    [[ -f $f ]] || continue
    value=$(awk '
      /^[[:space:]]*[#;]/ { next }
      /^[[:space:]]*autologin-user[[:space:]]*=/ {
        sub(/^[^=]*=/, "")
        gsub(/^[[:space:]]+|[[:space:]]+$/, "")
        if ($0 != "") found=$0
      }
      END { if (found != "") print found }
    ' "$f")
    [[ -n $value && ${value,,} != none ]] && printf '%s\n' "$value"
  done

  f=/etc/gdm3/daemon.conf
  if [[ -f $f ]]; then
    value=$(awk '
      /^[[:space:]]*[#;]/ { next }
      /^[[:space:]]*AutomaticLoginEnable[[:space:]]*=/ {
        sub(/^[^=]*=/, ""); gsub(/[[:space:]]/, ""); enabled=tolower($0)
      }
      /^[[:space:]]*AutomaticLogin[[:space:]]*=/ {
        sub(/^[^=]*=/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); user=$0
      }
      END { if (enabled=="true" && user!="") print user }
    ' "$f")
    [[ -n $value ]] && printf '%s\n' "$value"
  fi

  local -a sddm_files=(/etc/sddm.conf /etc/sddm.conf.d/*.conf)
  for f in "${sddm_files[@]}"; do
    [[ -f $f ]] || continue
    value=$(awk '
      /^[[:space:]]*[#;]/ { next }
      /^[[:space:]]*\[/ { section=tolower($0); next }
      section=="[autologin]" && /^[[:space:]]*user[[:space:]]*=/ {
        sub(/^[^=]*=/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0!="") user=$0
      }
      END { if (user!="" && tolower(user)!="none") print user }
    ' "$f")
    [[ -n $value ]] && printf '%s\n' "$value"
  done | awk 'NF && !seen[$0]++'
}

set_user_passwords() {
  local IFS=$' \n\t'
  local u autologin_user p1 p2
  local -a targets=() autologin_users=()
  mapfile -t autologin_users < <(detect_autologin_users)
  if [[ ${#autologin_users[@]} -eq 0 ]]; then
    warn "No configured primary auto-login user could be detected."
    if [[ $HAVE_TTY -eq 0 ]]; then
      result SKIPPED "Password batch skipped because the primary auto-login account could not be verified"
      return
    fi
    printf '%s  ? Primary auto-login username to protect (type NONE only if the README confirms there is no auto-login): %s' "$C_YLW" "$C_RST"
    IFS= read -r autologin_user </dev/tty || autologin_user=""
    if [[ -z $autologin_user ]]; then
      result SKIPPED "Password batch skipped because the primary auto-login account was not identified"
      return
    fi
    [[ ${autologin_user,,} == none ]] || autologin_users+=("$autologin_user")
  else
    say "Detected auto-login account(s) protected from password changes: ${autologin_users[*]}"
  fi

  info "Setting strong passwords for the other users"
  why "Planted users often have weak passwords like 'password1'. Giving everyone a strong password fixes that."
  for u in $AUTHORIZED_ADMINS $AUTHORIZED_USER_LIST; do
    [[ $u == "${SUDO_USER:-}" ]] && continue
    for autologin_user in "${autologin_users[@]}"; do
      [[ $u == "$autologin_user" ]] && { result SKIPPED "Kept primary auto-login account '$u' password unchanged"; continue 2; }
    done
    id "$u" >/dev/null 2>&1 && targets+=("$u")
  done
  if [[ ${#targets[@]} -eq 0 ]]; then result SKIPPED "No other authorized users to set passwords for"; return; fi
  if [[ $MODE == audit ]]; then result REVIEW "Make sure these users have strong passwords (apply mode can set them): ${targets[*]}"; return; fi
  if [[ ${NEW_PASSWORD,,} == skip ]]; then result SKIPPED "Password changes skipped (NEW_PASSWORD=skip)"; return; fi
  if [[ -z $NEW_PASSWORD ]]; then
    if [[ $HAVE_TTY -eq 0 || $ASSUME_YES -eq 1 ]]; then
      result REVIEW "No NEW_PASSWORD given - change passwords for ${targets[*]} by hand (sudo passwd USER)"; return
    fi
    say "  Users that will get the new password: ${targets[*]}"
    say "  (Your own account ${SUDO_USER:-root} is NOT changed.) Write the password down!"
    while true; do
      printf '%s  ? New password (12+ chars, upper, lower, number, symbol; blank = skip): %s' "$C_YLW" "$C_RST"
      IFS= read -rs p1 </dev/tty; echo
      [[ -z $p1 ]] && { result SKIPPED "Password changes skipped"; return; }
      if ! password_is_strong "$p1"; then warn "Too weak. Use 12+ characters with upper, lower, number and symbol."; continue; fi
      printf '%s  ? Type it again: %s' "$C_YLW" "$C_RST"
      IFS= read -rs p2 </dev/tty; echo
      [[ $p1 == "$p2" ]] && break
      warn "They didn't match - try again."
    done
    NEW_PASSWORD=$p1
  elif ! password_is_strong "$NEW_PASSWORD"; then
    result FAILED "NEW_PASSWORD in the config file is too weak (need 12+ chars, upper, lower, number, symbol)"; return
  fi
  for u in "${targets[@]}"; do
    _log "RUN    chpasswd ($u)"
    if printf '%s:%s\n' "$u" "$NEW_PASSWORD" | chpasswd 2>>"$LOG_FILE"; then
      result CHANGED "Set a strong password for $u"
    else
      result FAILED "Could not set password for $u"
    fi
  done
}

# ============================================================================
# SECTION: Password and lockout policy
# ============================================================================

# ==========================================================================
# Additional password policy from final.sh (base items are not repeated)
# ==========================================================================
find_pam_module() {
  local d
  for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/aarch64-linux-gnu/security \
           /usr/lib/aarch64-linux-gnu/security /lib/i386-linux-gnu/security /lib/security /usr/lib/security; do
    [[ -e $d/$1 ]] && return 0
  done
  return 1
}

sec_password_extras() {
  local u min max warn_age enc cp
  info "Additional password policy (/etc/login.defs)"
  why "The base script sets PASS_MIN_DAYS=7. These additions set expiration, warning, and SHA-512 password hashing defaults."
  stage_begin /etc/login.defs
  stage_set "pass_min_days[ \\t]" "PASS_MIN_DAYS 7"
  stage_set "pass_max_days[ \\t]" "PASS_MAX_DAYS 90"
  stage_set "pass_warn_age[ \\t]" "PASS_WARN_AGE 14"
  enc=$(awk 'toupper($1)=="ENCRYPT_METHOD"{print toupper($2)}' /etc/login.defs)
  if [[ -z $enc || $enc == DES || $enc == MD5 ]]; then
    stage_set "encrypt_method[ \\t]" "ENCRYPT_METHOD SHA512"
  fi
  stage_commit "Additional password defaults (login.defs)"

  info "Applying password aging to existing human accounts"
  while IFS=: read -r u _ _ _ min max warn_age _; do
    id "$u" >/dev/null 2>&1 || continue
    list_human_users | grep -qx "$u" || continue
    [[ $max == 90 && $min == 7 && $warn_age == 14 ]] && continue
    fix "Password aging for $u: maximum 90, minimum 7, warning 14 days" chage -M 90 -m 7 -W 14 "$u"
  done < <(awk -F: '{print $1":"$2":"$3":"$4":"$5":"$6":"$7}' /etc/shadow)

  info "Password complexity and history"
  why "The base script sets a minimum password length of 12. These additional rules require character classes, limit repeats, check dictionaries, and remember five previous passwords."
  if ! has_package libpam-pwquality; then
    if confirm "Install libpam-pwquality for the additional complexity settings?"; then
      apt_update_once
      fix "Installed libpam-pwquality" apt-get "${APT_OPTS[@]}" install libpam-pwquality
    fi
  fi
  if has_package libpam-pwquality; then
    stage_begin /etc/security/pwquality.conf
    stage_set "minlen[ \\t]*=" "minlen = 12"
    stage_set "dcredit[ \\t]*=" "dcredit = -1"
    stage_set "ucredit[ \\t]*=" "ucredit = -1"
    stage_set "lcredit[ \\t]*=" "lcredit = -1"
    stage_set "ocredit[ \\t]*=" "ocredit = -1"
    stage_set "difok[ \\t]*=" "difok = 3"
    stage_set "maxrepeat[ \\t]*=" "maxrepeat = 3"
    stage_set "usercheck[ \\t]*=" "usercheck = 1"
    stage_set "dictcheck[ \\t]*=" "dictcheck = 1"
    stage_set "enforce_for_root" "enforce_for_root"
    stage_commit "Additional password complexity (/etc/security/pwquality.conf)"
  else
    warn "Skipped additional pwquality.conf settings because libpam-pwquality is not installed."
  fi

  local ca=/etc/pam.d/common-auth
  if [[ -f $ca ]]; then
    stage_begin "$ca"
    stage_sed '/^[[:space:]]*auth[[:space:]].*pam_unix\.so/s/[[:space:]]nullok(_secure)?//g' "remove nullok from common-auth"
    stage_commit "No empty-password logins (common-auth)"
  fi

  cp=/etc/pam.d/common-password
  if [[ -f $cp ]]; then
    stage_begin "$cp"
    local pwq_args="retry=3 minlen=12 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 maxrepeat=3 reject_username enforce_for_root"
    if grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$STAGE_TMP"; then
      stage_sed "s/^([[:space:]]*password[[:space:]]+[^[:space:]]+[[:space:]]+pam_pwquality\.so).*/\\1 $pwq_args/" "pam_pwquality arguments"
    elif find_pam_module pam_pwquality.so; then
      stage_sed "0,/^[[:space:]]*password[[:space:]].*pam_unix\.so/s//password\\trequisite\\t\\t\\tpam_pwquality.so $pwq_args\\n&/" "add pam_pwquality line"
    fi
    if grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*remember=' "$STAGE_TMP"; then
      stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/remember=[0-9]+/remember=5/' "pam_unix remember=5"
    else
      stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/$/ remember=5/' "pam_unix remember=5"
    fi
    if ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*use_authtok' "$STAGE_TMP" && find_pam_module pam_pwquality.so; then
      stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/pam_unix\.so/pam_unix.so use_authtok try_first_pass/' "pam_unix use_authtok"
    fi
    if ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*minlen=' "$STAGE_TMP"; then
      stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/$/ minlen=12/' "pam_unix minlen=12"
    fi
    stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/[[:space:]]+md5([[:space:]]|$)/ sha512\1/' "pam_unix SHA-512 hashing"
    stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/[[:space:]]nullok(_secure)?//g' "remove nullok from the password stack"
    stage_commit "Password history and complexity (common-password)"
    if [[ ! -e /etc/security/opasswd ]] && confirm "Create /etc/security/opasswd for password history?"; then
      install -m 600 /dev/null /etc/security/opasswd
      ok "Created /etc/security/opasswd with mode 600."
    fi
  fi
}

sec_lockout_extras() {
  if find_pam_module pam_faillock.so; then
    stage_begin /etc/security/faillock.conf
    stage_set "deny[ \t]*=" "deny = 5"
    stage_set "unlock_time[ \t]*=" "unlock_time = 900"
    stage_set "fail_interval[ \t]*=" "fail_interval = 900"
    stage_commit "Account lockout: 5 failed attempts, 15-minute lock"
    local ca=/etc/pam.d/common-auth cacct=/etc/pam.d/common-account
    if ! awk '/^[[:space:]]*auth[[:space:]]/{n++; if(prev ~ /\[success=1 default=ignore\][[:space:]]+pam_unix\.so/ && $0 ~ /requisite[[:space:]]+pam_deny\.so/) ok=1; prev=$0} END{exit !ok}' "$ca"; then
      result REVIEW "common-auth does not have the standard Debian layout; check PAM faillock ordering manually"
      return
    fi
    if ! grep -q 'pam_faillock\.so' "$ca"; then
      stage_begin "$ca"
      local out; out=$(mktemp)
      awk '
        /^[[:space:]]*auth[[:space:]]+\[success=1 default=ignore\][[:space:]]+pam_unix\.so/ && !done {
          print "auth\trequisite\t\t\tpam_faillock.so preauth"
          sub(/\[success=1 default=ignore\]/, "[success=2 default=ignore]"); print
          print "auth\t[default=die]\t\t\tpam_faillock.so authfail"
          done=1; want=1; next }
        want && /^[[:space:]]*auth[[:space:]]+requisite[[:space:]]+pam_deny\.so/ {
          print; print "auth\toptional\t\t\tpam_faillock.so authsucc"; want=0; next }
        { print }' "$STAGE_TMP" >"$out" && cat "$out" >"$STAGE_TMP"
      rm -f "$out"
      STAGE_CHANGES+=("pam_faillock preauth/authfail/authsucc")
      stage_commit "Lockout lines in common-auth (pam_faillock)"
    fi
    stage_begin "$cacct"
    if ! grep -q 'pam_faillock\.so' "$STAGE_TMP"; then
      printf 'account\trequired\t\t\tpam_faillock.so\n' >>"$STAGE_TMP"
      STAGE_CHANGES+=("account required pam_faillock.so")
    fi
    stage_commit "Lockout line in common-account"
  elif find_pam_module pam_tally2.so; then
    local ca=/etc/pam.d/common-auth cacct=/etc/pam.d/common-account
    stage_begin "$ca"
    if ! grep -q 'pam_tally2\.so' "$STAGE_TMP"; then
      stage_sed '0,/^[[:space:]]*auth[[:space:]]/s//auth\trequired\t\t\tpam_tally2.so onerr=fail audit deny=5 unlock_time=900\n&/' "pam_tally2 deny=5 unlock_time=900"
    fi
    stage_commit "Lockout line in common-auth (pam_tally2)"
    stage_begin "$cacct"
    if ! grep -q 'pam_tally2\.so' "$STAGE_TMP"; then
      printf 'account\trequired\t\t\tpam_tally2.so\n' >>"$STAGE_TMP"
      STAGE_CHANGES+=("account required pam_tally2.so")
    fi
    stage_commit "Lockout line in common-account"
  else
    result SKIPPED "Neither pam_faillock nor pam_tally2 is available on this system"
  fi
  warn "Test now in a NEW terminal: log in as an authorized user before closing your current session."
}
# ============================================================================
# Additional UFW policy from final.sh (base install/SSH/enable steps retained)
# ============================================================================
extend_firewall_security() {
  local IFS=$' \n\t'
  local status added p ports
  if ! command -v ufw >/dev/null 2>&1; then
    warn "UFW is unavailable; skipped the additional firewall policy."
    return
  fi
  info "Additional UFW policy"
  why "The base script installs UFW, allows OpenSSH, and offers to enable it. These additions set conservative defaults, retain README-required service ports, and enable firewall logging."
  ports=$(critical_ports)
  added=$(ufw show added 2>/dev/null || true)
  for p in $ports; do
    [[ $p == 22/tcp ]] && continue
    if grep -Eq "ufw allow ${p//\\//\\/}\\$" <<<"$added"; then
      result OK "Critical service port $p is already allowed"
    elif confirm "Allow port $p for a service marked critical in the README?"; then
      fix "Allowed critical service port $p" ufw allow "$p"
    else
      result SKIPPED "Did not add firewall rule for $p"
    fi
  done

  status=$(ufw status verbose 2>/dev/null || true)
  if grep -q "Default: deny (incoming)" <<<"$status" || grep -q '^DEFAULT_INPUT_POLICY="DROP"' /etc/default/ufw 2>/dev/null; then
    result OK "Incoming connections are denied by default"
  elif confirm "Set UFW to deny incoming connections by default?"; then
    fix "Set UFW default incoming policy to deny" ufw default deny incoming
  fi
  if grep -q '^DEFAULT_OUTPUT_POLICY="ACCEPT"' /etc/default/ufw 2>/dev/null; then
    result OK "Outgoing connections are allowed by default"
  elif confirm "Allow outgoing connections by default (needed for updates)?"; then
    fix "Set UFW default outgoing policy to allow" ufw default allow outgoing
  fi

  stage_begin /etc/default/ufw
  stage_set "ipv6[ \\t]*=" "IPV6=yes"
  stage_commit "UFW protects IPv6 as well"

  status=$(ufw status verbose 2>/dev/null || true)
  if grep -Eq '^Logging: on' <<<"$status"; then
    result OK "UFW logging is enabled"
  elif confirm "Enable UFW logging?"; then
    fix "Enabled UFW logging" ufw logging on
  fi

  added=$(ufw show added 2>/dev/null || true)
  local -a others=()
  while IFS= read -r line; do
    [[ $line == ufw\ allow* || $line == ufw\ route\ allow* ]] || continue
    local keep=0 rule=${line#ufw allow }
    for p in $ports; do [[ $rule == "$p" || $rule == "${p%/*}" ]] && keep=1; done
    [[ $rule == OpenSSH ]] && keep=1
    [[ $keep -eq 0 ]] && others+=("$line")
  done <<<"$added"
  if ((${#others[@]} > 0)); then
    result REVIEW "${#others[@]} firewall allow rule(s) are not associated with a service marked critical; verify against the README"
    show_list 10 "${others[@]}"
  else
    result OK "No unrecognized extra UFW allow rules found"
  fi
}

# ============================================================================
# SECTION: SSH server
# ============================================================================
# sshd refuses to start if its privilege separation folder is group/world-writable.
sshd_test() { install -d -m 0755 -o root -g root /run/sshd && /usr/sbin/sshd -t; }

sec_ssh() {
  local conf=/etc/ssh/sshd_config f key
  info "SSH server settings"
  why "SSH lets people log in over the network. Root login and empty passwords must be off."
  if ! pkg_installed openssh-server || [[ ! -f $conf ]]; then
    result OK "SSH server is not installed"
    return
  fi
  if ! is_critical ssh openssh sshd openssh-server; then
    result REVIEW "SSH server is installed but the README doesn't list SSH as critical (the Services section can turn it off)"
  fi

  local -a settings=(
    "PermitEmptyPasswords no"
    "HostbasedAuthentication no"
    "IgnoreRhosts yes"
    "X11Forwarding no"
    "MaxAuthTries 4"
    "LoginGraceTime 60"
    "ClientAliveInterval 300"
    "ClientAliveCountMax 3"
    "PermitUserEnvironment no"
    "AllowAgentForwarding no"
    "AllowTcpForwarding no"
    "UsePAM yes"
    "StrictModes yes"
    "LogLevel VERBOSE"
    "Banner /etc/issue.net"
  )
  case $SSH_PASSWORD_AUTH in
    yes) settings+=("PasswordAuthentication yes") ;;
    no)  settings+=("PasswordAuthentication no") ;;
  esac

  stage_begin "$conf"
  for f in "${settings[@]}"; do
    key=${f%% *}
    stage_set "${key,,}[ \t]" "$f" "^[ \t]*match[ \t]"
  done
  stage_commit "sshd_config hardening" sshd_test

  # Files in sshd_config.d are read FIRST, and for SSH the first value wins,
  # so a planted file there can override everything above.
  if grep -Eiq '^[[:space:]]*include[[:space:]].*sshd_config\.d' "$conf"; then
    for f in /etc/ssh/sshd_config.d/*.conf; do
      [[ -f $f ]] || continue
      [[ $f == /etc/ssh/sshd_config.d/00-cyberpatriot-hardening.conf ]] && continue
      local s pattern="PermitRootLogin"
      for s in "${settings[@]}"; do pattern="$pattern|${s%% *}"; done
      if grep -Eiq "^[[:space:]]*($pattern)[[:space:]]" "$f"; then
        stage_begin "$f"
        stage_sed "s/^([[:space:]]*($pattern)[[:space:]].*)/# \1   # overridden by final.sh (set in sshd_config)/I" "comment out settings that override sshd_config"
        stage_commit "Override file $(basename "$f")" sshd_test
      fi
    done
  fi

  stage_begin /etc/issue.net
  stage_content <<'EOF'
*******************************************************************
*  WARNING: Authorized users only. All activity may be monitored   *
*  and reported. Disconnect now if you are not authorized.         *
*******************************************************************
EOF
  if grep -qi 'authorized' /etc/issue.net 2>/dev/null; then rm -f "$STAGE_TMP"; result OK "Login warning banner is set"
  else stage_commit "Login warning banner (/etc/issue.net)"; fi

  if [[ $MODE == apply && $HAS_SYSTEMD -eq 1 ]]; then
    if unit_active ssh; then
      fix "Reload SSH so the new settings take effect" systemctl reload-or-restart ssh
    elif unit_active ssh.socket; then
      # Ubuntu 22.10+ / Mint 22: ssh.socket starts sshd for the next login, which reads the new file.
      result OK "SSH starts on demand (ssh.socket): the next login uses the new settings"
    fi
  fi
  if [[ $HAS_SYSTEMD -eq 1 ]] && unit_active ssh.socket && grep -Eiqs '^[[:space:]]*(Port|ListenAddress)[[:space:]]' "$conf" /etc/ssh/sshd_config.d/*.conf; then
    result REVIEW "ssh.socket decides which port SSH listens on: after changing Port/ListenAddress run: sudo systemctl daemon-reload && sudo systemctl restart ssh.socket"
  fi
}

# ============================================================================
# SECTION: Services
# ============================================================================
sec_services() {
  local IFS=$' \n\t'
  local entry kw pk un po kind pkgs name u any_unit
  info "Checking network services against the README"
  why "Every running service is something an attacker can try to break into. Keep only what the README needs."
  [[ $HAS_SYSTEMD -eq 1 ]] || warn "systemd is not running here (container?) - can only remove packages, not stop services"

  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pk un po kind <<<"$entry"
    case "$kw" in
      "ssh openssh sshd openssh-server")
        pkgs=$(catalog_installed_pkgs "$pk")
        any_unit=""
        for u in $un; do unit_exists "$u" && any_unit="$any_unit $u"; done
        if [[ -n $pkgs || -n $any_unit ]]; then
          if is_critical $kw; then
            for u in $any_unit; do
              [[ $u == *.socket || $u == *.path ]] && continue
              if unit_active "$u"; then result OK "Critical SSH service '$u' is running (keeping it)"
              elif unit_active "${u%.service}.socket"; then result OK "SSH starts on demand (${u%.service}.socket is listening)"
              else fix "Start critical SSH service '$u' (SSH is required)" systemctl enable --now "$u"; fi
            done
          else
            result REVIEW "SSH is installed but is intentionally not stopped or disabled by this script."
          fi
        fi
        continue ;;
      "ftp vsftpd"|"apache apache2 httpd web webserver http https")
        is_critical $kw || continue ;;
    esac
    pkgs=$(catalog_installed_pkgs "$pk")
    any_unit=""
    for u in $un; do unit_exists "$u" && any_unit="$any_unit $u"; done
    [[ -z $pkgs && -z $any_unit ]] && continue
    name=${kw%% *}

    # shellcheck disable=SC2086
    if is_critical $kw; then
      for u in $any_unit; do
        [[ $u == *.socket || $u == *.path ]] && continue
        if unit_active "$u"; then result OK "Critical service '$u' is running (keeping it)"
        elif unit_active "${u%.service}.socket"; then result OK "Critical service '$u' starts on demand (${u%.service}.socket is listening, keeping it)"
        else fix "Start critical service '$u' (README says it must run)" systemctl enable --now "$u"; fi
      done
      [[ -z $any_unit ]] && result OK "Critical service '$name' is installed (keeping it)"
      continue
    fi

    case $kind in
      bad)
        result REVIEW "'$name' is installed ($pkgs) - it is insecure and the README doesn't list it"
        if [[ -n $pkgs ]] && ask "Remove $name completely ($pkgs)?" y; then
          # shellcheck disable=SC2086
          fix "Removed $name" apt-get "${APT_OPTS[@]}" purge $pkgs
        fi ;;
      careful)
        result REVIEW "'$name' is installed but not listed as critical in the README"
        if ask "Stop and disable $name? (say NO if anyone needs to log in over SSH)" n strict; then
          for u in $any_unit; do fix "Stopped and disabled $u" systemctl disable --now "$u"; done
        fi ;;
      situational)
        result REVIEW "'$name' is installed ($pkgs) but the README doesn't list it as critical"
        if ask "Stop and disable $name?" y; then
          for u in $any_unit; do fix "Stopped and disabled $u" systemctl disable --now "$u"; done
          if [[ -n $pkgs ]] && ask "Also uninstall $name ($pkgs)?" n strict; then
            # shellcheck disable=SC2086
            fix "Removed $name" apt-get "${APT_OPTS[@]}" purge $pkgs
          fi
        fi ;;
    esac
  done

  # new.sh's final read-only audit already lists active and enabled services.
}

# ============================================================================
# SECTION: Prohibited software
# ============================================================================
RE_HACKING='^(john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|ophcrack-cli|hashcat|nikto|sqlmap|wireshark-gtk|tshark|ettercap-common|ettercap-graphical|ettercap-text-only|kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|rarcrack|reaver|bully|wifite|bettercap|responder|yersinia|netsniff-ng|masscan|zmap|hping3|crackmapexec|enum4linux|smbmap|nbtscan|gobuster|dirb|dirbuster|wfuzz|ffuf|beef-xss|set|maltego|recon-ng|theharvester|weevely|chntpw|samdump2|bloodhound|python3-impacket|impacket-scripts|netcat-traditional|netcat|cryptcat|cewl|macchanger|proxychains|proxychains4|mitmproxy|sslstrip|driftnet|thc-ipv6|thc-hydra|burpsuite|zaproxy|airgeddon|kismet-plugins|pixiewps|mdk3|mdk4|cowpatty|asleap|fern-wifi-cracker|sipcrack|patator|brutespray|dnsenum|dnsrecon|fierce|wpscan|joomscan|commix|routersploit|exploitdb|social-engineer-toolkit|veil|shellter|backdoor-factory|nishang|powersploit|mimikatz|lazagne|freeciv-server)$'
RE_GAMES='^(gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|gnome-2048|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|minetest|minetest-server|luanti|supertux|supertuxkart|0ad|freeciv|freeciv-client-gtk3|freeciv-client-gtk4|wesnoth|wesnoth-core|openttd|frozen-bubble|pingus|neverball|neverputt|extremetuxracer|xonotic|armagetronad|chromium-bsu|freedoom|prboom-plus|openarena|nethack-console|nethack-x11|bsdgames|pacman4console|ninvaders|moon-buggy|steam|steam-installer|steam-launcher|lutris|playonlinux|mahjongg|kpat|ksudoku|kmines|kmahjongg|knights|pychess|gnuchess|xboard|tuxpaint|warzone2100|alien-arena|assaultcube|teeworlds|hedgewars|scummvm|dosbox|mame|retroarch|snes9x-gtk|fceux|mupen64plus-ui-console|dolphin-emu|pcsx2|openra|redeclipse|sauerbraten|tuxmath|gbrainy|kobodeluxe|xmoto|mines|solitaire)$'
RE_P2P='^(transmission|transmission-gtk|transmission-qt|transmission-cli|transmission-common|transmission-daemon|deluge|deluged|deluge-gtk|deluge-web|qbittorrent|qbittorrent-nox|ktorrent|vuze|frostwire|rtorrent|amule|amule-daemon|nicotine|gtk-gnutella|bittornado|tixati|fragments|biglybt)$'
RE_REMOTE='^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc-standalone-server|tigervnc-scraping-server|vino|xrdp|realvnc-vnc-server|nomachine)$'
RE_REVIEW='^(netcat-openbsd|tcpdump|socat|telnet|ftp|tnftp|tor|torbrowser-launcher|aria2|hexchat|irssi|weechat|pidgin|remmina|nfs-common|smbclient|rdesktop|freerdp2-x11|ophcrack-data)$'

# remove_packages "category" pkg...  - simulate first; never remove core desktop/system packages
PROTECTED_RE='^(ubuntu-desktop|ubuntu-desktop-minimal|ubuntu-standard|ubuntu-minimal|ubuntu-server|mint-meta-.*|cinnamon|cinnamon-core|cinnamon-desktop-environment|mate-desktop-environment.*|xubuntu-desktop|xfce4|gnome-shell|gnome-core|task-.*|xorg|xserver-xorg|xserver-xorg-core|linux-image-.*|linux-generic.*|systemd|sudo|apt|dpkg|network-manager|openssh-server|libc6|bash|coreutils|login|passwd|gdm3|lightdm)$'

remove_packages() {
  local category=$1; shift
  local p removed safe=() blocked=()
  for p in "$@"; do
    removed=$(apt-get -s purge "$p" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}')
    if grep -Eq "$PROTECTED_RE" <<<"$removed"; then blocked+=("$p"); else safe+=("$p"); fi
  done
  for p in "${blocked[@]}"; do
    result REVIEW "Not removing '$p' automatically: it would also remove core system packages. Remove it by hand if needed."
  done
  [[ ${#safe[@]} -eq 0 ]] && return 0
  fix "Removed $category: ${safe[*]}" apt-get "${APT_OPTS[@]}" purge "${safe[@]}"
}

sec_software() {
  local -a installed hack games p2p remote review
  info "Looking for hacking tools, games, file-sharing and remote-access programs"
  why "These are 'prohibited software' on almost every image. Attackers use them, and they break company policy."
  mapfile -t installed < <(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}')
  mapfile -t hack   < <(printf '%s\n' "${installed[@]}" | grep -E "$RE_HACKING")
  mapfile -t games  < <(printf '%s\n' "${installed[@]}" | grep -E "$RE_GAMES")
  mapfile -t p2p    < <(printf '%s\n' "${installed[@]}" | grep -E "$RE_P2P")
  mapfile -t remote < <(printf '%s\n' "${installed[@]}" | grep -E "$RE_REMOTE")
  mapfile -t review < <(printf '%s\n' "${installed[@]}" | grep -E "$RE_REVIEW")

  _software_group "hacking tools" "${hack[@]}"
  _software_group "games" "${games[@]}"
  _software_group "file-sharing (P2P/torrent) programs" "${p2p[@]}"
  _software_group "remote-access programs" "${remote[@]}"
  if [[ ${#review[@]} -gt 0 ]]; then
    result REVIEW "Programs that are sometimes prohibited (check the README): ${review[*]}"
    say "${C_DIM}          Remove one with: sudo apt purge <name>${C_RST}"
  fi

  if have snap; then
    local -a snaps bad_snaps=()
    mapfile -t snaps < <(snap list 2>/dev/null | awk 'NR>1{print $1}')
    local s
    for s in "${snaps[@]}"; do
      if grep -Eq "$RE_HACKING|$RE_GAMES|$RE_P2P|$RE_REMOTE" <<<"$s"; then bad_snaps+=("$s"); fi
    done
    for s in "${bad_snaps[@]}"; do
      result REVIEW "Prohibited snap package: $s"
      if ask "Remove snap '$s'?" y; then fix "Removed snap $s" snap remove --purge "$s"; fi
    done
  fi
  if have flatpak; then
    local f
    while read -r f; do
      [[ -z $f ]] && continue
      if grep -Eiq 'transmission|qbittorrent|deluge|nicotine|steam|minetest|supertux|wireshark|teamviewer|anydesk|rustdesk|lutris' <<<"$f"; then
        result REVIEW "Prohibited flatpak app: $f"
        if ask "Remove flatpak '$f'?" y; then fix "Removed flatpak $f" flatpak uninstall -y --noninteractive "$f"; fi
      fi
    done < <(flatpak list --app --columns=application 2>/dev/null)
  fi

  info "Looking for hacking tools that were copied in by hand (not installed with apt)"
  local -a loose
  mapfile -t loose < <(find /usr/local/bin /usr/local/sbin /opt /root /home /tmp /var/tmp /srv -xdev -maxdepth 4 -type f \
      \( -iname 'nc' -o -iname 'ncat' -o -iname 'netcat' -o -iname 'nmap' -o -iname 'john' -o -iname 'hydra' -o -iname 'hashcat*' \
         -o -iname 'msfconsole' -o -iname 'msfvenom' -o -iname '*keylog*' -o -iname '*backdoor*' -o -iname '*rootkit*' \
         -o -iname '*reverse*shell*' -o -iname 'linpeas*' -o -iname 'pspy*' -o -iname 'chisel' -o -iname 'mimikatz*' \
         -o -iname '*.exe' -o -iname 'xmrig*' -o -iname '*miner*' \) 2>/dev/null | grep -Ev "$CP_PROTECT_RE")
  if [[ ${#loose[@]} -eq 0 ]]; then
    result OK "No hand-copied hacking tools found"
  else
    result REVIEW "${#loose[@]} suspicious program file(s) found outside the package system"
    show_list 15 "${loose[@]}"
    if ask "Delete these ${#loose[@]} file(s)?" n strict; then
      fix "Deleted ${#loose[@]} suspicious program files" rm -f -- "${loose[@]}"
    fi
  fi
}

_software_group() {
  local label=$1; shift
  if [[ $# -eq 0 ]]; then result OK "No $label found"; return; fi
  result REVIEW "Found $label: $*"
  local keep=() remove=() p
  for p in "$@"; do
    if is_critical "$p"; then keep+=("$p"); else remove+=("$p"); fi
  done
  [[ ${#keep[@]} -gt 0 ]] && result OK "Keeping ${keep[*]} (listed in the README)"
  [[ ${#remove[@]} -eq 0 ]] && return
  if ask "Remove these $label? (${remove[*]})" y; then remove_packages "$label" "${remove[@]}"; fi
}
# scan_roots: "/" plus every other local disk partition (a separate /home or /var).
# The scans use find -xdev (don't wander into /proc, network shares or USB sticks),
# which also stops at the edge of a second partition, so each one is a start point.
# Bind mounts ("/dev/sda1[/some/dir]") show a folder that is already scanned and are
# skipped; btrfs subvolumes (/home on "/dev/sda2[/@home]") look the same and are kept.
scan_roots() {
  local tgt src fst
  printf '/\n'
  have findmnt || return 0
  while read -r tgt src fst; do
    [[ $tgt == / || ! -d $tgt ]] && continue
    case $fst in
      ext2|ext3|ext4|xfs|f2fs|jfs|reiserfs|nilfs2) [[ $src == /dev/* && $src != *\[* ]] && printf '%s\n' "$tgt" ;;
      btrfs) [[ $src == /dev/* ]] && printf '%s\n' "$tgt" ;;
      zfs) [[ $src != *\[* ]] && printf '%s\n' "$tgt" ;;
    esac
  done < <(findmnt -rn -o TARGET,SOURCE,FSTYPE 2>/dev/null)
}

# ============================================================================
# SECTION: Prohibited files
# ============================================================================
sec_files() {
  local -a media other filtered_media
  local media_file
  info "Looking for media files (music, videos) and other files that break policy"
  why "Company policy on CyberPatriot images usually bans personal media and hacking data. Each one removed is often worth points."
  warn "Answer the FORENSICS QUESTIONS first - they sometimes ask about these files!"
  local prune=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /usr/share -o -path /usr/lib \
                -o -path /usr/lib32 -o -path /usr/lib64 -o -path /usr/libx32 -o -path /lib -o -path /lib32 -o -path /lib64 \
                -o -path /var/lib -o -path /boot -o -path /var/cache -o -path /usr/src -o -path /usr/include -o -path /var/log \
                -o -path /etc -o -path "$WORK_DIR" -o -path /usr/bin -o -path /usr/sbin -o -path /bin -o -path /sbin -o -ipath '*cyberpatriot*' )
  local -a roots; mapfile -t roots < <(scan_roots)
  mapfile -t media < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f \( \
      -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.m4v' -o -iname '*.wav' -o -iname '*.wma' -o -iname '*.wmv' \
      -o -iname '*.flac' -o -iname '*.aac' -o -iname '*.ogg' -o -iname '*.oga' -o -iname '*.ogv' -o -iname '*.opus' -o -iname '*.avi' \
      -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.flv' -o -iname '*.mpg' -o -iname '*.mpeg' -o -iname '*.webm' -o -iname '*.3gp' \
      -o -iname '*.aiff' -o -iname '*.mid' -o -iname '*.midi' -o -iname '*.torrent' \) -print 2>/dev/null | sort -u)
  for media_file in "${media[@]}"; do
    [[ "$media_file" == /home/* && "${media_file,,}" == *.mp3 ]] && continue
    filtered_media+=("$media_file")
  done
  media=("${filtered_media[@]}")
  mapfile -t other < <(find /home /root /srv /opt /tmp /var/tmp /var/www -xdev -type f \( \
      -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' -o -iname '*password*' -o -iname '*passwd*' -o -iname '*creditcard*' \
      -o -iname '*credit_card*' -o -iname '*ssn*' -o -iname '*.kdbx' -o -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*hashes*' \) \
      -not -path '*/.mozilla/*' -not -path '*/.cache/*' -not -path '*/.config/*' -not -path "$WORK_DIR/*" -print 2>/dev/null | sort)

  if [[ ${#media[@]} -eq 0 ]]; then
    result OK "No media files found"
  else
    result REVIEW "Found ${#media[@]} media/torrent file(s)"
    show_list 20 "${media[@]}"
    if ask "Delete ALL ${#media[@]} media/torrent files listed above?" y; then
      fix "Deleted ${#media[@]} media/torrent files" rm -f -- "${media[@]}"
    fi
  fi
  if [[ ${#other[@]} -eq 0 ]]; then
    result OK "No password lists, packet captures or similar files found"
  else
    result REVIEW "Found ${#other[@]} file(s) that may hold stolen data or passwords - open and check each one"
    show_list 20 "${other[@]}"
    if ask "Delete these ${#other[@]} files? (only if you've checked them)" n strict; then
      fix "Deleted ${#other[@]} suspicious data files" rm -f -- "${other[@]}"
    fi
  fi
}

# ============================================================================
# SECTION: Kernel and network settings
# ============================================================================
# An active limits.conf line that allows core dumps: "<who> soft|hard|- core <more than 0>"
CORE_LIMIT_RE='^([[:space:]]*[^#[:space:]][^[:space:]]*[[:space:]]+(soft|hard|-)[[:space:]]+core[[:space:]]+([1-9][0-9]*|unlimited|infinity|-1)([[:space:]].*)?)$'

sec_kernel() {
  local -a settings=(
    "net.ipv4.conf.all.send_redirects=0"
    "net.ipv4.conf.default.send_redirects=0"
    "net.ipv4.conf.all.accept_redirects=0"
    "net.ipv4.conf.default.accept_redirects=0"
    "net.ipv6.conf.all.accept_redirects=0"
    "net.ipv6.conf.default.accept_redirects=0"
    "net.ipv4.conf.all.secure_redirects=0"
    "net.ipv4.conf.default.secure_redirects=0"
    "net.ipv4.conf.all.accept_source_route=0"
    "net.ipv4.conf.default.accept_source_route=0"
    "net.ipv6.conf.all.accept_source_route=0"
    "net.ipv6.conf.default.accept_source_route=0"
    "net.ipv4.conf.all.rp_filter=1"
    "net.ipv4.conf.default.rp_filter=1"
    "net.ipv4.conf.all.log_martians=1"
    "net.ipv4.conf.default.log_martians=1"
    "net.ipv4.icmp_echo_ignore_broadcasts=1"
    "net.ipv4.icmp_ignore_bogus_error_responses=1"
    "net.ipv4.tcp_rfc1337=1"
    "kernel.randomize_va_space=2"
    "kernel.kptr_restrict=2"
    "kernel.dmesg_restrict=1"
    "kernel.yama.ptrace_scope=1"
    "kernel.sysrq=0"
    "kernel.unprivileged_bpf_disabled=1"
    "net.core.bpf_jit_harden=2"
    "fs.suid_dumpable=0"
    "fs.protected_hardlinks=1"
    "fs.protected_symlinks=1"
    "fs.protected_fifos=2"
    "fs.protected_regular=2"
  )
  # Reuse base sysctl settings if that prompt was accepted. If it was skipped,
  # this section still supplies the overlapping SYN-cookie/forwarding checks.
  if [[ $BASE_SYSCTL_CONFIGURED -eq 0 ]]; then
    settings+=("net.ipv4.tcp_syncookies=1")
    if ! is_critical router forwarding ip_forward vpn docker; then
      settings+=("net.ipv4.ip_forward=0")
    fi
  fi
  if ! is_critical router forwarding ip_forward vpn docker; then
    settings+=("net.ipv6.conf.all.forwarding=0")
  fi
  info "Kernel and network security settings (/etc/sysctl.conf)"
  why "These turn on memory protections (ASLR), stop IP spoofing tricks, and block SYN-flood attacks."

  local s key val re f
  stage_begin /etc/sysctl.conf
  for s in "${settings[@]}"; do
    key=${s%%=*}; val=${s#*=}
    re=${key//./\\.}
    stage_set "${re}[ \t]*=" "$key = $val"
  done
  stage_commit "Security settings in /etc/sysctl.conf"

  # Other sysctl files can override sysctl.conf. Comment out conflicting lines.
  # /usr/lib/sysctl.d and friends belong to packages; a file there that no package
  # installed was planted (one sorting after 99-sysctl.conf wins at boot).
  local -a sysctl_files=(/etc/sysctl.d/*.conf /run/sysctl.d/*.conf)
  mapfile -t -O "${#sysctl_files[@]}" sysctl_files < <(for f in /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf; do
      [[ -f $f && ! -L $f ]] && readlink -f "$f"; done | sort -u | not_owned)
  for f in "${sysctl_files[@]}"; do
    [[ -f $f && ! -L $f ]] || continue
    local conflicts=()
    for s in "${settings[@]}"; do
      key=${s%%=*}; val=${s#*=}
      if grep -Eq "^[[:space:]]*${key//./\\.}[[:space:]]*=[[:space:]]*" "$f" && \
         ! grep -Eq "^[[:space:]]*${key//./\\.}[[:space:]]*=[[:space:]]*${val}[[:space:]]*$" "$f"; then
        conflicts+=("$key")
      fi
    done
    [[ ${#conflicts[@]} -eq 0 ]] && continue
    stage_begin "$f"
    for key in "${conflicts[@]}"; do
      stage_sed "s/^([[:space:]]*${key//./\\.}[[:space:]]*=.*)/# \1   # overridden by final.sh/" "disable $key"
    done
    stage_commit "Conflicting settings in $f"
  done

  # Check the values actually in use right now
  local wrong=()
  for s in "${settings[@]}"; do
    key=${s%%=*}; val=${s#*=}
    local cur; cur=$(sysctl -n "$key" 2>/dev/null) || continue
    [[ $cur == "$val" ]] || wrong+=("$key is $cur (want $val)")
  done
  if [[ ${#wrong[@]} -eq 0 ]]; then
    result OK "All kernel settings are active right now"
  elif [[ $MODE == audit ]]; then
    result WOULD "Load ${#wrong[@]} kernel setting(s) that are not active yet"
    show_list 10 "${wrong[@]}"
  else
    run sysctl --system
    local still=()
    for s in "${settings[@]}"; do
      key=${s%%=*}; val=${s#*=}
      local cur; cur=$(sysctl -n "$key" 2>/dev/null) || continue
      [[ $cur == "$val" ]] || still+=("$key")
    done
    if [[ ${#still[@]} -eq 0 ]]; then result CHANGED "Loaded the new kernel settings (sysctl --system)"
    else result FAILED "Some kernel settings could not be loaded now (${still[*]}) - they apply after a reboot"; fi
  fi

  info "Core dumps (memory copies of crashed programs)"
  why "A core dump can hold passwords and keys that were in the program's memory. fs.suid_dumpable above covers root programs; this covers everyone."
  local lim
  for lim in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
    [[ -f $lim ]] || continue
    [[ $lim == /etc/security/limits.conf ]] || grep -Eq "$CORE_LIMIT_RE" "$lim" || continue
    stage_begin "$lim"
    # A line for one user or group beats the "*" line, so any core limit above 0 goes.
    stage_sed "s/$CORE_LIMIT_RE/# \\1   # disabled by final.sh (core dumps off)/" "disable core dump limits above 0"
    if [[ $lim == /etc/security/limits.conf ]]; then
      stage_set "\\*[ \t]+hard[ \t]+core[ \t]" "*               hard    core            0" "^#[ \t]*end of file"
      stage_commit "Core dumps off for every user (* hard core 0 in limits.conf)"
    else
      stage_commit "Core dump limit in $lim"
    fi
  done
  if [[ -f /etc/systemd/coredump.conf ]]; then
    stage_begin /etc/systemd/coredump.conf
    stage_ini Coredump Storage none
    stage_ini Coredump ProcessSizeMax 0
    stage_commit "systemd-coredump keeps no core dumps (coredump.conf)"
  fi
}

# ============================================================================
# SECTION: File permissions
# ============================================================================
check_perm() { # check_perm PATH MODE OWNER GROUP
  local path=$1 mode=$2 owner=$3 group=$4 cur
  [[ -e $path ]] || return 0
  cur=$(stat -c '%a %U %G' "$path")
  if [[ $cur == "$mode $owner $group" ]]; then result OK "$path is $mode $owner:$group"; return; fi
  fix "$path: set to $mode $owner:$group (was $cur)" _set_perm "$path" "$mode" "$owner" "$group"
}
_set_perm() { chown "$3:$4" "$1" && chmod "$2" "$1"; }

SAFE_SUID_RE='/(passwd|chsh|chfn|gpasswd|newgrp|su|sudo|sudoedit|mount|umount|fusermount|fusermount3|pkexec|at|crontab|chage|expiry|ssh-agent|wall|write|bsd-write|dotlockfile|mlocate|plocate|locate|unix_chkpwd|pam_extrausers_chkpwd|vmware-user-suid-wrapper|Xorg\.wrap|Xorg|ntfs-3g|ping|ping6|traceroute6\.iputils|mount\.cifs|mount\.nfs|mount\.ecryptfs_private|pppd|dbus-daemon-launch-helper|polkit-agent-helper-1|ssh-keysign|snap-confine|chrome-sandbox|chrome_crashpad_handler|firejail|lxc-user-nic|ksu|staprun|exim4|sendmail|procmail|lockfile|mail-lock|mail-unlock|mail-touchlock|utempter|screen|chkpwd|pt_chown|dmcrypt-get-device|cgexec|newuidmap|newgidmap|landscape-sysinfo|vte-2\.91|gnome-pty-helper|kismet_cap_.*|spice-client-glib-usb-acl-helper|Xvnc|uuidd|mono-sgen|qemu-bridge-helper|cupsd|lppasswd|netreport|usernetctl|userhelper|bwrap|nvidia-modprobe|virtualbox.*|VBox.*|suexec|nfs|rsh|rlogin|rcp)$'
DANGER_SUID_RE='/(find|vi|vim|vim\.basic|vim\.tiny|nano|ed|bash|sh|dash|zsh|ksh|csh|tcsh|fish|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|lua[0-9.]*|php[0-9.]*|node|nodejs|cp|mv|ln|less|more|man|awk|gawk|mawk|nawk|tar|zip|unzip|env|tee|base64|dd|chmod|chown|chgrp|docker|gdb|strace|ltrace|nmap|nc|ncat|netcat|socat|wget|curl|cat|head|tail|sed|xxd|od|hexdump|rsync|scp|ssh|git|make|gcc|cc|busybox|taskset|nice|timeout|xargs|systemctl|journalctl|install|openssl|sqlite3|mysql|emacs|pico|view|rview|rvim|watch|time|stdbuf|flock|ionice|setarch|unshare|nsenter|chroot|runuser|start-stop-daemon|cpulimit|expect|tclsh|wish|gimp|ip|aria2c|rlwrap|script|pkexec_old)$'

sec_permissions() {
  info "Permissions on important system files"
  why "If normal users can read /etc/shadow they can crack everyone's passwords. If they can write /etc/passwd they can make themselves root."
  local shadow_grp=shadow
  getent group shadow >/dev/null || shadow_grp=root
  check_perm /etc/passwd 644 root root
  check_perm /etc/group 644 root root
  check_perm /etc/shadow 640 root "$shadow_grp"
  check_perm /etc/gshadow 640 root "$shadow_grp"
  check_perm /etc/shadow- 640 root "$shadow_grp"
  check_perm /etc/gshadow- 640 root "$shadow_grp"
  check_perm /etc/sudoers 440 root root
  check_perm /etc/sudoers.d 750 root root
  local f
  for f in /etc/sudoers.d/*; do [[ -f $f ]] && check_perm "$f" 440 root root; done
  check_perm /etc/ssh/sshd_config 600 root root
  for f in /etc/ssh/ssh_host_*_key; do [[ -f $f ]] && check_perm "$f" 600 root root; done
  for f in /etc/ssh/ssh_host_*_key.pub; do [[ -f $f ]] && check_perm "$f" 644 root root; done
  check_perm /etc/crontab 600 root root
  for f in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do check_perm "$f" 700 root root; done
  check_perm /etc/hosts 644 root root
  check_perm /etc/fstab 644 root root
  check_perm /etc/login.defs 644 root root
  check_perm /etc/security/opasswd 600 root root
  check_perm /etc/pam.d 755 root root
  check_perm /root 700 root root
  check_perm /tmp 1777 root root
  check_perm /var/tmp 1777 root root
  check_perm /usr/bin/sudo 4755 root root

  info "Home folder permissions"
  why "Other users should not be able to look inside your home folder."
  local u home mode owner
  while read -r u; do
    home=$(getent passwd "$u" | cut -d: -f6)
    [[ -d $home && $home == /home/* ]] || continue
    mode=$(stat -c '%a' "$home"); owner=$(stat -c '%U' "$home")
    if [[ $owner != "$u" ]]; then
      result REVIEW "$home is owned by '$owner', not '$u'"
      if ask "Give $home back to $u?" y; then fix "chown $u $home" chown "$u:" "$home"; fi
    fi
    if (( 8#$mode & 8#007 )); then
      fix "$home: remove access for other users (was $mode)" chmod o-rwx "$home"
    else
      result OK "$home is private ($mode)"
    fi
  done < <(list_human_users)

  local prune=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /tmp -o -path /var/tmp -o -path /var/crash -o -path /dev/shm -o -ipath '*cyberpatriot*' )
  info "World-writable files (anyone can change them)"
  local -a ww roots
  mapfile -t roots < <(scan_roots)
  mapfile -t ww < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f -perm -0002 -print 2>/dev/null)
  if [[ ${#ww[@]} -eq 0 ]]; then result OK "No world-writable files"; else
    result REVIEW "${#ww[@]} file(s) can be changed by ANY user"
    show_list 15 "${ww[@]}"
    if ask "Remove 'everyone can write' from these files?" y; then fix "Removed world-write from ${#ww[@]} files" chmod o-w -- "${ww[@]}"; fi
  fi
  local -a wwd
  mapfile -t wwd < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type d -perm -0002 ! -perm -1000 -print 2>/dev/null)
  if [[ ${#wwd[@]} -eq 0 ]]; then result OK "All world-writable folders have the sticky bit"; else
    result REVIEW "${#wwd[@]} folder(s) are writable by anyone without the 'sticky bit' (users can delete each other's files)"
    show_list 10 "${wwd[@]}"
    if ask "Add the sticky bit to these folders?" y; then fix "Added sticky bit to ${#wwd[@]} folders" chmod +t -- "${wwd[@]}"; fi
  fi

  info "Programs that run as root for any user (SUID/SGID)"
  why "A SUID program always runs as its owner (root). SUID on find, vim, bash or python lets any user become root."
  local -a suid danger unknown
  mapfile -t suid < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null)
  for f in "${suid[@]}"; do
    if [[ $f =~ $DANGER_SUID_RE ]]; then danger+=("$f")
    elif ! [[ $f =~ $SAFE_SUID_RE ]]; then unknown+=("$f"); fi
  done
  if [[ ${#danger[@]} -eq 0 ]]; then result OK "No dangerous SUID/SGID programs"; fi
  for f in "${danger[@]}"; do
    result REVIEW "DANGEROUS: $f has SUID/SGID set (lets any user become root)"
    if ask "Remove SUID/SGID from $f?" y; then fix "Removed SUID/SGID from $f" chmod u-s,g-s "$f"; fi
  done
  if [[ ${#unknown[@]} -gt 0 ]]; then
    result REVIEW "${#unknown[@]} SUID/SGID program(s) not on the normal list - look each one up"
    show_list 15 "${unknown[@]}"
    say "${C_DIM}          Remove with: sudo chmod u-s,g-s <path>   (only if you're sure it shouldn't be SUID)${C_RST}"
  fi

  info "Files with no owner (left behind by deleted users)"
  local -a noown
  mapfile -t noown < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null | head -200)
  if [[ ${#noown[@]} -eq 0 ]]; then result OK "No orphaned files"; else
    result REVIEW "${#noown[@]} file(s) belong to users that no longer exist - check them for prohibited content"
    show_list 10 "${noown[@]}"
  fi

  if have getcap; then
    info "Programs with special 'capabilities' (a hidden form of SUID)"
    local -a caps
    mapfile -t caps < <(getcap -r / 2>/dev/null | grep -Ev '/(ping|mtr-packet|gst-ptp-helper|arping|clockdiff|rlogin|dumpcap|fping|traceroute6\.iputils) |^/snap/|^/proc/')
    if [[ ${#caps[@]} -eq 0 ]]; then result OK "No unusual file capabilities"; fi
    local c path
    for c in "${caps[@]}"; do
      path=${c%% *}
      if [[ $c =~ cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|chown|fowner) ]]; then
        result REVIEW "Dangerous capability: $c"
        if ask "Remove the capabilities from $path?" y; then fix "Removed capabilities from $path" setcap -r "$path"; fi
      else
        result REVIEW "Unusual capability: $c"
      fi
    done
  fi
}

# ============================================================================
# SECTION: Sudo rules
# ============================================================================
sec_sudoers() {
  local IFS=$' \n\t'
  local f line u files=()
  info "Sudo rules (/etc/sudoers and /etc/sudoers.d)"
  why "A sudoers rule can let someone run commands as root with no password, or give a normal user full root access."
  if ! have visudo; then
    result REVIEW "sudo is not installed - admins must use 'su'"
    ensure_pkg sudo "lets admins run commands as root without sharing the root password"
    have visudo || return
  fi
  files=(/etc/sudoers)
  for f in /etc/sudoers.d/*; do
    [[ -f $f && $(basename "$f") != *.* && $(basename "$f") != *~ && $(basename "$f") != README ]] && files+=("$f")
  done

  for f in "${files[@]}"; do
    local problems=()
    stage_begin "$f"
    if grep -Eq '^[^#]*NOPASSWD' "$f"; then
      problems+=("NOPASSWD")
      stage_sed 's/^([^#]*)NOPASSWD:[[:space:]]*/\1/' "remove NOPASSWD (sudo must ask for a password)"
    fi
    if grep -Eq '^[^#]*!authenticate' "$f"; then
      problems+=("!authenticate")
      stage_sed 's/^([^#]*!authenticate.*)$/# \1   # disabled by final.sh/' "disable !authenticate"
    fi
    if grep -Eq '^[[:space:]]*Defaults.*(LD_PRELOAD|LD_LIBRARY_PATH|!env_reset)' "$f"; then
      problems+=("dangerous Defaults")
      stage_sed 's/^([[:space:]]*Defaults.*(LD_PRELOAD|LD_LIBRARY_PATH|!env_reset).*)$/# \1   # disabled by final.sh/' "disable dangerous Defaults"
    fi
    # User or group rules that are not the normal admin groups. Read them from the
    # staged copy, so the match below sees the line after the edits above
    # (e.g. with NOPASSWD already removed).
    local rules=()
    mapfile -t rules < <(grep -Ev '^[[:space:]]*(#|$)' "$STAGE_TMP" | grep -E '^[[:space:]]*[%A-Za-z0-9_.-]+[[:space:]]+[^=]*=')
    for line in "${rules[@]}"; do
      u=$(awk '{print $1}' <<<"$line")
      case $u in
        root|%sudo|%admin|%wheel|Defaults*|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|@include*|\#include*) continue ;;
      esac
      if [[ $u != %* ]] && in_list "$u" $AUTHORIZED_ADMINS; then continue; fi
      problems+=("rule for $u")
      result REVIEW "$f gives '$u' sudo rights: $line"
      if [[ $README_ADMINS_GIVEN -eq 1 ]] && ask "Disable this sudo rule?" y; then
        local esc; esc=$(printf '%s' "$line" | sed 's/[][\.*^$/()+?{}|]/\\&/g')
        stage_sed "s/^${esc}\$/# & # disabled by final.sh/" "disable rule for $u"
      fi
    done
    if [[ ${#problems[@]} -eq 0 ]]; then rm -f "$STAGE_TMP"; result OK "$f looks normal"; continue; fi
    stage_commit "Sudo rules in $f" visudo -c
  done
}

# ============================================================================
# SECTION: Backdoors and persistence
# ============================================================================
SUSPICIOUS_RE='(\bnc\b|\bncat\b|netcat|/dev/tcp/|/dev/udp/|bash -i|sh -i|mkfifo|\bsocat\b|(curl|wget)[^|]*\|[[:space:]]*(sudo )?(ba)?sh|base64 (-d|--decode)|python[0-9.]* -c|perl -e|php -r|ruby -e|chmod [ugoa]*\+s|chmod [0-7]?[4-7][0-7]{3}|\bnohup\b|xmrig|minerd|cryptonight|/tmp/\.|/dev/shm/)'
CP_PROTECT_RE='[Cc][Yy][Bb][Ee][Rr][Pp][Aa][Tt][Rr][Ii][Oo][Tt]|CCS[A-Za-z]*|[Ss]coring'

OWNED_DB=""
build_owned_db() {
  [[ -n $OWNED_DB ]] && return
  OWNED_DB=$(mktemp)
  cat /var/lib/dpkg/info/*.list 2>/dev/null | awk '{
      print
      if ($0 ~ /^\/(lib|lib32|lib64|bin|sbin)\//) print "/usr" $0
      else if ($0 ~ /^\/usr\/(lib|lib32|lib64|bin|sbin)\//) print substr($0, 5)
    }' | sort -u >"$OWNED_DB"
}
# not_owned: read paths on stdin, print the ones that no installed package provides
not_owned() {
  build_owned_db
  awk 'NR==FNR { own[$0]=1; next } !($0 in own)' "$OWNED_DB" - | grep -Ev "$CP_PROTECT_RE"
}

human_homes() { awk -F: '$3>=1000 && $3<60000 {print $6}' /etc/passwd; }

sec_backdoors() {
  local IFS=$' \n\t'
  local f line u home all_auth n
  all_auth=$(normalize_list "$AUTHORIZED_ADMINS $AUTHORIZED_USER_LIST")

  info "Checking /etc/ld.so.preload (forces a library into every program)"
  why "Rootkits use this file to load themselves into every program, so they can hide files and processes."
  if [[ -s /etc/ld.so.preload ]]; then
    result REVIEW "/etc/ld.so.preload is in use: $(tr '\n' ' ' </etc/ld.so.preload)"
    if ask "Disable /etc/ld.so.preload (rename it)?" y; then
      backup /etc/ld.so.preload
      fix "Disabled /etc/ld.so.preload" mv /etc/ld.so.preload /etc/ld.so.preload.disabled-by-harden
    fi
  else
    result OK "/etc/ld.so.preload is not used"
  fi

  info "Checking the login system (PAM) for backdoors"
  why "One line like 'auth sufficient pam_permit.so' lets ANYONE log in with ANY password."
  local -a pamhits
  mapfile -t pamhits < <(grep -HnE '^[[:space:]]*auth[[:space:]]+(sufficient|\[success=done[^]]*\])[[:space:]]+pam_permit\.so|^[^#]*pam_exec\.so' /etc/pam.d/* 2>/dev/null)
  [[ ${#pamhits[@]} -eq 0 ]] && result OK "No PAM backdoor lines found"
  for line in "${pamhits[@]}"; do
    f=${line%%:*}
    result REVIEW "Suspicious PAM line: $line"
    if [[ $line == *pam_permit* ]] && ask "Disable this line in $f?" y; then
      stage_begin "$f"
      stage_sed 's/^([[:space:]]*auth[[:space:]]+(sufficient|\[success=done[^]]*\])[[:space:]]+pam_permit\.so.*)/# \1   # backdoor disabled by final.sh/' "disable pam_permit backdoor"
      stage_commit "PAM backdoor in $f"
    fi
  done
  local -a badmods
  mapfile -t badmods < <(find /lib /usr/lib -path '*/security/*.so' -type f 2>/dev/null | not_owned)
  if [[ ${#badmods[@]} -gt 0 ]]; then
    result REVIEW "PAM module file(s) that no package installed (possible password stealer)"
    show_list 10 "${badmods[@]}"
  fi

  info "Scheduled tasks (cron and at)"
  why "Attackers schedule their backdoor to start again every few minutes, even after you kill it."
  local -a crons
  for f in /var/spool/cron/crontabs/*; do
    [[ -f $f ]] || continue
    u=$(basename "$f")
    mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$)' "$f")
    if ! id "$u" >/dev/null 2>&1 || { [[ $README_USERS_GIVEN -eq 1 && $u != root ]] && ! in_list "$u" $all_auth; }; then
      result REVIEW "Crontab for unauthorized or deleted user '$u'"
      show_list 5 "${crons[@]}"
      if ask "Delete $u's crontab?" y; then fix "Deleted crontab of $u" rm -f "$f"; fi
      continue
    fi
    [[ ${#crons[@]} -eq 0 ]] && continue
    local -a susp
    mapfile -t susp < <(printf '%s\n' "${crons[@]}" | grep -E "$SUSPICIOUS_RE")
    if [[ ${#susp[@]} -gt 0 ]]; then
      result REVIEW "SUSPICIOUS cron job(s) for $u"
      show_list 5 "${susp[@]}"
      if ask "Remove these suspicious lines from $u's crontab?" y; then
        stage_begin "$f"
        local tmp2; tmp2=$(mktemp); grep -Ev "$SUSPICIOUS_RE" "$STAGE_TMP" >"$tmp2"; cat "$tmp2" >"$STAGE_TMP"; rm -f "$tmp2"
        STAGE_CHANGES+=("removed ${#susp[@]} line(s)")
        stage_commit "Crontab of $u"
      fi
    else
      result REVIEW "User $u has ${#crons[@]} cron job(s) - make sure they're legitimate (sudo crontab -l -u $u)"
      show_list 5 "${crons[@]}"
    fi
  done
  local -a syscron
  mapfile -t syscron < <(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -maxdepth 1 -type f ! -name '.placeholder' 2>/dev/null | not_owned)
  for f in "${syscron[@]}"; do
    result REVIEW "System cron file not installed by any package: $f"
    mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -5)
    show_list 5 "${crons[@]}"
    if grep -Eq "$SUSPICIOUS_RE" "$f" && ask "It looks malicious. Delete $f?" y; then
      backup "$f"; fix "Deleted $f" rm -f "$f"
    fi
  done
  mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null | grep -E "$SUSPICIOUS_RE")
  if [[ ${#crons[@]} -gt 0 ]]; then
    result REVIEW "SUSPICIOUS line(s) in /etc/crontab (edit with: sudo nano /etc/crontab)"
    show_list 5 "${crons[@]}"
  fi
  if compgen -G "/var/spool/cron/atjobs/*" >/dev/null; then
    result REVIEW "There are 'at' jobs waiting to run (see: sudo atq   remove: sudo atrm <number>)"
  fi
  [[ -z ${syscron[*]} ]] && result OK "System cron folders contain only package files"

  info "Services and timers that didn't come from a package"
  why "A custom systemd service is a common way to make a backdoor start at every boot."
  local -a units
  mapfile -t units < <(find /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd/system \
      -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) 2>/dev/null | not_owned | sort -u)
  [[ ${#units[@]} -eq 0 ]] && result OK "All systemd services came from packages"
  local exec name
  for f in "${units[@]}"; do
    name=$(basename "$f")
    exec=$(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost)=' "$f" | head -2 | tr '\n' ' ')
    if grep -Eq "$SUSPICIOUS_RE" <<<"$exec"; then
      result REVIEW "SUSPICIOUS service $name: $exec"
      if [[ $HAS_SYSTEMD -eq 1 ]] && ask "Stop and disable $name?" y; then fix "Stopped and disabled $name" systemctl disable --now "$name"; fi
    else
      result REVIEW "Service not from any package (check it): $f  $exec"
    fi
  done
  for home in /root $(human_homes); do
    for f in "$home"/.config/systemd/user/*.service; do
      [[ -f $f ]] && result REVIEW "Per-user service (starts when that user logs in): $f  $(grep -E '^[[:space:]]*ExecStart=' "$f" | head -1)"
    done
  done

  if [[ -f /etc/rc.local ]] && grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local | grep -q .; then
    result REVIEW "/etc/rc.local runs commands at boot - check them"
    mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local)
    show_list 5 "${crons[@]}"
  fi
  local -a initd
  mapfile -t initd < <(find /etc/init.d -maxdepth 1 -type f 2>/dev/null | not_owned)
  if [[ ${#initd[@]} -gt 0 ]]; then
    result REVIEW "Start-up scripts in /etc/init.d not from any package"
    show_list 10 "${initd[@]}"
  fi

  info "Shell start-up files (run every time someone opens a terminal)"
  why "Attackers hide commands and fake 'aliases' here (e.g. making 'sudo' save your password)."
  local -a rcfiles=(/etc/profile /etc/bash.bashrc /etc/environment /root/.bashrc /root/.profile /root/.bash_aliases)
  for f in /etc/profile.d/*.sh; do rcfiles+=("$f"); done
  for home in $(human_homes); do
    rcfiles+=("$home/.bashrc" "$home/.profile" "$home/.bash_profile" "$home/.bash_login" "$home/.bash_logout" "$home/.bash_aliases" "$home/.zshrc")
  done
  local -a rchits
  mapfile -t rchits < <(grep -HnE "$SUSPICIOUS_RE|^[[:space:]]*alias[[:space:]]+(sudo|su|ls|cd|ps|ss|netstat|cat|apt|apt-get|passwd|rm|grep|find|top|kill|systemctl|ufw|history|clear|ssh|id|whoami|crontab)=|LD_PRELOAD|PROMPT_COMMAND" \
      "${rcfiles[@]}" 2>/dev/null | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*#' \
      | grep -Ev "alias (ls|grep|fgrep|egrep|dir|vdir)='(ls|grep|fgrep|egrep|dir|vdir) --color=auto'|/etc/profile\.d/(vte|bash_completion|apps-bin-path)")
  if [[ ${#rchits[@]} -eq 0 ]]; then result OK "No suspicious lines in shell start-up files"; fi
  local -A byfile=()
  for line in "${rchits[@]}"; do
    result REVIEW "Suspicious shell start-up line: $line"
    f=${line%%:*}; n=${line#*:}; n=${n%%:*}
    byfile[$f]="${byfile[$f]:-} $n"
  done
  for f in "${!byfile[@]}"; do
    if ask "Comment out the suspicious line(s) in $f?" y; then
      stage_begin "$f"
      for n in ${byfile[$f]}; do stage_sed "${n}s/^/# disabled by final.sh: /" "line $n"; done
      stage_commit "Shell start-up file $f"
    fi
  done
  local -a profd
  mapfile -t profd < <(find /etc/profile.d -maxdepth 1 -type f ! -name 'debuginfod.*' ! -name '01-locale-fix.sh' 2>/dev/null | not_owned)
  [[ ${#profd[@]} -gt 0 ]] && { result REVIEW "Files in /etc/profile.d not from any package"; show_list 10 "${profd[@]}"; }

  info "SSH keys that allow password-less login (authorized_keys)"
  why "Anyone who has the matching private key can log in as that user without knowing the password."
  local found_keys=0 owner
  for home in /root $(human_homes); do
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [[ -s $f ]] || continue
      found_keys=1
      n=$(grep -cEv '^[[:space:]]*(#|$)' "$f")
      owner=$(stat -c %U "$f")
      result REVIEW "$f has $n key(s): $(awk '!/^[[:space:]]*(#|$)/{print $NF}' "$f" | tr '\n' ' ')"
      local def=n
      [[ $home == /root ]] && def=y
      if ask "Remove $f (no more key logins as $owner)?" "$def" strict; then
        backup "$f"; fix "Removed $f" rm -f "$f"
      fi
    done
  done
  [[ $found_keys -eq 0 ]] && result OK "No authorized_keys files"

  info "Programs listening for network connections"
  why "A backdoor is often just netcat or a script waiting for the attacker to connect."
  if have ss; then
    local -a listeners
    mapfile -t listeners < <(ss -tulpnH 2>/dev/null)
    local proc pid addr exe
    for line in "${listeners[@]}"; do
      proc=$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | head -1 | cut -d'"' -f2)
      pid=$(grep -oE 'pid=[0-9]+' <<<"$line" | head -1 | cut -d= -f2)
      addr=$(awk '{print $1" "$5}' <<<"$line")
      if [[ $proc =~ ^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|python[0-9.]*|perl|ruby|php[0-9.]*|bash|sh|dash|zsh|node|lua)$ ]]; then
        exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
        result REVIEW "POSSIBLE BACKDOOR: '$proc' (PID $pid, $exe) is listening on $addr"
        if [[ -n $pid ]] && ask "Kill process $pid now? (also find what starts it - cron, services, rc.local)" y; then
          fix "Killed process $pid ($proc)" kill -9 "$pid"
        fi
      fi
    done
    result REVIEW "${#listeners[@]} listening port(s) - compare with the README's critical services (full list in report)"
    mapfile -t listeners < <(awk '{p=$7; gsub(/users:\(\("/,"",p); gsub(/".*/,"",p); print $1"  "$5"  "p}' <<<"$(printf '%s\n' "${listeners[@]}")")
    show_list 25 "${listeners[@]}"
  fi
  local -a procs
  mapfile -t procs < <(ps -eo pid=,user=,args= 2>/dev/null | grep -E "$SUSPICIOUS_RE" | grep -Ev 'grep|harden\.sh')
  if [[ ${#procs[@]} -gt 0 ]]; then
    result REVIEW "Suspicious running process(es) (stop with: sudo kill -9 <PID>)"
    show_list 10 "${procs[@]}"
  fi

  info "Checking /etc/hosts for fake website addresses"
  why "An attacker can point a real website name (like a bank or update server) to their own computer."
  local hn hf; hn=$(hostname 2>/dev/null); hf=$(hostname -f 2>/dev/null)
  local -a badhosts=()
  local -a badnums=()
  n=0
  while IFS= read -r line; do
    n=$((n + 1))
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    local name bad=0
    for name in $(awk '{for(i=2;i<=NF;i++){ if ($i ~ /^#/) break; print $i }}' <<<"$line"); do
      case $name in
        localhost|localhost.localdomain|ip6-localhost|ip6-loopback|ip6-localnet|ip6-mcastprefix|ip6-allnodes|ip6-allrouters|ip6-allhosts) ;;
        "$hn"|"$hf") ;;
        *) bad=1 ;;
      esac
    done
    if [[ $bad -eq 1 ]]; then badhosts+=("line $n: $line"); badnums+=("$n"); fi
  done </etc/hosts
  if [[ ${#badhosts[@]} -eq 0 ]]; then result OK "/etc/hosts only has the normal entries"; else
    result REVIEW "${#badhosts[@]} unusual line(s) in /etc/hosts"
    show_list 10 "${badhosts[@]}"
    if ask "Comment out these line(s) in /etc/hosts?" y; then
      stage_begin /etc/hosts
      for n in "${badnums[@]}"; do stage_sed "${n}s/^/# disabled by final.sh: /" "line $n"; done
      stage_commit "/etc/hosts"
    fi
  fi

  info "Fake system commands in /usr/local/bin (they run instead of the real ones)"
  local -a shadows=()
  for f in $(find /usr/local/bin /usr/local/sbin -maxdepth 1 -type f 2>/dev/null | not_owned); do
    name=$(basename "$f")
    for d in /usr/bin /bin /usr/sbin /sbin; do
      if [[ -e $d/$name ]]; then shadows+=("$f (hides $d/$name)"); break; fi
    done
  done
  if [[ ${#shadows[@]} -eq 0 ]]; then result OK "No fake system commands"; else
    result REVIEW "Command(s) in /usr/local that take priority over the real system command"
    show_list 10 "${shadows[@]}"
  fi

  info "Desktop programs that start automatically at login"
  local -a autos=()
  mapfile -t autos < <(find /etc/xdg/autostart -maxdepth 1 -name '*.desktop' -type f 2>/dev/null | not_owned)
  for home in /root $(human_homes); do
    for f in "$home"/.config/autostart/*.desktop; do [[ -f $f ]] && autos+=("$f"); done
  done
  if [[ ${#autos[@]} -eq 0 ]]; then result OK "No unusual autostart programs"; fi
  for f in "${autos[@]}"; do
    result REVIEW "Autostart entry: $f -> $(grep -m1 '^Exec=' "$f")"
  done

  if [[ -d /var/www ]]; then
    info "Looking for web shells (hacker control panels hidden in the website)"
    local -a shells
    mapfile -t shells < <(grep -rlE --include='*.php*' '(eval|assert)[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13|\$_(GET|POST|REQUEST|COOKIE))|(shell_exec|passthru|system|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)' /var/www 2>/dev/null)
    if [[ ${#shells[@]} -eq 0 ]]; then result OK "No obvious web shells in /var/www"; else
      result REVIEW "Possible web shell file(s) in /var/www"
      show_list 10 "${shells[@]}"
      if ask "Delete these files? (check them first if the website is a critical service)" n strict; then
        fix "Deleted ${#shells[@]} web shell file(s)" rm -f -- "${shells[@]}"
      fi
    fi
  fi

  info "Checking system programs for tampering (dpkg --verify). This takes about a minute..."
  why "Attackers replace programs like 'ls' or 'sudo' with versions that hide them or steal passwords."
  local -a modified
  mapfile -t modified < <(dpkg --verify 2>/dev/null | awk 'NF==2 && $1 ~ /^..5/ {print $2}' | grep -E '^/(usr/)?(s?bin|lib|lib64|libexec)/')
  if [[ ${#modified[@]} -eq 0 ]]; then result OK "System programs match their packages"; else
    result REVIEW "${#modified[@]} system file(s) were changed after installation"
    show_list 10 "${modified[@]}"
    local pkgs
    pkgs=$(for f in "${modified[@]}"; do dpkg -S "$f" 2>/dev/null | cut -d: -f1; done | tr ',' '\n' | awk 'NF && !s[$1]++{print $1}' | tr '\n' ' ')
    if [[ -n $pkgs ]] && ask "Reinstall the package(s) to restore the original files? ($pkgs)" y; then
      apt_update_once
      # shellcheck disable=SC2086
      fix "Reinstalled $pkgs" apt-get "${APT_OPTS[@]}" install --reinstall $pkgs
    fi
  fi
}

# ============================================================================
# SECTION: Logging and auditing
# ============================================================================
last_status() { local r=${RESULTS[-1]}; printf '%s' "${r%%|*}"; }

sec_logging() {
  local p rules
  info "System logs (rsyslog)"
  why "Logs like /var/log/auth.log record every login and sudo command - you need them to spot attackers."
  if pkg_installed rsyslog; then result OK "rsyslog is installed"; else ensure_pkg rsyslog "writes /var/log/auth.log and other log files"; fi
  if [[ $HAS_SYSTEMD -eq 1 ]] && pkg_installed rsyslog; then
    if unit_active rsyslog && unit_enabled rsyslog; then result OK "rsyslog is running"
    else fix "Start rsyslog" systemctl enable --now rsyslog; fi
  fi

  info "Security auditing (auditd)"
  why "auditd records security events like changes to the password files or use of sudo."
  ensure_pkg auditd "security event auditing"
  if pkg_installed auditd || [[ $MODE == audit ]]; then
    if [[ $HAS_SYSTEMD -eq 1 ]] && pkg_installed auditd; then
      if unit_active auditd && unit_enabled auditd; then result OK "auditd is running"
      else fix "Start auditd" systemctl enable --now auditd; fi
    fi
    rules="## Added by the CyberPatriot toolkit (final.sh)"
    for p in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/security/opasswd; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k identity"; done
    for p in /etc/sudoers /etc/sudoers.d; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k sudoers"; done
    for p in /etc/ssh/sshd_config /etc/pam.d; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k auth_config"; done
    for p in /etc/crontab /etc/cron.d /var/spool/cron; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k cron"; done
    for p in /etc/hosts /etc/hostname; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k network"; done
    for p in /var/log/lastlog /var/log/faillog /var/log/wtmp /var/log/btmp; do [[ -e $p ]] && rules+=$'\n'"-w $p -p wa -k logins"; done
    for p in sudo su passwd useradd usermod; do
      p=$(command -v "$p" 2>/dev/null) && p=$(readlink -f "$p") && rules+=$'\n'"-w $p -p x -k privileged"
    done
    for p in insmod rmmod modprobe; do
      p=$(command -v "$p" 2>/dev/null) && p=$(readlink -f "$p") && rules+=$'\n'"-w $p -p x -k modules"
    done
    if [[ $(uname -m) == x86_64 || $(uname -m) == aarch64 ]]; then
      rules+=$'\n'"-a always,exit -F arch=b64 -S init_module -S delete_module -k modules"
      rules+=$'\n'"-a always,exit -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time-change"
    fi
    stage_begin /etc/audit/rules.d/50-cyberpatriot.rules
    stage_content <<<"$rules"
    stage_commit "Audit rules: users, sudo, SSH/PAM config, cron, logins, kernel modules"
    if [[ $(last_status) == CHANGED ]] && have augenrules; then
      fix "Load the audit rules" augenrules --load
    fi
  fi

  info "Log file permissions"
  local -a wwlogs
  mapfile -t wwlogs < <(find /var/log -xdev -type f -perm -o+w 2>/dev/null)
  if [[ ${#wwlogs[@]} -eq 0 ]]; then result OK "No log files can be edited by everyone"; else
    result REVIEW "${#wwlogs[@]} log file(s) can be edited by anyone (an attacker could erase their tracks)"
    show_list 10 "${wwlogs[@]}"
    if ask "Remove 'everyone can write' from these logs?" y; then fix "Fixed ${#wwlogs[@]} log file permissions" chmod o-w -- "${wwlogs[@]}"; fi
  fi
}

# ============================================================================
# SECTION: AppArmor
# ============================================================================
sec_apparmor() {
  info "AppArmor (limits what each program is allowed to do)"
  why "If a program like a web server is hacked, AppArmor stops it from touching files it shouldn't."
  pkg_installed apparmor || ensure_pkg apparmor "program confinement"
  if [[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]]; then
    result OK "AppArmor is enabled in the kernel"
  else
    result REVIEW "AppArmor is NOT enabled in the kernel (or this is a container)"
    if [[ -f /etc/default/grub ]] && grep -Eq 'apparmor=0|security=[a-z]+' /etc/default/grub; then
      stage_begin /etc/default/grub
      stage_sed 's/[[:space:]]*(apparmor=0|security=[a-z]+)//g' "remove apparmor=0 / security= from the boot options"
      stage_commit "Boot options in /etc/default/grub"
      if [[ $(last_status) == CHANGED ]]; then fix "Update the boot loader (takes effect after a reboot)" update-grub; fi
    fi
  fi
  if unit_exists apparmor; then
    if unit_enabled apparmor; then result OK "AppArmor service is enabled"
    else fix "Enable the AppArmor service" systemctl enable --now apparmor; fi
  fi
  if have aa-status && aa-status >/dev/null 2>&1; then
    local -a complain
    mapfile -t complain < <(aa-status 2>/dev/null | awk '/profiles are in complain mode/{f=1; next} /profiles are|processes|^[0-9]+ /{f=0} f{gsub(/^[ \t]+/, ""); print}')
    if [[ ${#complain[@]} -eq 0 ]]; then result OK "No AppArmor profiles are in 'complain' (log-only) mode"; fi
    local p
    for p in "${complain[@]}"; do
      result REVIEW "AppArmor profile in complain (log-only) mode: $p"
      if ask "Switch '$p' to enforce mode?" y; then
        have aa-enforce || ensure_pkg apparmor-utils "the aa-enforce command"
        fix "AppArmor profile '$p' set to enforce" aa-enforce "$p"
      fi
    done
  fi
}

# ============================================================================
# SECTION: Login screen and screen lock
# ============================================================================
mask_ctrl_alt_del() {
  local f=/etc/systemd/system/ctrl-alt-del.target
  # A planted unit file of the same name would make "systemctl mask" fail.
  if [[ -e $f || -L $f ]]; then backup "$f"; rm -f "$f"; fi
  if have systemctl && systemctl mask ctrl-alt-del.target; then return 0; fi
  mkdir -p /etc/systemd/system && ln -sf /dev/null "$f"
}

sec_desktop() {
  local f
  info "Login screen: no guest account and no automatic login"
  why "A guest session or auto-login lets someone use the computer without any password."
  if [[ -d /etc/lightdm ]]; then
    # LightDM reads /usr/share/lightdm/lightdm.conf.d, /etc/xdg/lightdm/lightdm.conf.d,
    # /etc/lightdm/lightdm.conf.d and then /etc/lightdm/lightdm.conf; a later value wins.
    # [SeatDefaults] is the old name of [Seat:*] and still works, in any of these files.
    local lightdm_bad='^([[:space:]]*(autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]+|allow-guest[[:space:]]*=[[:space:]]*true|autologin-guest[[:space:]]*=[[:space:]]*true).*)'
    stage_begin /etc/lightdm/lightdm.conf
    stage_sed "s/$lightdm_bad/#\\1   # disabled by final.sh/" "disable autologin/guest in every section (also [SeatDefaults])"
    stage_ini "Seat:*" allow-guest false
    stage_ini "Seat:*" greeter-allow-guest false
    stage_ini "Seat:*" autologin-guest false
    stage_ini "Seat:*" autologin-user ""
    stage_ini "Seat:*" autologin-user-timeout 0
    stage_ini "Seat:*" greeter-show-manual-login true
    stage_ini "Seat:*" greeter-hide-users true
    stage_commit "LightDM login screen (/etc/lightdm/lightdm.conf)"
    for f in /etc/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
      [[ -f $f ]] || continue
      grep -Eq "$lightdm_bad" "$f" || continue
      stage_begin "$f"
      stage_sed "s/$lightdm_bad/#\\1   # disabled by final.sh/" "disable autologin/guest"
      stage_commit "LightDM override file $f"
    done
  fi

  local gdm=""
  if [[ $IS_UBUNTU -eq 1 && -f /etc/gdm3/custom.conf ]]; then gdm=/etc/gdm3/custom.conf
  elif [[ -f /etc/gdm3/daemon.conf ]]; then gdm=/etc/gdm3/daemon.conf
  elif [[ -f /etc/gdm3/custom.conf ]]; then gdm=/etc/gdm3/custom.conf; fi
  if [[ -n $gdm ]]; then
    stage_begin "$gdm"
    stage_ini daemon AutomaticLoginEnable false
    stage_ini daemon TimedLoginEnable false
    stage_ini security DisallowTCP true
    stage_ini xdmcp Enable false
    stage_commit "GDM login screen ($gdm)"
  fi
  # Debian and Ubuntu build GDM's own settings from /etc/gdm3/greeter.dconf-defaults
  # (/usr/share/gdm/generate-config runs each time GDM starts); there is no
  # /etc/dconf/profile/gdm there, so the dconf method further down never applies.
  if [[ -f /etc/gdm3/greeter.dconf-defaults ]]; then
    stage_begin /etc/gdm3/greeter.dconf-defaults
    stage_ini org/gnome/login-screen disable-user-list true
    stage_commit "GDM: don't show the list of users (greeter.dconf-defaults)"
    if [[ $(last_status) == CHANGED ]]; then
      if [[ -x /usr/share/gdm/generate-config ]]; then
        fix "Rebuild GDM's settings (the login screen shows it after the next restart)" /usr/share/gdm/generate-config
      else
        info "The login screen picks this up the next time it starts (after a restart)."
      fi
    fi
  fi
  for f in /etc/sddm.conf /etc/sddm.conf.d/*.conf; do
    [[ -f $f ]] || continue
    grep -Eq '^[[:space:]]*User[[:space:]]*=[[:space:]]*[^[:space:]]+' "$f" || continue
    stage_begin "$f"
    stage_ini Autologin User ""
    stage_commit "SDDM auto-login ($f)"
  done
  if [[ -z $gdm && ! -d /etc/lightdm && ! -f /etc/sddm.conf ]]; then result OK "No graphical login screen found"; fi

  info "Ctrl+Alt+Delete on a text console"
  why "Anyone at the keyboard could restart the computer with Ctrl+Alt+Delete without logging in."
  local cad=""
  [[ -e /lib/systemd/system/ctrl-alt-del.target ]] && cad=/lib/systemd/system/ctrl-alt-del.target
  [[ -e /usr/lib/systemd/system/ctrl-alt-del.target ]] && cad=/usr/lib/systemd/system/ctrl-alt-del.target
  if [[ $(readlink /etc/systemd/system/ctrl-alt-del.target 2>/dev/null) == /dev/null ]]; then
    result OK "Ctrl+Alt+Delete can't restart the computer (ctrl-alt-del.target is masked)"
  elif [[ -n $cad ]]; then
    fix "Ctrl+Alt+Delete can't restart the computer (systemctl mask ctrl-alt-del.target)" mask_ctrl_alt_del
  fi

  info "Automatic screen lock"
  why "An unlocked, unattended screen lets anyone walk up and use your account."
  if ! have dconf && [[ -n $DESKTOP || -d /etc/dconf ]]; then
    ensure_pkg dconf-cli "the dconf command, which sets desktop settings for every user"
  fi
  if ! have dconf; then
    [[ -n $DESKTOP && $MODE == apply ]] && result REVIEW "dconf is not available - set the screen lock and USB automount by hand in the desktop settings"
    return
  fi
  local mark=${#RESULTS[@]}
  stage_begin /etc/dconf/profile/user
  if [[ ! -s $STAGE_TMP ]]; then
    printf 'user-db:user\nsystem-db:local\n' >"$STAGE_TMP"; STAGE_CHANGES+=("create the dconf user profile")
  elif ! grep -q '^system-db:local' "$STAGE_TMP"; then
    printf 'system-db:local\n' >>"$STAGE_TMP"; STAGE_CHANGES+=("add system-db:local")
  fi
  stage_commit "dconf profile (makes system-wide desktop settings apply)"
  stage_begin /etc/dconf/db/local.d/00-cyberpatriot-screenlock
  stage_content <<'EOF2'
# Added by the CyberPatriot toolkit (final.sh)
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
idle-activation-enabled=true

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/cinnamon/desktop/session]
idle-delay=uint32 300

[org/mate/screensaver]
lock-enabled=true
idle-activation-enabled=true

[org/mate/desktop/session]
idle-delay=5
EOF2
  stage_commit "Screen locks after 5 idle minutes (GNOME, Cinnamon, MATE)"
  stage_begin /etc/dconf/db/local.d/locks/00-cyberpatriot-screenlock
  stage_content <<'EOF2'
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/screensaver/lock-delay
/org/cinnamon/desktop/session/idle-delay
/org/mate/screensaver/lock-enabled
/org/mate/desktop/session/idle-delay
EOF2
  stage_commit "Users can't turn the screen lock off"

  info "USB drives and CDs: don't mount, open or run them automatically"
  why "A planted USB stick or CD can start a program the moment it is plugged in."
  local mh_keys="" sec
  for sec in org/gnome/desktop/media-handling org/cinnamon/desktop/media-handling org/mate/desktop/media-handling; do
    mh_keys+="[$sec]"$'\n'"automount=false"$'\n'"automount-open=false"$'\n'"autorun-never=true"$'\n\n'
  done
  stage_begin /etc/dconf/db/local.d/00-cyberpatriot-media
  printf '# Added by the CyberPatriot toolkit (final.sh)\n%s' "${mh_keys%$'\n'}" | stage_content
  stage_commit "No automatic mounting/opening/autorun of removable media (GNOME, Cinnamon, MATE)"
  stage_begin /etc/dconf/db/local.d/locks/00-cyberpatriot-media
  for sec in org/gnome/desktop/media-handling org/cinnamon/desktop/media-handling org/mate/desktop/media-handling; do
    printf '/%s/automount\n/%s/automount-open\n/%s/autorun-never\n' "$sec" "$sec" "$sec"
  done | stage_content
  stage_commit "Users can't turn automatic mounting back on"

  # dconf reads the keyfiles in name order and the LAST one wins, so another file
  # in local.d (e.g. a planted 99-something) would override the settings above.
  local kf
  for kf in /etc/dconf/db/local.d/*; do
    [[ -f $kf && $kf != */00-cyberpatriot-* ]] || continue
    grep -Eq '^[[:space:]]*(lock-enabled|lock-delay|idle-activation-enabled|idle-delay|automount|automount-open|autorun-never)[[:space:]]*=' "$kf" || continue
    stage_begin "$kf"
    local out; out=$(mktemp)
    awk '
      /^[ \t]*\[/ { s=$0; gsub(/[][ \t]/, "", s)
                    ours = (s ~ /^org\/(gnome|cinnamon)\/desktop\/(screensaver|session|media-handling)$/ || s ~ /^org\/mate\/(screensaver|desktop\/session|desktop\/media-handling)$/) }
      ours && /^[ \t]*(lock-enabled|lock-delay|idle-activation-enabled|idle-delay|automount|automount-open|autorun-never)[ \t]*=/ { print "# " $0 "   # overridden by final.sh"; next }
      { print }' "$STAGE_TMP" >"$out" && cat "$out" >"$STAGE_TMP"; rm -f "$out"
    STAGE_CHANGES+=("comment out screen-lock/automount keys that would override final.sh")
    stage_commit "dconf file $kf"
  done

  if [[ -f /etc/dconf/profile/gdm ]]; then
    stage_begin /etc/dconf/db/gdm.d/00-cyberpatriot-login-screen
    printf '[org/gnome/login-screen]\ndisable-user-list=true\n' | stage_content
    stage_commit "GDM: don't show the list of users"
  fi
  local r changed=0
  for r in "${RESULTS[@]:mark}"; do [[ ${r%%|*} == CHANGED ]] && changed=1; done
  # Also when an earlier run wrote the files but the database was never rebuilt.
  [[ ! -f /etc/dconf/db/local ]] || find /etc/dconf/db/local.d -newer /etc/dconf/db/local 2>/dev/null | grep -q . && changed=1
  [[ $changed -eq 1 ]] && fix "Apply the desktop settings (dconf update)" dconf update
  [[ $DESKTOP == xfce ]] && result REVIEW "Xfce doesn't use dconf: set Settings > Xfce Screensaver > Lock Screen by hand"
}

# ============================================================================
# SECTION: Critical service hardening (only services the README lists)
# ============================================================================
changed_since() { local r; for r in "${RESULTS[@]:$1}"; do [[ ${r%%|*} == CHANGED ]] && return 0; done; return 1; }

# restart_or_rollback UNIT FILE...   restart; if it won't come back, restore the files
restart_or_rollback() {
  local unit=$1; shift
  [[ $MODE == apply && $HAS_SYSTEMD -eq 1 ]] || return 0
  if run systemctl restart "$unit" && sleep 2 && unit_active "$unit"; then
    result CHANGED "Restarted $unit with the new settings"; return 0
  fi
  local f; for f in "$@"; do restore "$f"; done
  run systemctl restart "$unit"
  result FAILED "$unit would not start with the new settings - changes rolled back (see log)"
}

reload_unit() { [[ $MODE == apply && $HAS_SYSTEMD -eq 1 ]] && unit_active "$1" && fix "Reloaded $1" systemctl reload-or-restart "$1"; }

harden_apache() {
  local mark=${#RESULTS[@]} f real
  info "Apache web server (critical: hardening it, not removing it)"
  why "Hide the version number, stop directory listings and TRACE requests, and add browser security headers."
  stage_begin /etc/apache2/conf-available/security.conf
  stage_set "servertokens[ \t]" "ServerTokens Prod"
  stage_set "serversignature[ \t]" "ServerSignature Off"
  stage_set "traceenable[ \t]" "TraceEnable Off"
  stage_commit "Apache: hide version, disable TRACE" apache2ctl configtest
  [[ -e /etc/apache2/conf-enabled/security.conf ]] || fix "Enable Apache security.conf" a2enconf -q security
  for f in /etc/apache2/apache2.conf /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/*; do
    [[ -f $f ]] || continue
    real=$(readlink -f "$f")
    grep -Eiq '^[[:space:]]*Options[[:space:]].*[[:space:]]\+?Indexes([[:space:]]|$)' "$real" || continue
    stage_begin "$real"
    stage_sed '/^[[:space:]]*Options[[:space:]]/I s/([[:space:]])\+?Indexes([[:space:]]|$)/\1\2/Ig' "remove Indexes"
    stage_sed '/^[[:space:]]*Options[[:space:]]*$/I s/Options.*/Options None/I' "empty Options -> None"
    stage_commit "Apache: no directory listings in $(basename "$real")" apache2ctl configtest
  done
  if [[ -e /etc/apache2/mods-enabled/autoindex.load ]]; then
    if fix "Apache: disable the autoindex module (folder listings)" a2dismod -q -f autoindex && [[ $MODE == apply ]] && ! run apache2ctl configtest; then
      run a2enmod -q autoindex; result FAILED "Apache config needs autoindex - re-enabled it"
    fi
  else result OK "Apache autoindex module is off"; fi
  [[ -e /etc/apache2/mods-enabled/userdir.load ]] && fix "Apache: disable user home-page folders (userdir)" a2dismod -q -f userdir
  [[ -e /etc/apache2/mods-enabled/headers.load ]] || fix "Apache: enable the headers module" a2enmod -q headers
  stage_begin /etc/apache2/conf-available/security-headers.conf
  stage_content <<'EOF'
# Added by the CyberPatriot toolkit (final.sh)
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>
EOF
  stage_commit "Apache: browser security headers"
  [[ -e /etc/apache2/conf-enabled/security-headers.conf ]] || fix "Enable security-headers.conf" a2enconf -q security-headers
  if grep -Eq '^[[:space:]]*export[[:space:]]+APACHE_RUN_USER=root' /etc/apache2/envvars 2>/dev/null; then
    result REVIEW "Apache is set to run as root!"
    stage_begin /etc/apache2/envvars
    stage_sed 's/^([[:space:]]*export[[:space:]]+APACHE_RUN_USER=)root/\1www-data/' "APACHE_RUN_USER=www-data"
    stage_sed 's/^([[:space:]]*export[[:space:]]+APACHE_RUN_GROUP=)root/\1www-data/' "APACHE_RUN_GROUP=www-data"
    stage_commit "Apache runs as www-data, not root"
  fi
  if [[ $MODE == apply ]] && changed_since "$mark"; then
    if run apache2ctl configtest; then reload_unit apache2; else result FAILED "Apache config test failed - check: sudo apache2ctl configtest"; fi
  fi
  local -a wwweb
  mapfile -t wwweb < <(find /var/www -xdev \( -user www-data -o -perm -o+w \) -type f 2>/dev/null | head -50)
  if [[ ${#wwweb[@]} -gt 0 ]]; then
    result REVIEW "Website files the web server (or anyone) can modify - a hacked site could rewrite itself"
    show_list 10 "${wwweb[@]}"
  fi
}

harden_nginx() {
  local mark=${#RESULTS[@]} f real
  info "Nginx web server (critical: hardening it, not removing it)"
  why "Hide the version number and turn off folder listings."
  stage_begin /etc/nginx/nginx.conf
  if grep -Eq '^[[:space:]]*#?[[:space:]]*server_tokens' "$STAGE_TMP"; then
    stage_set "server_tokens[ \t]" "	server_tokens off;"
  else
    stage_sed '0,/^[[:space:]]*http[[:space:]]*\{/s//&\n\tserver_tokens off;/' "server_tokens off"
  fi
  stage_commit "Nginx: hide version number" nginx -t
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [[ -f $f ]] || continue
    real=$(readlink -f "$f")
    grep -Eq '^[^#]*autoindex[[:space:]]+on' "$real" || continue
    stage_begin "$real"
    stage_sed 's/autoindex[[:space:]]+on/autoindex off/g' "autoindex off"
    stage_commit "Nginx: no folder listings in $(basename "$real")" nginx -t
  done
  changed_since "$mark" && reload_unit nginx
}

harden_php() {
  local ini mark=${#RESULTS[@]} kv key cur merged
  info "PHP (used by the website)"
  why "Hide the PHP version, don't show errors to visitors, and block functions that let a hacked page run system commands."
  for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
    [[ -f $ini ]] || continue
    stage_begin "$ini"
    for kv in "expose_php = Off" "display_errors = Off" "display_startup_errors = Off" "log_errors = On" \
              "allow_url_fopen = Off" "allow_url_include = Off" "session.cookie_httponly = 1" \
              "session.use_strict_mode = 1" "session.use_only_cookies = 1"; do
      key=${kv%% *}
      stage_set "${key//./\\.}[ \t]*=" "$kv" "" ";"
    done
    cur=$(awk -F= '/^[ \t]*disable_functions[ \t]*=/{print $2}' "$ini" | tr -d ' ')
    merged=$(printf '%s,%s' "$cur" "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,show_source" | tr ',' '\n' | awk 'NF && !s[$0]++' | paste -sd,)
    stage_set "disable_functions[ \t]*=" "disable_functions = $merged" "" ";"
    stage_commit "PHP settings in $ini"
  done
  if changed_since "$mark"; then
    reload_unit apache2
    local u
    for u in $(systemctl list-units --type=service --no-legend --plain 2>/dev/null | awk '/php.*fpm/{print $1}'); do reload_unit "$u"; done
  fi
}

harden_mysql() {
  local cnf="" f unit=""
  info "MySQL / MariaDB database (critical: hardening it, not removing it)"
  why "Remove anonymous and remote root logins, the test database, and the ability to read server files."
  for f in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/my.cnf; do
    [[ -f $f ]] && { cnf=$f; break; }
  done
  unit_exists mariadb && unit=mariadb
  [[ -z $unit ]] && unit_exists mysql && unit=mysql
  if [[ -n $cnf ]]; then
    stage_begin "$cnf"
    stage_ini mysqld local_infile 0
    local bind
    bind=$(awk -F= '/^[ \t]*bind-address/{gsub(/[ \t]/, "", $2); print $2}' "$cnf" | tail -1)
    if [[ $bind == 0.0.0.0 || $bind == '*' || $bind == '::' ]]; then
      result REVIEW "The database accepts connections from the network (bind-address=$bind)"
      if ask "Only accept connections from this computer (127.0.0.1)? Say NO if the README says other computers use it" y strict; then
        stage_ini mysqld bind-address 127.0.0.1
      fi
    fi
    stage_commit "Database server settings ($cnf)"
    [[ $(last_status) == CHANGED && -n $unit ]] && restart_or_rollback "$unit" "$cnf"
  fi
  if ! have mysql; then return; fi
  if ! mysql -NBe 'SELECT 1' >/dev/null 2>&1; then
    result REVIEW "Could not log into the database as root automatically - check its users by hand: sudo mysql -u root -p"
    return
  fi
  local a
  while read -r a; do
    [[ -z $a ]] && continue
    result REVIEW "Anonymous database account: $a"
    if ask "Delete anonymous account $a?" y; then fix "Deleted database account $a" mysql -e "DROP USER $a"; fi
  done < <(mysql -NBe "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user=''" 2>/dev/null)
  while read -r a; do
    [[ -z $a ]] && continue
    result REVIEW "Database root can log in from the network: $a"
    if ask "Delete $a (root will still work from this computer)?" y; then fix "Deleted database account $a" mysql -e "DROP USER $a"; fi
  done < <(mysql -NBe "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user='root' AND host NOT IN ('localhost','127.0.0.1','::1')" 2>/dev/null)
  if [[ -n $(mysql -NBe "SHOW DATABASES LIKE 'test'" 2>/dev/null) ]]; then
    result REVIEW "The sample 'test' database exists (anyone can usually write to it)"
    if ask "Delete the 'test' database?" y; then fix "Deleted the test database" mysql -e "DROP DATABASE test"; fi
  fi
  local -a nopw users
  mapfile -t nopw < <(mysql -NBe "SELECT CONCAT(user,'@',host) FROM mysql.user WHERE (authentication_string='' OR authentication_string IS NULL) AND plugin NOT IN ('auth_socket','unix_socket') AND user<>''" 2>/dev/null)
  for a in "${nopw[@]}"; do result REVIEW "Database account with NO password: $a (set one: ALTER USER ... IDENTIFIED BY '...')"; done
  mapfile -t users < <(mysql -NBe "SELECT CONCAT(user,'@',host) FROM mysql.user" 2>/dev/null)
  result REVIEW "Database accounts (compare with the README): ${users[*]}"
  [[ $MODE == apply ]] && run mysql -e "FLUSH PRIVILEGES"
}

harden_vsftpd() {
  local c=/etc/vsftpd.conf kv
  info "vsftpd FTP server (critical: hardening it, not removing it)"
  why "No anonymous logins, users are locked into their home folders, and transfers are logged."
  stage_begin "$c"
  for kv in anonymous_enable=NO anon_upload_enable=NO anon_mkdir_write_enable=NO anon_other_write_enable=NO \
            chroot_local_user=YES allow_writeable_chroot=YES xferlog_enable=YES hide_ids=YES; do
    stage_set "${kv%%=*}[ \t]*=" "$kv"
  done
  local cert key
  cert=$(awk -F= '/^[ \t]*rsa_cert_file/{print $2}' "$c"); key=$(awk -F= '/^[ \t]*rsa_private_key_file/{print $2}' "$c")
  if ! grep -Eq '^[[:space:]]*ssl_enable[[:space:]]*=[[:space:]]*YES' "$c" && [[ -f $cert && -f ${key:-$cert} ]]; then
    result REVIEW "FTP traffic (including passwords) is not encrypted (ssl_enable=NO)"
    if ask "Turn on FTPS encryption? Users then need an FTP client that supports TLS" n strict; then stage_set "ssl_enable[ \t]*=" "ssl_enable=YES"; fi
  fi
  stage_commit "vsftpd settings"
  [[ $(last_status) == CHANGED ]] && restart_or_rollback vsftpd "$c"
}

harden_proftpd() {
  local c=/etc/proftpd/proftpd.conf
  info "ProFTPD FTP server (critical: hardening it, not removing it)"
  stage_begin "$c"
  stage_set "serverident[ \t]" 'ServerIdent on "FTP server ready"'
  stage_set "rootlogin[ \t]" "RootLogin off"
  stage_set "defaultroot[ \t]" "DefaultRoot ~"
  if grep -Eiq '^[[:space:]]*<Anonymous' "$c"; then
    result REVIEW "ProFTPD allows anonymous logins (<Anonymous> block)"
    if ask "Disable the anonymous FTP block?" y; then
      stage_sed '/^[[:space:]]*<Anonymous/I,/^[[:space:]]*<\/Anonymous>/I s/^/# /' "comment out <Anonymous> block"
    fi
  fi
  stage_commit "ProFTPD settings" proftpd -t
  [[ $(last_status) == CHANGED ]] && reload_unit proftpd
}

harden_pureftpd() {
  local mark=${#RESULTS[@]}
  info "Pure-FTPd FTP server (critical: hardening it, not removing it)"
  stage_begin /etc/pure-ftpd/conf/NoAnonymous; printf 'yes\n' | stage_content; stage_commit "Pure-FTPd: no anonymous logins"
  stage_begin /etc/pure-ftpd/conf/ChrootEveryone; printf 'yes\n' | stage_content; stage_commit "Pure-FTPd: lock users in their home folders"
  changed_since "$mark" && restart_or_rollback pure-ftpd /etc/pure-ftpd/conf/NoAnonymous /etc/pure-ftpd/conf/ChrootEveryone
}

harden_samba() {
  local IFS=$' \n\t'
  local c=/etc/samba/smb.conf u
  info "Samba file sharing (critical: hardening it, not removing it)"
  why "No guest access, no anonymous listing of users and shares, and no old insecure SMB1 protocol."
  stage_begin "$c"
  stage_ini global "restrict anonymous" 2
  stage_ini global "map to guest" never
  stage_ini global "usershare allow guests" no
  stage_ini global "server min protocol" SMB2
  stage_sed 's/^([[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*)yes/\1no/I' "shares: no guest access"
  stage_commit "Samba settings" testparm -s
  [[ $(last_status) == CHANGED ]] && reload_unit smbd
  if have pdbedit; then
    while read -r u; do
      [[ -z $u ]] && continue
      in_list "$u" $AUTHORIZED_ADMINS $AUTHORIZED_USER_LIST && continue
      result REVIEW "Samba user '$u' is not an authorized user"
      if [[ $README_USERS_GIVEN -eq 1 ]] && ask "Remove '$u' from Samba?" y; then fix "Removed Samba user $u" smbpasswd -x "$u"; fi
    done < <(pdbedit -L 2>/dev/null | cut -d: -f1)
  fi
  local shares; shares=$(testparm -s 2>/dev/null | grep -E '^\[' | tr -d '[]' | tr '\n' ' ')
  [[ -n $shares ]] && result REVIEW "Samba shares: $shares- make sure each one is needed and has the right permissions"
}

harden_bind() {
  local f=/etc/bind/named.conf.options
  info "BIND DNS server (critical: hardening it, not removing it)"
  why "Hide the version number and don't hand out the whole zone (list of all computers) to anyone who asks."
  [[ -f $f ]] || { result REVIEW "$f not found"; return; }
  stage_begin "$f"
  stage_set "version[ \t]" '	version "none";' "^};" "#/"
  stage_set "allow-transfer[ \t]" '	allow-transfer { none; };' "^};" "#/"
  stage_commit "BIND: hide version, block zone transfers" named-checkconf
  [[ $(last_status) == CHANGED ]] && { reload_unit named || reload_unit bind9; }
  if grep -Rqs 'allow-transfer[[:space:]]*{[[:space:]]*any' /etc/bind/; then
    result REVIEW "A zone allows transfers to ANY computer (allow-transfer { any; }) - check /etc/bind/named.conf.local"
  fi
}

harden_postfix() {
  local kv k v cur mark=${#RESULTS[@]}
  info "Postfix mail server (critical: hardening it, not removing it)"
  for kv in "disable_vrfy_command=yes" "smtpd_helo_required=yes" 'smtpd_banner=$myhostname ESMTP'; do
    k=${kv%%=*}; v=${kv#*=}
    cur=$(postconf -h "$k" 2>/dev/null)
    if [[ $cur == "$v" ]]; then result OK "Postfix $k = $v"; else fix "Postfix: $k = $v (was '$cur')" postconf -e "$k=$v"; fi
  done
  if postconf -h mynetworks 2>/dev/null | grep -q '0\.0\.0\.0/0'; then
    result REVIEW "Postfix mynetworks includes 0.0.0.0/0 - it is an OPEN RELAY (anyone can send spam through it)"
  fi
  changed_since "$mark" && reload_unit postfix
}

sec_apps() {
  local did=0
  if is_critical apache apache2 httpd web webserver http https && pkg_installed apache2; then harden_apache; did=1; fi
  if is_critical nginx web webserver http https && [[ -f /etc/nginx/nginx.conf ]]; then harden_nginx; did=1; fi
  if compgen -G "/etc/php/*/*/php.ini" >/dev/null && is_critical php apache apache2 nginx web webserver http https; then harden_php; did=1; fi
  if is_critical mysql mariadb database sql db && { pkg_installed mysql-server || pkg_installed mariadb-server || have mysqld || have mariadbd; }; then harden_mysql; did=1; fi
  if is_critical ftp vsftpd && pkg_installed vsftpd; then harden_vsftpd; did=1; fi
  if is_critical ftp proftpd && [[ -f /etc/proftpd/proftpd.conf ]]; then harden_proftpd; did=1; fi
  if is_critical ftp pure-ftpd pureftpd && [[ -d /etc/pure-ftpd/conf ]]; then harden_pureftpd; did=1; fi
  if is_critical samba smb smbd cifs fileshare && pkg_installed samba; then harden_samba; did=1; fi
  if is_critical dns bind bind9 named && pkg_installed bind9; then harden_bind; did=1; fi
  if is_critical mail smtp postfix && pkg_installed postfix; then harden_postfix; did=1; fi
  [[ $did -eq 0 ]] && result SKIPPED "No critical web, database, FTP, Samba, DNS or mail service is listed (or installed)"
}

# ============================================================================
# Additional APT source and automatic-update checks from final.sh
# ============================================================================
sec_updates_extras() {
  local IFS=$' \n\t'
  local f line uri
  info "APT software sources and package trust"
  why "A fake or unsigned source can supply malicious packages; security repositories must remain configured."
  local official='^(cdrom:|https?://([a-z0-9-]+\.)*(archive\.ubuntu\.com|security\.ubuntu\.com|ports\.ubuntu\.com|deb\.debian\.org|security\.debian\.org|debian\.org|packages\.linuxmint\.com|linuxmint\.com|archive\.canonical\.com|esm\.ubuntu\.com)(/|$)|https?://mirrors?\.)'
  local -a srcfiles=() unofficial=() insecure=()
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [[ -f $f ]] && srcfiles+=("$f")
  done
  local has_security=0
  for f in "${srcfiles[@]}"; do
    while IFS= read -r line; do
      [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
      [[ $line =~ (-security|security\.debian\.org|security\.ubuntu\.com|debian-security) ]] && has_security=1
      [[ $line =~ (trusted=yes|allow-insecure=yes|Trusted:[[:space:]]*yes) ]] && insecure+=("$f: $line")
      for uri in $(grep -oE '(https?|ftp|cdrom)://[^ ]+|cdrom:\[[^]]*\]/' <<<"$line"); do
        [[ $uri =~ $official ]] || unofficial+=("$f: $uri")
      done
    done <"$f"
  done
  if ((${#unofficial[@]} == 0)); then result OK "No unofficial APT sources detected"; else
    result REVIEW "Unofficial APT source(s) - verify each against the README"
    show_list 10 "${unofficial[@]}"
  fi
  if ((${#insecure[@]} > 0)); then
    result REVIEW "APT source(s) disable package signature checking"
    show_list 10 "${insecure[@]}"
  fi
  if [[ $has_security -eq 1 ]]; then result OK "An APT security source is configured"; else
    result REVIEW "No APT security source was detected; verify the Debian security repository in the README"
  fi
  local -a aptconf
  mapfile -t aptconf < <(grep -RHiE '^[^/#]*(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories)[[:space:]]+"?(true|1)' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null || true)
  for line in "${aptconf[@]}"; do
    f=${line%%:*}
    result REVIEW "APT permits unsigned packages: $line"
    if confirm "Disable this unsigned-package setting in $f?"; then
      stage_begin "$f"
      stage_sed 's/^([^/#]*(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories).*)$/\/\/ \1   \/\/ disabled by final.sh/I' "disable unsigned package setting"
      stage_commit "APT trust setting in $f"
    fi
  done
  local held
  held=$(apt-mark showhold 2>/dev/null | tr '\n' ' ')
  if [[ -z ${held// /} ]]; then result OK "No packages are held back from updates"; else
    result REVIEW "Packages held back from updating: $held"
    if confirm "Release these package holds?"; then
      # shellcheck disable=SC2086
      fix "Released package holds: $held" apt-mark unhold $held
    fi
  fi

  info "Automatic security updates"
  if ! has_package unattended-upgrades; then
    if confirm "Install unattended-upgrades for automatic security updates?"; then
      apt_update_once
      fix "Installed unattended-upgrades" apt-get "${APT_OPTS[@]}" install unattended-upgrades
    fi
  fi
  stage_begin /etc/apt/apt.conf.d/20auto-upgrades
  stage_set "apt::periodic::update-package-lists[ \\t]" 'APT::Periodic::Update-Package-Lists "1";' "" "/"
  stage_set "apt::periodic::unattended-upgrade[ \\t]" 'APT::Periodic::Unattended-Upgrade "1";' "" "/"
  stage_set "apt::periodic::download-upgradeable-packages[ \\t]" 'APT::Periodic::Download-Upgradeable-Packages "1";' "" "/"
  stage_set "apt::periodic::autocleaninterval[ \\t]" 'APT::Periodic::AutocleanInterval "7";' "" "/"
  stage_commit "Enable unattended updates and weekly APT cleanup"
  if [[ -f /etc/apt/apt.conf.d/10periodic ]]; then
    stage_begin /etc/apt/apt.conf.d/10periodic
    stage_set "apt::periodic::update-package-lists[ \\t]" 'APT::Periodic::Update-Package-Lists "1";' "" "/"
    stage_set "apt::periodic::download-upgradeable-packages[ \\t]" 'APT::Periodic::Download-Upgradeable-Packages "1";' "" "/"
    stage_commit "Daily update check (10periodic)"
  fi

  if [[ -f /etc/apt/apt.conf.d/50unattended-upgrades ]] && grep -Eq '^[[:space:]]*Unattended-Upgrade::Automatic-Reboot[[:space:]]+"true"' /etc/apt/apt.conf.d/50unattended-upgrades; then
    if confirm "Disable automatic reboot after unattended upgrades?"; then
      stage_begin /etc/apt/apt.conf.d/50unattended-upgrades
      stage_set "unattended-upgrade::automatic-reboot[ \\t]" 'Unattended-Upgrade::Automatic-Reboot "false";' "" "/"
      stage_commit "Prevent unattended-upgrades from rebooting automatically"
    fi
  fi
  if [[ $IS_MINT -eq 1 ]] && have mintupdate-automation; then
    if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null; then
      result OK "Linux Mint automatic updates are enabled"
    elif confirm "Enable Linux Mint automatic update automation?"; then
      fix "Enabled Mint automatic updates" mintupdate-automation upgrade enable
    fi
  fi

  if have snap && snap list 2>/dev/null | grep -q .; then
    if confirm "Refresh installed Snap packages now?"; then
      fix "Refreshed Snap packages" snap refresh
    fi
  fi
  local available
  available=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '/^Inst /{n++} END{print n+0}') || available=0
  if [[ $available -gt 0 ]]; then
    result REVIEW "APT simulation reports $available package update(s) available (the base Updates step asks before installing them)"
  else
    result OK "APT simulation reports no pending package upgrades"
  fi
  [[ -f /var/run/reboot-required ]] && result REVIEW "Some updates require a reboot; reboot once after saving work and completing forensics."
}

# ============================================================================
# SECTION: Web browser (Firefox)
# ============================================================================
# Settings an image maker switches OFF to plant a problem. Firefox's own defaults
# are the safe value, so the fix is to disable the line that turns them off.
FIREFOX_BAD_PREFS=(
  "dom.disable_open_during_load"            # Block pop-up windows
  "xpinstall.whitelist.required"            # Warn when websites try to install add-ons
  "xpinstall.signatures.required"           # Only signed add-ons
  "extensions.blocklist.enabled"            # Mozilla's list of known-bad add-ons
  "browser.safebrowsing.malware.enabled"    # Block dangerous and deceptive content
  "browser.safebrowsing.phishing.enabled"
  "browser.safebrowsing.downloads.enabled"  # Block dangerous downloads
)

sec_browser() {
  local home f pdir owner key re="" hits running
  info "Firefox security settings (pop-ups, add-on installs, dangerous sites)"
  why "Images often switch Firefox's protections off in the settings files. Each one switched back on is often worth points."
  for key in "${FIREFOX_BAD_PREFS[@]}"; do re+="|${key//./\\.}"; done
  re="^[[:space:]]*(user_pref|pref|lockPref|defaultPref|sticky_pref)\\([[:space:]]*[\"'](${re#|})[\"'][[:space:]]*,[[:space:]]*false[[:space:]]*\\)"
  local -a files=() found=()
  # Each user's profiles (deb/ESR Firefox and the Ubuntu snap): prefs.js holds the
  # settings, user.js re-applies its values every time Firefox starts.
  for home in /root $(human_homes); do
    for pdir in "$home"/.mozilla/firefox/*/ "$home"/snap/firefox/common/.mozilla/firefox/*/; do
      [[ -d $pdir ]] || continue
      found+=("$pdir")
      for f in "$pdir"prefs.js "$pdir"user.js; do [[ -f $f ]] && files+=("$f"); done
    done
  done
  # System-wide preference files that are read by every profile.
  for f in /etc/firefox/syspref.js /etc/firefox/pref/*.js /etc/firefox-esr/*.js /usr/lib/firefox*/defaults/pref/*.js \
           /usr/lib/firefox*/browser/defaults/preferences/*.js /usr/lib/firefox*/*.cfg; do
    [[ -f $f ]] && files+=("$f")
  done
  if [[ ${#found[@]} -eq 0 ]]; then
    result OK "No Firefox profiles found (Firefox was never opened, or isn't installed)"
  fi
  local bad=0
  for f in "${files[@]}"; do
    mapfile -t hits < <(grep -E "$re" "$f")
    [[ ${#hits[@]} -eq 0 ]] && continue
    bad=1
    result REVIEW "$f switches off Firefox protection(s)"
    show_list 7 "${hits[@]}"
    if [[ $(basename "$f") == prefs.js ]]; then
      owner=$(stat -c %U "$f")
      running=$(pgrep -u "$owner" -x 'firefox|firefox-bin|firefox-esr' 2>/dev/null | head -1)
      if [[ -n $running ]]; then
        result REVIEW "Firefox is open for $owner: it would write the old settings back when it closes. Close it, then rerun final.sh and review Firefox settings again"
        continue
      fi
    fi
    if ask "Switch these Firefox protections back on (disable the lines in $f)?" y; then
      stage_begin "$f"
      stage_sed "s/($re.*)$/\/\/ \1   \/\/ disabled by final.sh/" "turn Firefox protections back on"
      stage_commit "Firefox protections in $f"
    fi
  done
  [[ $bad -eq 0 && ${#found[@]} -gt 0 ]] && result OK "No Firefox settings files switch off pop-up blocking, add-on warnings or dangerous-site blocking"
  local -a pol=()
  for f in /etc/firefox/policies/policies.json /etc/firefox-esr/policies/policies.json /usr/lib/firefox*/distribution/policies.json; do
    [[ -f $f ]] && pol+=("$f")
  done
  if [[ ${#pol[@]} -gt 0 ]]; then
    result REVIEW "Firefox policy file(s) found - open about:policies in Firefox and check nothing there turns protections off"
    show_list 5 "${pol[@]}"
  fi
  [[ ${#found[@]} -gt 0 ]] && result REVIEW "Also check by hand in each user's Firefox: HTTPS-Only Mode, saved passwords, and unknown extensions"
}

main() {
  require_root
  say "Starting CyberPatriot Debian 12 hardening helper - Version 2 (final.sh)."
  say "Log: $LOG"
  say "Backups: $BACKUP_DIR"
  detect_os
  say "Detected system: $OS_NAME; desktop: ${DESKTOP:-none}; display manager: ${DISPLAY_MANAGER:-none}"
  if [[ $IS_MINT -eq 0 && $IS_DEBIAN -eq 0 && $IS_UBUNTU -eq 0 ]]; then
    warn "This script targets Debian, Linux Mint and Ubuntu. '$OS_NAME' may not use the expected package or configuration paths."
    if ! confirm "Continue on this unrecognized distribution?"; then
      say "Cancelled on an unsupported distribution."
      exit 1
    fi
  fi

  warn "README reminders:"
  warn "1) Read all desktop forensics questions before changing the image."
  warn "2) Do not stop/disable the CCS Client."
  warn "3) Do not change timezone/date/time."
  warn "4) Keep LightDM and Chromium."
  warn "5) Keep SSH enabled; authorized users must be able to log in remotely."
  warn "6) Do not change the primary auto-login user's password."

  if ! confirm "Continue with the hardening steps?"; then
    say "Cancelled without making changes."
    exit 0
  fi

  review_accounts
  if confirm "Run the expanded account and group security review?"; then
    run_hardening_section sec_users
  fi

  prompt_critical_services

  if confirm "Apply password policy settings (minimum age 7 days and minimum length 12)?"; then
    set_login_defs_min_age
    configure_pwquality
  fi
  if confirm "Apply the additional password-aging, complexity and password-history settings?"; then
    run_hardening_section sec_password_extras
  fi

  if confirm "Remove nullok from PAM common-auth?"; then remove_nullok; fi
  configure_faillock
  if confirm "Set faillock to lock after 5 failed attempts for 15 minutes?"; then
    run_hardening_section sec_lockout_extras
  fi
  if confirm "Apply IPv4 sysctl hardening (SYN cookies on; forwarding off only if the README does not require it)?"; then configure_sysctl; fi
  configure_ufw

  if confirm "Correct /etc/shadow permissions to 640?"; then fix_shadow_permissions; fi
  if confirm "Disable SSH root login while keeping SSH running?"; then configure_ssh_root_login; fi
  if confirm "Apply additional SSH server hardening while keeping SSH enabled?"; then
    run_hardening_section sec_ssh
  fi
  if confirm "Enable daily APT package-list refresh?"; then enable_daily_update_checks; fi

  disable_unneeded_services
  purge_prohibited_packages
  review_mp3_files
  review_crontabs
  if confirm "Check APT sources, package trust and automatic security updates?"; then
    run_hardening_section sec_updates_extras
  fi
  update_packages

  if confirm "Review and harden additional installed network services?"; then
    run_hardening_section sec_services
  fi
  if confirm "Search for additional prohibited packages and manually copied tools?"; then
    run_hardening_section sec_software
  fi
  if confirm "Search for additional media, torrents, packet captures and password-list files?"; then
    run_hardening_section sec_files
  fi
  if confirm "Apply additional kernel, network and core-dump protections?"; then
    run_hardening_section sec_kernel
  fi
  if confirm "Audit and correct important system, home-directory and special-file permissions?"; then
    run_hardening_section sec_permissions
  fi
  if confirm "Audit sudoers rules and remove unsafe privilege grants?"; then
    run_hardening_section sec_sudoers
  fi
  if confirm "Run the expanded backdoor and persistence review?"; then
    run_hardening_section sec_backdoors
  fi
  if confirm "Configure system logging and auditd security rules?"; then
    run_hardening_section sec_logging
  fi
  if confirm "Check and enable AppArmor protections?"; then
    run_hardening_section sec_apparmor
  fi
  if confirm "Harden graphical login, automatic login, screen lock and removable-media behavior?"; then
    run_hardening_section sec_desktop
  fi
  if confirm "Harden application services marked critical in the README?"; then
    run_hardening_section sec_apps
  fi
  if confirm "Review Firefox security preferences and policies?"; then
    run_hardening_section sec_browser
  fi

  run_read_only_audits

  say "Finished. Review the log and backup directory:"
  say "$LOG"
  say "$BACKUP_DIR"
  warn "Manually verify the CyberPatriot Scoring Report and every README requirement."
}

main "$@"

