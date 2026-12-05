#!/usr/bin/env bash
#
# CyberPatriot Debian 12 hardening helper - Version 2
# Built from the supplied Debian 12 README and the two supplied answer keys.
#
# Run: sudo bash cyberpatriot-debian12.sh
#
# This script is intentionally interactive. It backs up files before editing,
# does not delete user accounts, does not remove arbitrary files, and does not
# stop SSH or the CyberPatriot CCS Client.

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
    cat > "$file" <<'EOF'
# CyberPatriot Debian 12 training baseline
net.ipv4.tcp_syncookies=1
net.ipv4.ip_forward=0
EOF
    chmod 644 "$file"
    sysctl --system
    ok "Enabled TCP SYN cookies and disabled IPv4 forwarding."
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
        apt-get full-upgrade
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


main() {
    require_root
    say "Starting CyberPatriot Debian 12 hardening helper - Version 2."
    say "Log: $LOG"
    say "Backups: $BACKUP_DIR"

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
    if confirm "Apply password policy settings (minimum age 7 days and minimum length 12)?"; then
        set_login_defs_min_age
        configure_pwquality
    fi

    if confirm "Remove nullok from PAM common-auth?"; then remove_nullok; fi
    configure_faillock
    if confirm "Apply IPv4 sysctl hardening (SYN cookies on, forwarding off)?"; then configure_sysctl; fi
    configure_ufw
    if confirm "Correct /etc/shadow permissions to 640?"; then fix_shadow_permissions; fi
    if confirm "Disable SSH root login while keeping SSH running?"; then configure_ssh_root_login; fi
    if confirm "Enable daily APT package-list refresh?"; then enable_daily_update_checks; fi

    disable_unneeded_services
    purge_prohibited_packages
    review_mp3_files
    review_crontabs
    update_packages

    run_read_only_audits

    say "Finished. Review the log and backup directory:"
    say "$LOG"
    say "$BACKUP_DIR"
    warn "Manually verify the CyberPatriot Scoring Report and every README requirement."
}

main "$@"
