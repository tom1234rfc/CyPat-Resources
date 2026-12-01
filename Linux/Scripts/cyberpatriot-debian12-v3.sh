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
  say "Current image accounts (compare against this image's README):"
  awk -F: '$3 >= 1000 && $3 < 60000 {printf "%-20s uid=%-6s home=%s\\n",$1,$3,$6}' /etc/passwd
  warn "Do not delete or lock an account solely because it is absent from a list. Verify the README and required services first."
}

collect_authorized_users() {
  warn "Enter the authorized usernames from the CURRENT image README. This replaces the Debian 12 example allowlist embedded in the original script."
  local csv i
  read -r -p "Authorized usernames (comma-separated; blank means no allowlist comparison): " csv
  AUTHORIZED_USERS=()
  if [[ -n "$csv" ]]; then
    IFS=',' read -r -a AUTHORIZED_USERS <<< "$csv"
    for i in "${!AUTHORIZED_USERS[@]}"; do
      AUTHORIZED_USERS[$i]="$(printf '%s' "${AUTHORIZED_USERS[$i]}" | xargs)"
    done
  fi
  if ((${#AUTHORIZED_USERS[@]})); then
    say "Loaded ${#AUTHORIZED_USERS[@]} authorized usernames for this run."
  else
    warn "No allowlist supplied; account membership will be reported but not classified as unauthorized."
  fi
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
                if ((${#AUTHORIZED_USERS[@]})) && ! is_authorized_user "$found"; then
                    flag_issue "User '$found' is in privileged group '$group' but is not in the current README authorized-user list. Verify before changing."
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
                if ((${#AUTHORIZED_USERS[@]})) && ! is_authorized_user "$user"; then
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
            if ((${#AUTHORIZED_USERS[@]})) && ! is_authorized_user "$user"; then
                flag_issue "Local UID>=1000 account '$user' is not on the current README list. It may still be legitimate; verify."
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



# ----------------------- Version 3 additions / orchestration ------------------

detect_supported_os() {
  if [[ ! -r /etc/os-release ]]; then
    err "Cannot read /etc/os-release."
    return 1
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  local id="${ID,,}" likes="${ID_LIKE,,}"
  if [[ "$id" == "linuxmint" ]]; then
    OS_FAMILY="Linux Mint"
  elif [[ "$id" == "debian" || " $likes " == *" debian "* ]]; then
    OS_FAMILY="Debian-family"
  else
    err "Unsupported OS: ${PRETTY_NAME:-$id}. This script targets Debian and Linux Mint."
    return 1
  fi
  say "Detected: ${PRETTY_NAME:-$OS_FAMILY} (ID=$id, ID_LIKE=${ID_LIKE:-none})"
  confirm "Proceed with system-wide changes on this OS?" || return 2
}

audit_empty_passwords() {
  say "Accounts with an empty password field in /etc/shadow:"
  local matches
  matches="$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null || true)"
  if [[ -n "$matches" ]]; then
    printf '%s\n' "$matches" | tee -a "$LOG"
    warn "An empty field is different from a locked password ('!' or '*'). Verify each account."
    while IFS= read -r user; do
      [[ -n "$user" ]] || continue
      if confirm "Lock password authentication for '$user'?"; then
        passwd -l "$user" && ok "Locked password for $user."
      fi
    done <<< "$matches"
  else
    ok "No empty password fields found."
  fi
}

remove_nullok_all_pam() {
  local files=() f
  while IFS= read -r -d '' f; do
    files+=("$f")
  done < <(find /etc/pam.d -maxdepth 1 -type f -print0)
  local found=()
  for f in "${files[@]}"; do
    if grep -Eq '(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' "$f"; then
      found+=("$f")
    fi
  done
  if ((${#found[@]} == 0)); then
    ok "No nullok/nullok_secure options found in /etc/pam.d."
    return
  fi
  printf 'PAM files containing nullok/nullok_secure:\n'
  printf '  %s\n' "${found[@]}"
  warn "Changing PAM can affect authentication. Confirm the image requirements and keep a recovery console open."
  if confirm "Back up and remove nullok/nullok_secure from all listed PAM files?"; then
    for f in "${found[@]}"; do
      backup_file "$f"
      sed -i -E 's/(^|[[:space:]])nullok(_secure)?([[:space:]]|$)/\1\3/g' "$f"
      ok "Removed nullok option(s) from $f."
    done
  fi
}

audit_sudoers_and_manage_group() {
  say "Sudoers files and NOPASSWD rules (read-only audit):"
  grep -RInE 'NOPASSWD|!authenticate|^[[:space:]]*[^#].*ALL[[:space:]]*=' \
    /etc/sudoers /etc/sudoers.d 2>/dev/null | tee -a "$LOG" || true
  if visudo -c 2>&1 | tee -a "$LOG"; then
    ok "visudo syntax validation passed."
  else
    err "visudo validation failed. Do not edit sudoers until this is repaired."
    return
  fi

  say "Current sudo group members:"
  getent group sudo | tee -a "$LOG" || true
  local admin_csv
  read -r -p "Authorized ADMIN usernames from this image's README (comma-separated; blank skips group changes): " admin_csv
  [[ -n "$admin_csv" ]] || { warn "No authorized-admin list supplied; refusing sudo-group changes."; return; }
  local authorized=() name action target i
  IFS=',' read -r -a authorized <<< "$admin_csv"
  for i in "${!authorized[@]}"; do
    authorized[$i]="$(printf '%s' "${authorized[$i]}" | xargs)"
  done

  read -r -p "Manage sudo group: [a]dd / [r]emove / [s]kip? " action
  case "${action,,}" in
    a|r)
      read -r -p "Username: " target
      if ! id "$target" >/dev/null 2>&1; then
        warn "No such local/resolvable account: $target"
        return
      fi
      local is_auth=1
      for name in "${authorized[@]}"; do
        [[ "$name" == "$target" ]] && is_auth=0
      done
      if [[ "${action,,}" == "a" ]]; then
        if (( is_auth != 0 )); then
          warn "'$target' is not in the authorized-admin list you entered. Refusing to add."
          return
        fi
        if confirm "Add authorized administrator '$target' to sudo group?"; then
          usermod -aG sudo "$target" && ok "Added $target to sudo."
        fi
      else
        if [[ "$target" == "root" || "$target" == "${SUDO_USER:-}" ]]; then
          warn "Refusing to remove root or the invoking sudo user from sudo group."
          return
        fi
        if (( is_auth == 0 )); then
          warn "'$target' is listed as an authorized admin. Removal needs an explicit README-based reason."
        fi
        if confirm "Remove '$target' from sudo group?"; then
          gpasswd -d "$target" sudo && ok "Removed $target from sudo."
        fi
      fi
      ;;
    *) say "Skipped sudo-group changes." ;;
  esac
}

handle_guest_accounts() {
  local guest
  for guest in guest guest-account; do
    if getent passwd "$guest" >/dev/null; then
      warn "Guest account found: $guest"
      if confirm "Lock password/login for '$guest'?"; then
        passwd -l "$guest" || true
        usermod -s /usr/sbin/nologin "$guest" 2>/dev/null || true
        ok "Applied guest-account lock/restriction to $guest."
      fi
      if confirm "Delete guest account '$guest' (home directory will be preserved)?"; then
        userdel "$guest" && ok "Deleted account $guest; home data was not recursively removed."
      fi
    fi
  done

  local f
  for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf; do
    [[ -f "$f" ]] || continue
    if grep -Eqi 'allow-guest[[:space:]]*=[[:space:]]*true' "$f"; then
      warn "Guest login enabled in $f"
      if confirm "Back up and set allow-guest=false in $f?"; then
        backup_file "$f"
        sed -i -E 's/^[[:space:]]*allow-guest[[:space:]]*=.*/allow-guest=false/I' "$f"
        ok "Disabled LightDM guest login in $f."
      fi
    else
      say "No explicit allow-guest=true setting in $f."
    fi
  done
  for f in /etc/mdm/mdm.conf /etc/mdm/mdm.conf.d/*.conf; do
    [[ -f "$f" ]] || continue
    warn "MDM configuration exists: $f. MDM guest-session keys vary by version."
    grep -niE 'guest|allow-guest' "$f" | tee -a "$LOG" || true
    warn "Review MDM's version-specific guest-session setting manually; no unverified key is written."
  done
}

audit_uid_zero() {
  say "All accounts with UID 0:"
  awk -F: '$3 == 0 {printf "user=%s uid=%s home=%s shell=%s\n",$1,$3,$6,$7}' /etc/passwd | tee -a "$LOG"
  warn "Only root normally needs UID 0. Verify any other UID-0 account against the README before changing it."
  while IFS=: read -r user _ uid _ _ _ _; do
    [[ "$uid" == "0" && "$user" != "root" ]] || continue
    if confirm "Lock non-root UID-0 account '$user'?"; then
      passwd -l "$user" && ok "Locked password for UID-0 account $user."
      warn "Password locking does not remove UID 0. Resolve the account's UID through a separate reviewed action."
    fi
  done < /etc/passwd
}

targeted_password_reset() {
  local user p1 p2
  read -r -p "Username whose password should be reset (blank cancels): " user
  [[ -n "$user" ]] || return
  if ! getent passwd "$user" >/dev/null; then
    warn "User '$user' does not exist."
    return
  fi
  if [[ "$user" == "${SUDO_USER:-}" ]] && [[ -n "${SUDO_USER:-}" ]]; then
    warn "This appears to be the invoking administrator. Confirm this reset is intended."
  fi
  read -r -s -p "New password for $user: " p1; printf '\n'
  read -r -s -p "Confirm new password: " p2; printf '\n'
  if [[ -z "$p1" || "$p1" != "$p2" ]]; then
    unset p1 p2
    warn "Password was empty or the entries did not match."
    return
  fi
  if confirm "Apply password reset for '$user'?"; then
    if printf '%s:%s\n' "$user" "$p1" | chpasswd; then
      ok "Password updated for $user. The password was not placed in argv or shell history."
    else
      err "Password update failed for $user."
    fi
  else
    say "Password reset cancelled."
  fi
  unset p1 p2
}

configure_ssh_root_login_v3() {
  command -v sshd >/dev/null 2>&1 || { warn "OpenSSH server not installed; skipped SSH root-login setting."; return; }
  local dir="/etc/ssh/sshd_config.d" file="$dir/00-cyberpatriot-hardening.conf"
  mkdir -p "$dir"
  warn "Disabling SSH root login may affect remote administration. Keep an existing authorized non-root SSH account."
  confirm "Set PermitRootLogin no while leaving SSH enabled?" || return
  backup_file "$file"
  printf '%s\n' 'PermitRootLogin no' > "$file"
  chmod 644 "$file"
  if sshd -t; then
    if systemctl is-active --quiet ssh; then systemctl reload ssh
    elif systemctl is-active --quiet sshd; then systemctl reload sshd
    fi
    ok "PermitRootLogin no validated; SSH was not disabled."
  else
    err "sshd validation failed; restoring prior drop-in."
    if [[ -e "$BACKUP_DIR$file" ]]; then cp -a "$BACKUP_DIR$file" "$file"; else rm -f "$file"; fi
  fi
}

configure_ufw_v3() {
  if ! has_package ufw; then
    if confirm "Install UFW firewall?"; then
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y ufw || return
    else
      return
    fi
  fi
  warn "List every service/port required by the README before enabling the firewall."
  local ssh_port ports port
  read -r -p "SSH port to allow (default 22; type 'none' if SSH is not required): " ssh_port
  ssh_port="${ssh_port:-22}"
  if [[ "$ssh_port" != "none" ]]; then
    if [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] && (( ssh_port >= 1 && ssh_port <= 65535 )); then
      ufw allow "$ssh_port/tcp" || return
    else
      warn "Invalid SSH port; UFW configuration aborted."
      return
    fi
  fi
  read -r -p "Additional required TCP/UDP ports (comma-separated, e.g. 80/tcp,443/tcp; blank=none): " ports
  IFS=',' read -r -a port_list <<< "$ports"
  for port in "${port_list[@]}"; do
    port="$(printf '%s' "$port" | xargs)"
    [[ -n "$port" ]] || continue
    if [[ "$port" =~ ^[0-9]{1,5}(/(tcp|udp))?$ ]] && (( ${port%%/*} >= 1 && ${port%%/*} <= 65535 )); then
      ufw allow "$port" || return
    else
      warn "Skipping invalid port rule: $port"
    fi
  done
  if confirm "Set default deny incoming and allow outgoing?"; then
    ufw default deny incoming
    ufw default allow outgoing
  fi
  ufw status verbose | tee -a "$LOG"
  if confirm "Enable UFW now?"; then
    ufw --force enable
    ok "UFW enabled."
  fi
}

enable_unattended_upgrades_v3() {
  if ! has_package unattended-upgrades; then
    confirm "Install unattended-upgrades?" || return
    apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades || return
  fi
  if confirm "Enable unattended security/package updates?"; then
    dpkg-reconfigure -plow unattended-upgrades
    ok "Unattended-upgrades configuration completed; verify its origins and schedule."
  fi
}

package_maintenance_v3() {
  warn "Upgrades can alter packages, services, and scoring state. Only proceed if the image README permits."
  confirm "Run apt-get update, full-upgrade -y, autoremove -y, and autoclean?" || return
  apt-get update
  apt-get full-upgrade -y
  apt-get autoremove -y
  apt-get autoclean
  ok "APT maintenance commands completed."
}

audit_suspicious_files_tools() {
  say "Potentially prohibited tools/media (inventory only; no automatic deletion):"
  local names=(wireshark tshark nmap netcat-openbsd netcat-traditional ncat hydra john aircrack-ng ettercap metasploit-framework)
  local found=() pkg
  for pkg in "${names[@]}"; do
    if has_package "$pkg"; then found+=("$pkg"); fi
  done
  if ((${#found[@]})); then
    printf 'Installed candidate packages: %s\n' "${found[*]}" | tee -a "$LOG"
    for pkg in "${found[@]}"; do
      if confirm "Purge package '$pkg'? Confirm it is prohibited by this image's README."; then
        apt-get purge -y "$pkg" && ok "Purged $pkg."
      fi
    done
  else
    say "No candidate packages from the built-in list detected."
  fi

  warn "Searching common home/temp locations for media and suspicious executable names."
  find /home /tmp /var/tmp -xdev -type f \( -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.avi' -o -iname '*nmap*' -o -iname '*netcat*' -o -iname '*nc.traditional*' \) -print 2>/dev/null | tee -a "$LOG" || true
  warn "Review each finding against the README and forensics requirements before removal."
}

audit_persistence_and_permissions() {
  say "Systemd timers:"
  systemctl list-timers --all --no-pager 2>&1 | tee -a "$LOG" || true
  say "Systemd service files in /etc/systemd/system:"
  find /etc/systemd/system -maxdepth 3 -type f -print 2>/dev/null | tee -a "$LOG" || true
  say "Shell startup files:"
  find /home /root -maxdepth 3 -type f \( -name '.bashrc' -o -name '.profile' -o -name '.bash_profile' -o -name '.zshrc' \) -print 2>/dev/null | tee -a "$LOG" || true
  say "SUID/SGID files (review non-standard entries):"
  find / -xdev -type f -perm /6000 -printf '%m %u:%g %p\n' 2>/dev/null | tee -a "$LOG" || true
  say "World-writable files (excluding virtual filesystems by using -xdev):"
  find / -xdev -type f -perm -0002 -printf '%m %u:%g %p\n' 2>/dev/null | tee -a "$LOG" || true
  warn "These are audit results only. Do not strip SUID bits or permissions indiscriminately; legitimate system binaries and sticky directories exist."
  if command -v dpkg >/dev/null 2>&1 && confirm "Run dpkg --verify to identify changed packaged files?"; then
    dpkg --verify 2>&1 | tee -a "$LOG" || true
  fi
}

fix_critical_permissions_v3() {
  say "Current critical-file permissions:"
  stat -c '%a %U:%G %n' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers 2>/dev/null | tee -a "$LOG" || true
  if confirm "Set /etc/shadow and /etc/gshadow to root:shadow 640 where present?"; then
    [[ -e /etc/shadow ]] && chown root:shadow /etc/shadow && chmod 640 /etc/shadow
    [[ -e /etc/gshadow ]] && chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow
  fi
  if [[ -e /etc/sudoers ]] && confirm "Set /etc/sudoers to root:root 440?"; then
    chown root:root /etc/sudoers && chmod 440 /etc/sudoers
    visudo -c || warn "visudo validation failed after permission correction."
  fi
}

main() {
  require_root
  detect_supported_os || { say "Cancelled or unsupported OS; exiting."; exit 0; }
  say "CyberPatriot Linux hardening helper - Version 3"
  say "Log: $LOG"
  say "Backups: $BACKUP_DIR"
  say "Original README-specific safeguards retained: preserve required SSH, LightDM, Chromium, CCS Client, timezone, and required accounts/services."
  warn "Read the current image README and answer forensics questions BEFORE applying changes."
  warn "The authorized-user list will be entered for this specific image; the old Debian 12 list is not used as a default."

  collect_authorized_users
  if confirm "Run read-only account, service, process, cron, UID-0, shadow, sudoers, and persistence audits first?"; then
    review_accounts
    audit_accounts_and_groups
    audit_admin_accounts
    audit_services
    audit_processes
    audit_cron_jobs
    audit_uid_zero
    audit_empty_passwords
    audit_sudoers_and_manage_group
    audit_persistence_and_permissions
    audit_suspicious_files_tools
  fi

  if confirm "Apply password policy settings (minimum age 7 days and minimum length 12)?"; then
    set_login_defs_min_age
    configure_pwquality
  fi
  if confirm "Remove nullok/nullok_secure from PAM authentication files?"; then
    remove_nullok_all_pam
  fi
  if confirm "Configure the original Debian faillock PAM profiles?"; then
    configure_faillock
  fi
  if confirm "Review and handle guest accounts / LightDM guest sessions?"; then
    handle_guest_accounts
  fi
  if confirm "Reset a specific user's password now?"; then
    targeted_password_reset
  fi
  if confirm "Review and optionally correct critical file permissions?"; then
    fix_critical_permissions_v3
  fi
  if confirm "Apply IPv4 sysctl hardening (SYN cookies on, forwarding off)?"; then
    configure_sysctl
  fi
  if confirm "Configure UFW using README-required ports?"; then
    configure_ufw_v3
  fi
  if confirm "Apply SSH root-login restriction while preserving SSH service?"; then
    configure_ssh_root_login_v3
  fi
  if confirm "Enable daily APT package-list refresh?"; then
    enable_daily_update_checks
  fi
  if confirm "Optionally configure unattended-upgrades?"; then
    enable_unattended_upgrades_v3
  fi
  if confirm "Review and optionally disable apache2/vsftpd if not required by the README?"; then
    disable_unneeded_services
  fi
  if confirm "Run APT package maintenance?"; then
    package_maintenance_v3
  fi
  if confirm "Review prohibited packages and media candidates for individually confirmed removal?"; then
    audit_suspicious_files_tools
    purge_prohibited_packages
    review_mp3_files
  fi
  if confirm "Run final read-only audits and verification report?"; then
    run_read_only_audits
  fi

  say "Finished."
  say "Action log: $LOG"
  say "Backups: $BACKUP_DIR"
  say "Audit report (if generated): $REPORT"
  warn "Review the CyberPatriot scoring report after each major change. This script is a helper, not a scoring guarantee."
}

main "$@"
