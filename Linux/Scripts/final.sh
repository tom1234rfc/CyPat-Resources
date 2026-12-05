#!/usr/bin/env bash
#
# CyberPatriot Linux hardening helper - Version 3 (final.sh)
# APT-based systems: Debian 11-12, Ubuntu 20.04-24.04, Linux Mint 20-22.
#
# Run: sudo bash final.sh
#
# Nothing about the image is built in. At the start of every run the script asks for:
#   * the README's authorized administrators and standard users,
#   * the password / lockout policy values,
#   * special requirements (forwarding, SSH features, extra ports, protected and
#     prohibited software),
#   * the services the README requires - chosen ONCE from a detected inventory.
# It backs up every file it edits, validates and rolls back risky edits, deletes
# accounts only after per-account confirmation (userdel, home directory kept), never
# kills processes or forces a deletion, and never deletes the account running it.
#
# Approval modes (chosen at the start of every run):
#   FAST    - fixes are grouped into a few batch approvals (safe settings, updates,
#             unauthorized accounts, group/sudo cleanup, services, prohibited software,
#             media/suspicious files). Each batch prints every item first; answer
#             y (all) / n (none) / r (review one by one) / "y except NAME,NUMBER,...".
#   CAREFUL - one prompt per item, exactly as before.
# In both modes these are ALWAYS asked one at a time: deleting an extra UID-0 account,
# removing a home directory, enabling the firewall, and anything about a system or
# service account.

set -Eeuo pipefail
IFS=$'\n\t'

LOG="/var/log/cyberpatriot-hardening-v3-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR="/var/backups/cyberpatriot-hardening-v3-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
touch "$LOG"
chmod 600 "$LOG"

# Approval-mode state (see the batch engine near the end of this file).
RUN_MODE=careful            # careful = one prompt per item; fast = batch approvals
PLAN_CAPTURE=0              # 1 while a section is dry-run to build a batch list (nothing is changed)
BATCH_AUTO=0                # 1 while an approved batch is applied (its internal yes/no prompts are pre-approved)
PLAN_INSTALLED=()           # packages a dry run assumes will be installed
PLAN_EXCLUDE=()             # planned changes the operator excluded from an approved batch

say()  { [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && return 0; printf '\n\033[1;34m[INFO]\033[0m %s\n' "$*" | tee -a "$LOG"; }
warn() { [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && return 0; printf '\n\033[1;33m[REVIEW]\033[0m %s\n' "$*" | tee -a "$LOG"; }
ok()   { [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && return 0; printf '\033[1;32m[OK]\033[0m %s\n' "$*" | tee -a "$LOG"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" | tee -a "$LOG" >&2; }

confirm() {
    local answer
    # Inside an approved batch the section's own yes/no questions are pre-approved
    # (they were listed in the batch). Never used for the always-individual prompts.
    if [[ ${BATCH_AUTO:-0} -eq 1 ]]; then
        [[ ${PLAN_CAPTURE:-0} -eq 1 ]] || _log "AUTO-APPROVED (inside an approved batch): $1"
        return 0
    fi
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
    if [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && in_list "$1" ${PLAN_INSTALLED[@]+"${PLAN_INSTALLED[@]}"}; then return 0; fi
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

is_service_present() {
    systemctl list-unit-files --type=service --no-legend 2>/dev/null |
        awk '{print $1}' | grep -Fxq "$1.service"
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

report_line() {
    printf '%s\n' "$*" | tee -a "$REPORT" "$LOG"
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

flag_issue() {
    ISSUES=$((ISSUES + 1))
    result REVIEW "$*"
}

audit_admin_accounts() {
    report_line ""
    report_line "===== ADMINISTRATOR / PRIVILEGED GROUP AUDIT ====="
    report_line "Privileged groups checked: sudo, admin, wheel, docker, lxd, disk, shadow"
    local group member found category
    local -a members
    for group in sudo admin wheel docker lxd disk shadow; do
        if getent group "$group" >/dev/null; then
            member="$(getent group "$group" | awk -F: '{print $4}')"
            report_line "Group $group: ${member:-"(no supplementary members listed)"}"
            IFS=',' read -r -a members <<< "$member"
            for found in "${members[@]}"; do
                [[ -z "$found" ]] && continue
                if [[ $README_ADMINS_GIVEN -eq 1 ]]; then
                    is_admin_user "$found" && continue
                    category=$(classify_account "$found")
                    flag_issue "'$found' ($category) is in privileged group '$group' but is not an authorized administrator."
                else
                    report_line "[INFO] '$found' is in '$group' (no administrator list was given to compare)."
                fi
            done
        fi
    done

    # Accounts whose PRIMARY group is a privileged group.
    local user uid gid shell pgid
    while IFS=: read -r user _ uid gid _ _ shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        for group in sudo admin wheel docker lxd disk shadow; do
            pgid="$(getent group "$group" | awk -F: '{print $3}' 2>/dev/null || true)"
            if [[ -n "$pgid" && "$gid" == "$pgid" && $README_ADMINS_GIVEN -eq 1 ]] && ! is_admin_user "$user"; then
                flag_issue "User '$user' has privileged primary group '$group'. Verify account authorization."
            fi
        done
    done < /etc/passwd
}

audit_accounts_and_groups() {
    report_line ""
    report_line "===== LOCAL ACCOUNT AND GROUP AUDIT ====="
    report_line "Authorized administrators: ${AUTHORIZED_ADMINS:-(none / not given)}"
    report_line "Authorized standard users: ${AUTHORIZED_USER_LIST:-(none / not given)}"
    local user uid gid home shell category min max
    min=$(uid_min_value); max=$(uid_max_value)
    while IFS=: read -r user _ uid gid _ home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        category=$(classify_account "$user")
        if (( uid >= min && uid <= max )); then
            report_line "Human-range account: user=$user uid=$uid category=$category home=$home shell=$shell"
            if [[ $category == unauthorized-human ]]; then
                if lists_complete; then flag_issue "Account '$user' is not in the README lists. It may still be legitimate; verify."
                else report_line "[INFO] '$user' cannot be judged - README lists were incomplete."; fi
            fi
        fi
        if [[ $category == uid0-extra ]]; then flag_issue "Account '$user' still has UID 0."; fi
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
    report_line "Inventory versus README requirements:"
    local i req unit
    if [[ $INV_BUILT -eq 1 ]]; then
        for ((i = 0; i < INV_N; i++)); do
            req="not required"
            [[ ${INV_SEL[i]} -eq 1 ]] && req="REQUIRED"
            unit=${INV_UNITS[i]%% *}
            report_line "${INV_NAME[i]} [${INV_SRC[i]%%:*}]: $req; state ${unit:+$(unit_state_str "$unit")}"
        done
    else
        report_line "(service inventory was not built in this run)"
    fi
    report_line "[INFO] No additional service is stopped by this audit."
    report_line "[INFO] Services you marked as required: ${CRITICAL_SERVICES:-none}"
}

vcheck() { # vcheck "label" command...
    local label=$1; shift
    if "$@" >/dev/null 2>&1; then
        report_line "[PASS] $label"
    else
        report_line "[CHECK] $label"
        ISSUES=$((ISSUES + 1))
    fi
}
only_root_uid0()   { [[ -z $(awk -F: '$3==0 && $1!="root"' /etc/passwd) ]]; }
no_unlisted_users() {
    local u
    for u in $(list_human_users); do is_authorized_user "$u" || return 1; done
    return 0
}
unit_or_socket_active() { unit_active "$1" || unit_active "${1%.service}.socket"; }
shadow_mode_ok()   { [[ $(stat -c %a /etc/shadow 2>/dev/null) =~ ^(640|600|400|0)$ ]]; }
sysctl_equals()    { [[ $(sysctl -n "$1" 2>/dev/null) == "$2" ]]; }
sshd_root_login_no() { sshd -T 2>/dev/null | grep -qi '^permitrootlogin no$'; }

final_verification() {
    report_line ""
    report_line "===== FINAL SECURITY VERIFICATION ====="
    local u
    vcheck "Only root has UID 0" only_root_uid0
    if lists_complete; then
        vcheck "Every human-range account is listed in the README" no_unlisted_users
    fi
    vcheck "/etc/shadow is not readable by ordinary users" shadow_mode_ok
    if [[ $HAS_SYSTEMD -eq 1 ]]; then
        for u in $REQUIRED_UNITS; do
            vcheck "README-required service '$u' is running" unit_or_socket_active "$u"
        done
    fi
    if have sshd && pkg_installed openssh-server && [[ $SSH_ROOT_LOGIN == no ]]; then
        vcheck "SSH root login is disabled" sshd_root_login_no
    fi
    if is_critical router forwarding ip_forward vpn docker; then
        report_line "[INFO] IPv4 forwarding left as the README requires"
    else
        vcheck "IPv4 forwarding is disabled" sysctl_equals net.ipv4.ip_forward 0
    fi
    vcheck "TCP SYN cookies are enabled" sysctl_equals net.ipv4.tcp_syncookies 1
    report_line ""
    report_line "Review flags / checks requiring attention: $ISSUES"
    report_line "Full log: $LOG"
    report_line "Backups: $BACKUP_DIR"
    report_line "Audit report: $REPORT"
    report_line "A [PASS] result is a technical check only; it does not guarantee CyberPatriot scoring."
}

run_read_only_audits() {
    chmod 600 "$REPORT" 2>/dev/null || true
    report_line ""
    report_line "================ FINAL AUDIT ================"
    report_line "Date: $(date -Is)"
    report_line "Hostname: $(hostname)"
    report_line "Kernel: $(uname -r)"
    report_line "OS: $OS_NAME"
    report_line "This report flags items for review; it does not prove malicious activity."
    audit_accounts_and_groups
    audit_admin_accounts
    audit_services
    audit_processes
    audit_cron_jobs
    final_verification
}

# print_final_summary - one view of everything that happened, from the RESULTS ledger
print_final_summary() {
    local r status section text changed=0 review=0 failed=0 skipped=0
    local -a c=() v=() f=()
    for r in "${RESULTS[@]}"; do
        status=${r%%|*}; text=${r#*|}; section=${text%%|*}; text=${text#*|}
        case $status in
            CHANGED) changed=$((changed + 1)); c+=("($section) $text") ;;
            REVIEW|WOULD) review=$((review + 1)); v+=("($section) $text") ;;
            FAILED) failed=$((failed + 1)); f+=("($section) $text") ;;
            SKIPPED) skipped=$((skipped + 1)) ;;
        esac
    done
    {
        printf '\n===== SUMMARY =====\n'
        printf 'Changes made (each one followed a prompt - section-level for settings, per-item for deletions): %d\n' "$changed"
        printf 'Needs MANUAL investigation (nothing was changed automatically): %d\n' "$review"
        printf 'Failed (and rolled back where a validator existed): %d\n' "$failed"
        printf 'Skipped: %d\n' "$skipped"
        if ((failed > 0)); then printf '\n-- Failed --\n'; printf '  %s\n' "${f[@]}"; fi
        if ((review > 0)); then printf '\n-- Manual follow-up --\n'; printf '  %s\n' "${v[@]}"; fi
        if ((changed > 0)); then printf '\n-- Changes --\n'; printf '  %s\n' "${c[@]}"; fi
    } | tee -a "$LOG" "$REPORT"
}

# capability_report - what this system actually provides; sections skip what is missing
capability_report() {
    local f missing=""
    for f in /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account; do
        [[ -f $f ]] || missing="$missing $f"
    done
    HAS_PAM_STACK=1
    [[ -n $missing ]] && HAS_PAM_STACK=0
    say "Capabilities: systemd=$HAS_SYSTEMD, Debian-style PAM stack=$HAS_PAM_STACK, sshd=$(have sshd && echo yes || echo no), ufw=$(have ufw && echo yes || echo no), snap=$(have snap && echo yes || echo no), display manager=${DISPLAY_MANAGER:-none}"
    [[ $HAS_SYSTEMD -eq 1 ]] || warn "systemd is not running: services can be reported but not stopped; package removal still works."
    [[ -z $missing ]] || warn "PAM files missing:$missing - password-policy and lockout edits to PAM will be skipped."
}

snapshot_state() {
    local d="$BACKUP_DIR/state-before"
    mkdir -p "$d"
    getent passwd >"$d/passwd.txt" 2>/dev/null || true
    getent group >"$d/group.txt" 2>/dev/null || true
    dpkg-query -W -f='${Package} ${Version}\n' >"$d/packages.txt" 2>/dev/null || true
    if have systemctl; then systemctl list-unit-files --type=service --no-legend >"$d/unit-files.txt" 2>/dev/null || true; fi
    if have ss; then ss -tulpn >"$d/listening.txt" 2>/dev/null || true; fi
    ps auxww >"$d/processes.txt" 2>/dev/null || true
    say "Saved a before-state snapshot (accounts, groups, packages, services, sockets, processes) to $d"
}

ssh_listen_ports() {
    have sshd || return 0
    sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u
}

configure_ufw() {
    local p ports allowed
    if ! have apt-get; then result SKIPPED "No apt-get: UFW setup skipped"; return 0; fi
    if ! has_package ufw; then
        ensure_pkg ufw "host firewall" || { result SKIPPED "UFW is not installed - firewall step skipped"; return 0; }
    fi
    have ufw || { result SKIPPED "ufw command unavailable"; return 0; }

    # Allow the SSH port(s) BEFORE enabling the firewall so a remote session is not cut off.
    if has_package openssh-server; then
        ports=$(ssh_listen_ports)
        [[ -z $ports ]] && ports=22
        allowed=$(ufw show added 2>/dev/null || true)
        for p in $ports; do
            if grep -Eq "ufw allow ($p|$p/tcp|OpenSSH)\$" <<<"$allowed"; then continue; fi
            if is_critical ssh openssh sshd openssh-server; then
                fix "Allowed SSH port $p/tcp in UFW (README requires SSH)" ufw allow "$p/tcp"
            elif confirm "SSH is installed. Allow port $p/tcp before enabling UFW? (answer no only if SSH is not needed)"; then
                fix "Allowed SSH port $p/tcp in UFW" ufw allow "$p/tcp"
            fi
        done
    fi

    if confirm "Apply the additional UFW policy (defaults, IPv6, logging, README ports) before enabling?"; then
        run_hardening_section extend_firewall_security
    fi

    if ufw status | grep -q '^Status: active'; then
        ok "UFW is already active."
    elif confirm "Enable UFW now? (SSH was allowed first where applicable)"; then
        ufw --force enable
        ok "UFW enabled."
    else
        warn "Skipped enabling UFW."
    fi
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
# --- Image-specific data: NOTHING below is assumed. It is all collected from the
# --- operator at the start of every run (see collect_readme_info and friends).
AUTHORIZED_ADMINS=""        # authorized administrators (from this image's README)
AUTHORIZED_USER_LIST=""     # authorized standard (non-admin) users
README_ADMINS_GIVEN=0       # 1 once the operator supplied the admin list (NONE counts)
README_USERS_GIVEN=0        # 1 once the operator supplied the standard-user list (NONE counts)
CRITICAL_SERVICES=""        # services / packages the README requires (chosen from the inventory)
REQUIRED_UNITS=""           # systemd units belonging to the required services
ACTIVE_USER=""              # the account running this script - never deleted

# Policy values. The defaults are only offered as a starting point; the operator
# confirms or changes each one. An empty value means "leave that setting alone".
PW_MINLEN=12
PW_MIN_DAYS=7
PW_MAX_DAYS=90
PW_WARN_DAYS=14
PW_HISTORY=5
PW_COMPLEX=1
LOCK_DENY=5
LOCK_MINUTES=15
SSH_ROOT_LOGIN=no           # no = set "PermitRootLogin no"; keep = do not touch it
SSH_ALLOW_FORWARDING=0      # 1 = README needs X11/TCP/agent forwarding, so do not disable it
EXTRA_PROHIBITED=""         # package names the README lists as prohibited

# Service inventory (filled by build_service_inventory)
INV_N=0; INV_BUILT=0
INV_NAME=(); INV_KW=(); INV_PKGS=(); INV_UNITS=(); INV_PORTS=(); INV_LIVE=(); INV_SRC=(); INV_SEL=()
LISTEN_LINES=()
declare -A KW_COUNT=()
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

_log() { [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && return 0; printf '%s %s\n' "$(date '+%H:%M:%S')" "$*" >>"$LOG" 2>/dev/null || true; }
info() { say "$*"; }
why() { say "  why: $*"; }
header() { say "===== $* ====="; }

report_detail() {
  local detail
  [[ ${PLAN_CAPTURE:-0} -eq 1 ]] && return 0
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
  if [[ ${PLAN_CAPTURE:-0} -eq 1 ]]; then
    # Dry run: remember what WOULD change (as if it had), print nothing, touch no report.
    [[ $status == WOULD ]] && status=CHANGED
    RESULTS+=("$status|$CURRENT_SECTION|$*")
    return 0
  fi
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
  [[ $MODE == audit ]] && return 0      # dry run: never execute
  _log "RUN $*"
  "$@" >>"$LOG" 2>&1
}

# plan_excluded TEXT - was this planned change excluded from an approved batch?
plan_excluded() {
  local t
  for t in ${PLAN_EXCLUDE[@]+"${PLAN_EXCLUDE[@]}"}; do
    [[ $t == "$1" || $t == "$1 -> "* ]] && return 0
  done
  return 1
}

fix() {
  local description=$1
  shift
  if [[ $MODE == audit ]]; then
    # Dry run: record the change; remember packages it would install.
    if [[ ${1:-} == apt-get ]]; then
      local a seen=0
      for a in "${@:2}"; do
        if ((seen)); then [[ $a == -* ]] || PLAN_INSTALLED+=("$a")
        elif [[ $a == install ]]; then seen=1; fi
      done
    fi
    result WOULD "$description"
    return 0
  fi
  if plan_excluded "$description"; then
    result SKIPPED "Skipped (excluded from the batch): $description"
    return 1
  fi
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

have() {
  command -v "$1" >/dev/null 2>&1 && return 0
  [[ ${PLAN_CAPTURE:-0} -eq 1 ]] || return 1
  case $1 in
    dconf) in_list dconf-cli ${PLAN_INSTALLED[@]+"${PLAN_INSTALLED[@]}"} ;;
    augenrules|auditctl) in_list auditd ${PLAN_INSTALLED[@]+"${PLAN_INSTALLED[@]}"} ;;
    visudo) in_list sudo ${PLAN_INSTALLED[@]+"${PLAN_INSTALLED[@]}"} ;;
    aa-enforce|aa-status) in_list apparmor-utils ${PLAN_INSTALLED[@]+"${PLAN_INSTALLED[@]}"} ;;
    *) return 1 ;;
  esac
}
pkg_installed() { has_package "$1"; }

apt_update_once() {
  [[ $MODE == audit ]] && return 0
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
  local function_name=$1 prev_e=0 prev_u=0 prev_section=$CURRENT_SECTION
  [[ $- == *e* ]] && prev_e=1
  [[ $- == *u* ]] && prev_u=1
  CURRENT_SECTION=$function_name
  # Sections probe the system with commands that may legitimately fail, so errexit and
  # nounset are relaxed inside them and restored afterwards (this also works when nested).
  set +e +u
  local IFS=$' \n\t'
  "$function_name"
  local status=$?
  if ((prev_e)); then set -e; fi
  if ((prev_u)); then set -u; fi
  CURRENT_SECTION=$prev_section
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
  if plan_excluded "$desc"; then
    rm -f "$STAGE_TMP"; result SKIPPED "Skipped (excluded from the batch): $desc"; return 0
  fi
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

# ============================================================================
# Runtime intake: everything that differs from image to image is asked here
# ============================================================================

# prompt_into VAR "question" [default]
#   Reads one line from the operator into VAR (Enter keeps the default).
#   Returns 1 at end-of-input so callers can stop instead of looping forever.
prompt_into() {
  local __var=$1 __q=$2 __def=${3:-} __ans=""
  if [[ -n $__def ]]; then
    printf '%s  ? %s [%s]: %s' "$C_YLW" "$__q" "$__def" "$C_RST" >&2
  else
    printf '%s  ? %s: %s' "$C_YLW" "$__q" "$C_RST" >&2
  fi
  if ! IFS= read -r __ans; then
    printf '\n' >&2
    printf -v "$__var" '%s' "$__def"
    return 1
  fi
  __ans=${__ans#"${__ans%%[![:space:]]*}"}
  __ans=${__ans%"${__ans##*[![:space:]]}"}
  [[ -z $__ans ]] && __ans=$__def
  printf -v "$__var" '%s' "$__ans"
  return 0
}

# ask_policy_number VAR "label" default min max
#   Enter = default, a number = that value, "skip" = empty (setting left alone).
ask_policy_number() {
  local __target=$1 label=$2 def=$3 min=$4 max=$5 ans
  while true; do
    if ! prompt_into ans "$label (Enter = $def, 'skip' = leave alone)" "$def"; then
      printf -v "$__target" '%s' "$def"
      return 0
    fi
    case ${ans,,} in
      skip|none|leave) printf -v "$__target" '%s' ""; return 0 ;;
    esac
    if [[ $ans =~ ^[0-9]+$ ]] && ((ans >= min && ans <= max)); then
      printf -v "$__target" '%s' "$ans"
      return 0
    fi
    warn "Enter a whole number from $min to $max, or 'skip'."
  done
}

valid_username() { [[ $1 =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}\$?$ ]]; }
valid_pkgname()  { [[ $1 =~ ^[a-z0-9][a-z0-9+.-]*$ ]]; }

# read_user_list LIST_VAR GIVEN_VAR "description"
#   Reads a list of account names. NONE = the README lists nobody (still counts as
#   given). A blank answer = not given, which disables every comparison that needs it.
read_user_list() {
  local IFS=$' \n\t'
  local __list=$1 __given=$2 what=$3 raw tok
  local -a good bad
  while true; do
    if ! prompt_into raw "$what - separated by spaces or commas (NONE if the README lists none)"; then
      warn "No input available - $what not given."
      printf -v "$__list" '%s' ""; printf -v "$__given" '%s' 0
      return 0
    fi
    if [[ -z $raw ]]; then
      warn "No $what entered. Without it the script cannot judge those accounts; it will only report them and will not offer to delete anything."
      if confirm "Continue WITHOUT a $what?"; then
        printf -v "$__list" '%s' ""; printf -v "$__given" '%s' 0
        return 0
      fi
      continue
    fi
    if [[ ${raw,,} == none ]]; then
      printf -v "$__list" '%s' ""; printf -v "$__given" '%s' 1
      say "Recorded: the README lists no $what."
      return 0
    fi
    raw=${raw//,/ }; raw=${raw//;/ }
    good=(); bad=()
    for tok in $raw; do
      if ! valid_username "$tok"; then bad+=("$tok"); continue; fi
      in_list "$tok" "${good[@]}" || good+=("$tok")
    done
    ((${#bad[@]} > 0)) && warn "Ignored entries that are not valid account names: ${bad[*]}"
    if ((${#good[@]} == 0)); then warn "No valid names left - try again."; continue; fi
    say "$what (${#good[@]}): ${good[*]}"
    if confirm "Is this list correct?"; then
      printf -v "$__list" '%s' "${good[*]}"; printf -v "$__given" '%s' 1
      return 0
    fi
  done
}

# add_protect_pattern NAME - never let the file/backdoor scans flag or delete NAME
add_protect_pattern() {
  local esc
  esc=$(printf '%s' "$1" | sed 's/[][\.*^$(){}?+|/]/\\&/g')
  [[ -n $esc ]] || return 0
  CP_PROTECT_RE="$CP_PROTECT_RE|$esc"
}

collect_readme_info() {
  local IFS=$' \n\t'
  local u
  header "Accounts from THIS image's README"
  say "Nothing about users is built into this script. Open the README for this image and enter what it says."
  read_user_list AUTHORIZED_ADMINS README_ADMINS_GIVEN "list of authorized ADMINISTRATORS"
  read_user_list AUTHORIZED_USER_LIST README_USERS_GIVEN "list of authorized STANDARD users (not administrators)"

  # An account in both lists is treated as an administrator.
  local -a std=()
  for u in $AUTHORIZED_USER_LIST; do
    if in_list "$u" $AUTHORIZED_ADMINS; then
      warn "'$u' is in both lists - treating it as an administrator."
    else
      std+=("$u")
    fi
  done
  AUTHORIZED_USER_LIST="${std[*]:-}"

  if [[ -n $ACTIVE_USER && $ACTIVE_USER != root ]] && ! is_authorized_user "$ACTIVE_USER"; then
    warn "You are running this script as '$ACTIVE_USER', who is not in either list. That account will never be deleted by this script."
  fi
  if [[ $README_ADMINS_GIVEN -eq 1 && $README_USERS_GIVEN -eq 1 ]]; then
    result OK "Authorized lists recorded: ${AUTHORIZED_ADMINS:-no admins} / ${AUTHORIZED_USER_LIST:-no standard users}"
  else
    result REVIEW "Authorized-account lists are incomplete: unauthorized accounts will be reported but NOT offered for deletion"
  fi
}

collect_policy_settings() {
  header "Password and lockout policy for THIS image"
  say "Enter the values the README asks for. Enter accepts the default shown; 'skip' leaves that setting untouched."
  ask_policy_number PW_MINLEN    "Minimum password length"              12 1 128
  ask_policy_number PW_MIN_DAYS  "Minimum password age (days)"          7  0 365
  ask_policy_number PW_MAX_DAYS  "Maximum password age (days)"          90 1 3650
  ask_policy_number PW_WARN_DAYS "Password-expiry warning (days)"       14 0 90
  ask_policy_number PW_HISTORY   "Old passwords remembered"             5  1 50
  ask_policy_number LOCK_DENY    "Failed logins before lockout"         5  1 50
  ask_policy_number LOCK_MINUTES "Lockout duration (minutes)"           15 1 1440
  if [[ -n $PW_MIN_DAYS && -n $PW_MAX_DAYS ]] && ((PW_MIN_DAYS > PW_MAX_DAYS)); then
    warn "Minimum age ($PW_MIN_DAYS) is larger than maximum age ($PW_MAX_DAYS) - check the README values."
  fi
  if confirm "Enforce password complexity (upper, lower, digit and symbol)?"; then PW_COMPLEX=1; else PW_COMPLEX=0; fi
  say "Policy: min length ${PW_MINLEN:-unchanged}, age ${PW_MIN_DAYS:-unchanged}-${PW_MAX_DAYS:-unchanged} days, warn ${PW_WARN_DAYS:-unchanged}, history ${PW_HISTORY:-unchanged}, lockout ${LOCK_DENY:-unchanged} tries / ${LOCK_MINUTES:-unchanged} min, complexity $([[ $PW_COMPLEX -eq 1 ]] && echo on || echo off)"
}

collect_special_requirements() {
  local IFS=$' \n\t'
  local p hint="" raw tok choice
  header "Other requirements from THIS image's README"

  for p in docker.io docker-ce wireguard wireguard-tools openvpn libvirt-daemon-system lxd; do
    pkg_installed "$p" && hint="$hint $p"
  done
  [[ -n $hint ]] && say "Installed packages that normally need IPv4 forwarding:$hint"
  if confirm "Does the README require routing, IP forwarding, a VPN or Docker/container networking?"; then
    CRITICAL_SERVICES="$CRITICAL_SERVICES router forwarding ip_forward vpn docker"
    say "IPv4 forwarding will be preserved."
  fi

  if pkg_installed openssh-server; then
    if confirm "Does the README need SSH tunnelling (X11, TCP or agent forwarding)?"; then SSH_ALLOW_FORWARDING=1; fi
    if confirm "Disable SSH root login (PermitRootLogin no)?"; then SSH_ROOT_LOGIN=no; else SSH_ROOT_LOGIN=keep; fi
    while true; do
      prompt_into choice "SSH password authentication: keep current / yes / no" "keep" || choice=keep
      case ${choice,,} in
        keep|yes|no) SSH_PASSWORD_AUTH=${choice,,}; break ;;
        *) warn "Type keep, yes or no." ;;
      esac
    done
  fi

  if prompt_into raw "Extra ports the README needs open in the firewall, e.g. 8080/tcp (blank = none)"; then
    for tok in ${raw//,/ }; do
      if [[ $tok =~ ^[0-9]{1,5}(/(tcp|udp))?$ ]]; then EXTRA_PORTS="$EXTRA_PORTS $tok"
      else warn "Ignored '$tok' (use PORT or PORT/tcp or PORT/udp)."; fi
    done
    EXTRA_PORTS=$(normalize_list "$EXTRA_PORTS")
  fi

  if prompt_into raw "Programs/services that must NEVER be stopped or removed, e.g. a scoring client (blank = none)"; then
    for tok in ${raw//,/ }; do
      CRITICAL_SERVICES="$CRITICAL_SERVICES ${tok,,}"
      add_protect_pattern "$tok"
      say "Protected: $tok"
    done
  fi

  if prompt_into raw "Package names the README lists as PROHIBITED (blank = none)"; then
    for tok in ${raw//,/ }; do
      if valid_pkgname "${tok,,}"; then EXTRA_PROHIBITED="$EXTRA_PROHIBITED ${tok,,}"
      else warn "Ignored '$tok' (not a valid package name)."; fi
    done
    EXTRA_PROHIBITED=$(normalize_list "$EXTRA_PROHIBITED")
  fi
}

# ============================================================================
# Service inventory and ONE-STEP selection of the services the README requires
# ============================================================================
# Base operating-system units that are not worth asking about one by one.
BASE_UNIT_RE='^(systemd-.*|dbus.*|getty@.*|serial-getty@.*|console-.*|user@.*|user-runtime-dir@.*|cron|anacron|atd|rsyslog|syslog.*|networking|NetworkManager.*|network-manager|wpa_supplicant|polkit|accounts-daemon|udisks2|upower|ufw|apparmor|auditd|irqbalance|rtkit-daemon|colord|bluetooth|ModemManager|packagekit|snapd.*|unattended-upgrades|apt-.*|e2scrub.*|fstrim|keyboard-setup|setvtrgb|lvm2.*|multipathd|plymouth.*|resolvconf|thermald|switcheroo-control|power-profiles-daemon|gdm|gdm3|lightdm|sddm|lxdm|mdm|display-manager|whoopsie|kerneloops|speech-dispatcher.*|alsa-.*|pulseaudio.*|pipewire.*|wireplumber.*|gnome-.*|ubuntu-.*|motd-news|fwupd.*|apport.*|finalrd|grub-.*|vmtoolsd|open-vm-tools|qemu-guest-agent|spice-vdagentd|virtualbox-guest-utils|vboxadd.*|haveged|acpid|mintupdate.*|mintsystem|mintreport.*|dmesg|chrony|chronyd|ntp|ntpd|ntpsec|systemd)$'

unit_state_str() {
  local a e
  [[ $HAS_SYSTEMD -eq 1 ]] || { printf 'n/a'; return; }
  a=$(systemctl is-active "$1" 2>/dev/null || true)
  e=$(systemctl is-enabled "$1" 2>/dev/null || true)
  printf '%s/%s' "${a:-inactive}" "${e:-n/a}"
}

inv_add() { # name | keywords | packages | units | typical ports | source
  INV_NAME+=("$1"); INV_KW+=("$2"); INV_PKGS+=("$3"); INV_UNITS+=("$4")
  INV_PORTS+=("$5"); INV_LIVE+=(""); INV_SRC+=("$6"); INV_SEL+=(0)
  INV_N=$((INV_N + 1))
}

# collect_listeners: fill LISTEN_LINES with "process proto/port" for every listening socket
collect_listeners() {
  LISTEN_LINES=()
  have ss || return 0
  mapfile -t LISTEN_LINES < <(ss -tulnp 2>/dev/null | awk 'NR>1 && $5 != "" {
      n = split($5, a, ":"); port = a[n]; proc = "?"
      if (match($0, /\(\("[^"]+"/)) proc = substr($0, RSTART + 3, RLENGTH - 4)
      print proc, $1 "/" port }' | sort -u)
}

# listener_matches PROC TOKEN...  - does a listening process belong to one of these names?
listener_matches() {
  local proc=${1,,} tok
  shift
  for tok in "$@"; do
    tok=${tok,,}; tok=${tok%.service}; tok=${tok%.socket}
    [[ ${#tok} -ge 3 && ${#proc} -ge 3 ]] || continue
    if [[ $proc == *"$tok"* || $tok == *"$proc"* ]]; then return 0; fi
  done
  return 1
}

build_service_inventory() {
  local IFS=$' \n\t'
  local entry kw pk un po kind pkgs any_unit u base frag src name line proc pp exe pid user cmd i
  local seen_units=" " seen_exes=" "
  local -a act ena units_arr
  local -A assigned=()
  INV_N=0; INV_NAME=(); INV_KW=(); INV_PKGS=(); INV_UNITS=(); INV_PORTS=(); INV_LIVE=(); INV_SRC=(); INV_SEL=()
  KW_COUNT=()

  # keyword frequency: a keyword shared by several catalog entries (web, ftp, sql...) is
  # too generic to protect a service by itself.
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pk un po kind <<<"$entry"
    for u in $kw; do KW_COUNT[$u]=$(( ${KW_COUNT[$u]:-0} + 1 )); done
  done

  collect_listeners

  # 1) catalog entries (known services) - packages and/or units present
  for entry in "${SERVICE_CATALOG[@]}"; do
    IFS='|' read -r kw pk un po kind <<<"$entry"
    pkgs=$(catalog_installed_pkgs "$pk"); pkgs=${pkgs% }
    any_unit=""
    for u in $un; do unit_exists "$u" && any_unit="$any_unit $u"; done
    any_unit=${any_unit# }
    [[ -z $pkgs && -z $any_unit ]] && continue
    inv_add "${kw%% *}" "$kw" "$pkgs" "$any_unit" "$po" "catalog"
    seen_units="$seen_units$any_unit "
  done

  # 2) systemd services that are running or enabled but not in the catalog
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    mapfile -t act < <(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}')
    mapfile -t ena < <(systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print $1}')
    units_arr=("${act[@]}" "${ena[@]}")
    for u in "${units_arr[@]}"; do
      [[ -z $u || $u == *@.service ]] && continue
      base=${u%.service}
      [[ $base =~ $BASE_UNIT_RE ]] && continue
      [[ $seen_units == *" $u "* || $seen_units == *" $base "* ]] && continue
      seen_units="$seen_units$u "
      src=unit
      frag=$(systemctl show -p FragmentPath --value "$u" 2>/dev/null || true)
      if [[ -n $frag && -n $(printf '%s\n' "$frag" | not_owned) ]]; then src=unit-custom; fi
      inv_add "$base" "$base" "" "$u" "" "$src"
    done
  fi

  # 3) processes started from non-standard locations (hand-installed daemons)
  while read -r pid user cmd; do
    exe=${cmd%% *}
    case $exe in /opt/*|/usr/local/*|/home/*|/tmp/*|/var/tmp/*|/srv/*|/dev/shm/*) ;; *) continue ;; esac
    name=$(basename "$exe")
    [[ $name == "$(basename "$0")" ]] && continue
    [[ $seen_exes == *" $name "* ]] && continue
    seen_exes="$seen_exes$name "
    inv_add "$name" "$name" "" "" "" "process:$user"
  done < <(ps -eo pid=,user=,args= 2>/dev/null)

  # 4) live listening ports per row, then listeners that no row explains
  for line in "${LISTEN_LINES[@]}"; do
    proc=${line%% *}; pp=${line#* }
    for ((i = 0; i < INV_N; i++)); do
      # shellcheck disable=SC2086
      if listener_matches "$proc" "${INV_NAME[i]}" ${INV_UNITS[i]} ${INV_PKGS[i]}; then
        INV_LIVE[i]="${INV_LIVE[i]}$pp "
        assigned[$line]=1
      fi
    done
  done
  for line in "${LISTEN_LINES[@]}"; do
    [[ -n ${assigned[$line]:-} ]] && continue
    proc=${line%% *}; pp=${line#* }
    [[ $proc =~ $BASE_UNIT_RE || $proc == "?" ]] && continue
    for ((i = 0; i < INV_N; i++)); do
      if [[ ${INV_SRC[i]} == socket && ${INV_NAME[i]} == "$proc" ]]; then INV_LIVE[i]="${INV_LIVE[i]}$pp "; continue 2; fi
    done
    inv_add "$proc" "$proc" "" "" "" "socket"
    INV_LIVE[INV_N-1]="$pp "
  done
  INV_BUILT=1
}

show_service_inventory() {
  local i src state ports u
  {
    printf '\n  %-3s %-20s %-12s %-24s %-26s %s\n' "#" "SERVICE" "SOURCE" "PACKAGES" "STATE (active/enabled)" "PORTS"
    for ((i = 0; i < INV_N; i++)); do
      src=${INV_SRC[i]}; state=""
      for u in ${INV_UNITS[i]}; do
        [[ $u == *.socket || $u == *.path ]] && continue
        state="$state$u=$(unit_state_str "$u") "
      done
      [[ -z $state ]] && state="-"
      if [[ -n ${INV_LIVE[i]// /} ]]; then ports="live: ${INV_LIVE[i]}"
      elif [[ -n ${INV_PORTS[i]} ]]; then ports="typical: ${INV_PORTS[i]}"
      else ports="-"; fi
      printf '  %-3s %-20s %-12s %-24s %-26s %s\n' "$((i + 1))" "${INV_NAME[i]:0:20}" "${src%%:*}" "${INV_PKGS[i]:0:24}" "${state:0:26}" "${ports:0:60}"
    done
    printf '\n'
  } | tee -a "$LOG"
  say "SOURCE: catalog = known service, unit = other systemd service, unit-custom = systemd unit NOT owned by any package, process = daemon started from a non-standard folder, socket = listening port with no matching service."
}

# mark_required INDEX - record that the README requires inventory row INDEX
mark_required() {
  local i=$1 k u
  INV_SEL[i]=1
  CRITICAL_SERVICES="$CRITICAL_SERVICES ${INV_NAME[i]}"
  for k in ${INV_KW[i]}; do
    # generic keywords (web, ftp, sql...) would protect unrelated services, so use only specific ones
    if [[ ${KW_COUNT[$k]:-1} -le 1 ]]; then CRITICAL_SERVICES="$CRITICAL_SERVICES $k"; fi
  done
  for u in ${INV_UNITS[i]}; do
    CRITICAL_SERVICES="$CRITICAL_SERVICES ${u%.service}"
    case $u in *.socket|*.path) ;; *) REQUIRED_UNITS="$REQUIRED_UNITS $u" ;; esac
  done
  for u in ${INV_PKGS[i]}; do CRITICAL_SERVICES="$CRITICAL_SERVICES $u"; done
  case ${INV_SRC[i]} in process:*|socket) add_protect_pattern "${INV_NAME[i]}" ;; esac
}

select_required_services() {
  local IFS=$' \n\t'
  local raw tok i n matched units_l
  local -a picked unknown
  header "Services this image REQUIRES"
  build_service_inventory
  if ((INV_N == 0)); then
    result OK "No installed services, running daemons or listening sockets to classify"
    return 0
  fi
  show_service_inventory
  say "Which of these does the README say must keep running or stay installed? Everything you do NOT select will later be offered for disabling - one question per service, nothing is changed without your yes."
  while true; do
    picked=(); unknown=()
    for ((i = 0; i < INV_N; i++)); do INV_SEL[i]=0; done
    if ! prompt_into raw "Required services: numbers and/or names (NONE for none)"; then
      warn "No input available - no service marked as required."
      return 0
    fi
    if [[ -z $raw ]]; then
      warn "Nothing selected."
      if confirm "Mark NO service as required?"; then break; fi
      continue
    fi
    raw=${raw,,}; raw=${raw//,/ }; raw=${raw//;/ }
    if [[ $raw != none ]]; then
      for tok in $raw; do
        matched=0
        if [[ $tok =~ ^[0-9]+$ ]]; then
          n=$tok
          if ((n >= 1 && n <= INV_N)); then INV_SEL[n-1]=1; matched=1; fi
        else
          for ((i = 0; i < INV_N; i++)); do
            units_l=${INV_UNITS[i],,}
            # shellcheck disable=SC2086
            if in_list "$tok" "${INV_NAME[i],,}" ${INV_KW[i],,} ${INV_PKGS[i],,} $units_l ${units_l//.service/}; then
              INV_SEL[i]=1; matched=1
            fi
          done
        fi
        ((matched == 1)) || unknown+=("$tok")
      done
    fi
    for ((i = 0; i < INV_N; i++)); do [[ ${INV_SEL[i]} -eq 1 ]] && picked+=("${INV_NAME[i]}"); done
    say "Selected as required (${#picked[@]}): ${picked[*]:-none}"
    if ((${#unknown[@]} > 0)); then
      warn "Not found in the inventory: ${unknown[*]}"
      if confirm "Keep those names as protected anyway?"; then
        for tok in "${unknown[@]}"; do CRITICAL_SERVICES="$CRITICAL_SERVICES $tok"; add_protect_pattern "$tok"; done
      else
        continue
      fi
    fi
    if confirm "Use this selection?"; then break; fi
  done

  for ((i = 0; i < INV_N; i++)); do
    [[ ${INV_SEL[i]} -eq 1 ]] && mark_required "$i"
  done
  CRITICAL_SERVICES=$(normalize_list "${CRITICAL_SERVICES,,}")
  REQUIRED_UNITS=$(normalize_list "$REQUIRED_UNITS")
  result OK "README-required services recorded: ${CRITICAL_SERVICES:-none}"
}

# ============================================================================
# Accounts: classification, safe deletion, administrator checks
#
#   Authorized administrator   keep; verify admin-group membership
#   Authorized standard user   keep; flag unexpected administrator privileges
#   Unauthorized human account offer deletion (per-account confirmation, userdel)
#   System/service account     investigate; NEVER deleted automatically
#   Additional UID 0 account   high-priority review; deletion needs the name typed back
# ============================================================================
is_admin_user()      { local IFS=$' \n\t'; in_list "$1" $AUTHORIZED_ADMINS; }
is_standard_user()   { local IFS=$' \n\t'; in_list "$1" $AUTHORIZED_USER_LIST; }
is_authorized_user() { is_admin_user "$1" || is_standard_user "$1"; }
lists_complete()     { [[ $README_ADMINS_GIVEN -eq 1 && $README_USERS_GIVEN -eq 1 ]]; }
account_exists()     { awk -F: -v u="$1" '$1==u{f=1} END{exit !f}' /etc/passwd; }
user_in_group()      { [[ " $(id -nG "$1" 2>/dev/null) " == *" $2 "* ]]; }
detail()             { printf '        %s\n' "$*" | tee -a "$LOG"; }

uid_min_value() { awk '/^UID_MIN[[:space:]]/{v=$2} END{print (v==""?1000:v)}' /etc/login.defs 2>/dev/null; }
uid_max_value() { awk '/^UID_MAX[[:space:]]/{v=$2} END{print (v==""?60000:v)}' /etc/login.defs 2>/dev/null; }

detect_active_user() {
  ACTIVE_USER=${SUDO_USER:-}
  if [[ -z $ACTIVE_USER || $ACTIVE_USER == root ]]; then ACTIVE_USER=$(logname 2>/dev/null || true); fi
  if [[ -z $ACTIVE_USER ]]; then ACTIVE_USER=$(who am i 2>/dev/null | awk '{print $1}' || true); fi
  if [[ -z $ACTIVE_USER ]]; then ACTIVE_USER=root; fi
  return 0
}

# classify_account USER -> root | uid0-extra | admin | standard | unauthorized-human | system | missing
classify_account() {
  local u=$1 uid min max
  uid=$(id -u "$u" 2>/dev/null) || { echo missing; return 0; }
  min=$(uid_min_value); max=$(uid_max_value)
  if [[ $u == root ]]; then echo root
  elif ((uid == 0)); then echo uid0-extra
  elif is_admin_user "$u"; then echo admin
  elif is_standard_user "$u"; then echo standard
  elif ((uid >= min && uid <= max)); then echo unauthorized-human
  else echo system
  fi
}

# protected_account_reason USER - prints why the account must never be deleted (status 0), or nothing (status 1)
protected_account_reason() {
  local u=$1 a
  if [[ $u == root ]]; then echo "it is root"; return 0; fi
  if [[ -n $ACTIVE_USER && $u == "$ACTIVE_USER" ]]; then echo "it is the account running this script"; return 0; fi
  if [[ -n ${SUDO_USER:-} && $u == "$SUDO_USER" ]]; then echo "it started this sudo session"; return 0; fi
  if [[ $u == "$(id -un 2>/dev/null)" ]]; then echo "it is the effective user of this script"; return 0; fi
  while read -r a; do
    [[ -n $a && $u == "$a" ]] && { echo "it is the configured auto-login account"; return 0; }
  done < <(detect_autologin_users)
  return 1
}

show_account_details() {
  local u=$1 entry home procs sess last
  entry=$(getent passwd "$u") || return 0
  home=$(cut -d: -f6 <<<"$entry")
  detail "account entry     : $entry"
  detail "groups            : $(id -nG "$u" 2>/dev/null)"
  detail "password status   : $(passwd -S "$u" 2>/dev/null | awk '{print $2}') (L = locked, P = has a password, NP = no password)"
  last=$(lastlog -u "$u" 2>/dev/null | awk 'NR==2')
  [[ -n $last ]] && detail "last login        : $last"
  procs=$(pgrep -u "$u" 2>/dev/null | wc -l)
  sess=$(who 2>/dev/null | awk -v u="$u" '$1==u' | wc -l)
  detail "running processes : $procs   login sessions: $sess"
  if [[ -d $home ]]; then
    detail "home directory    : $home ($(du -sh "$home" 2>/dev/null | cut -f1), owner $(stat -c %U "$home" 2>/dev/null))"
  else
    detail "home directory    : $home (does not exist)"
  fi
  if crontab -u "$u" -l >/dev/null 2>&1; then detail "scheduled jobs    : this user has a crontab"; fi
}

# delete_account USER [human|uid0]
#   Removes the account with userdel after an explicit confirmation. The home directory is KEPT
#   by default. Never kills processes and never retries with force: if userdel refuses, the
#   reason is reported and the account is left for manual investigation.
#   Third argument "batch": the operator already approved this account inside a batch, so the
#   per-account yes/no is skipped and the home-directory question is deferred (it is always
#   asked separately, one directory at a time, after the batch).
delete_account() {
  local u=$1 kind=${2:-human} batch=${3:-} uid home typed err rc why reason
  uid=$(id -u "$u" 2>/dev/null) || { result SKIPPED "Account $u no longer exists"; return 0; }
  if reason=$(protected_account_reason "$u"); then
    result REVIEW "Not deleting '$u': $reason. If it really is unauthorized, handle it from a different account."
    BATCH_REASON="refused: $reason"
    return 1
  fi
  home=$(getent passwd "$u" | cut -d: -f6)
  if [[ $MODE == audit ]]; then result WOULD "Offer to delete account $u (uid $uid)"; return 0; fi

  if [[ $kind == uid0 ]]; then
    warn "'$u' has user ID 0: it is a second administrator account with full root power."
    prompt_into typed "Type the account name '$u' to confirm deleting it (anything else cancels)" || typed=""
    if [[ $typed != "$u" ]]; then
      result REVIEW "Account '$u' (UID 0) was NOT deleted - investigate it manually"
      return 1
    fi
  else
    if [[ $batch != batch ]] && ! confirm "Delete account '$u' (uid $uid)? Its home directory '$home' is KEPT for forensics."; then
      result REVIEW "Unauthorized account '$u' was left in place (you declined deletion)"
      return 1
    fi
  fi

  backup /etc/passwd /etc/shadow /etc/group /etc/gshadow
  _log "RUN userdel $u"
  if err=$(userdel "$u" 2>&1); then rc=0; else rc=$?; fi
  _log "userdel $u -> status $rc: $err"

  if ! account_exists "$u"; then
    result CHANGED "Deleted account $u (uid $uid); home directory ${home:-unknown} kept"
    if [[ -n $home && -d $home && ! -L $home && $home == /home/?* && $home != *..* ]] \
       && ! awk -F: -v h="$home" '$6==h{f=1} END{exit !f}' /etc/passwd; then
      if [[ $batch == batch ]]; then
        BATCH_HOMES+=("$home")
        say "Home directory $home kept (you will be asked about it separately, one directory at a time)"
      elif confirm "Also remove the leftover home directory $home? (keep it if you may need to inspect it)"; then
        fix "Removed home directory $home" rm -rf --one-file-system -- "$home"
      else
        say "Kept $home"
      fi
    fi
    return 0
  fi

  case $rc in
    8)  why="the account is still logged in or has running processes. Review them (ps -u $u ; loginctl list-sessions) - this script does not kill processes or force the deletion" ;;
    1)  why="/etc/passwd or /etc/shadow could not be updated (locked by another process or read-only)" ;;
    10) why="/etc/group could not be updated" ;;
    *)  why="userdel exited with status $rc" ;;
  esac
  result FAILED "Could not delete '$u': $why. userdel said: ${err:-no message}"
  BATCH_REASON="$why"
  if [[ $kind == uid0 ]]; then
    detail "Every process running as UID 0 belongs to root as well, so userdel refuses to remove a second UID-0 name."
    detail "After you have investigated it, remove its line by hand: sudo vipw (passwd) and sudo vipw -s (shadow)."
  elif [[ $(pgrep -u "$u" 2>/dev/null | wc -l) -gt 0 ]]; then
    ps -u "$u" -o pid=,etime=,args= 2>/dev/null | head -n 8 | while IFS= read -r line; do detail "$line"; done
  fi
  return 1
}

check_unusual_accounts() {
  local min max line
  min=$(uid_min_value); max=$(uid_max_value)
  info "Looking for unusual accounts (shared IDs, system accounts with homes or passwords, odd IDs)"
  why "Attackers hide accounts behind system-looking names or IDs. These are only REPORTED - system and service accounts are never deleted automatically."
  local found=0
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    result REVIEW "Shared user ID - $line"; found=1
  done < <(awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END{for(i in c) if(c[i]>1) print "UID "i" is used by:"n[i]}' /etc/passwd)
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    result REVIEW "System-range account with a home folder under /home: $line"; found=1
  done < <(awk -F: -v min="$min" '$3>0 && $3<min && $6 ~ /^\/home\// {print $1" (UID "$3", home "$6")"}' /etc/passwd)
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    result REVIEW "Account with an unusually high user ID: $line"; found=1
  done < <(awk -F: -v max="$max" '$3>max && $3!=65534 && $3!=65533 {print $1" (UID "$3")"}' /etc/passwd)
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    result REVIEW "System account with a usable password hash (normally locked): $line"; found=1
  done < <(awk -F: -v min="$min" 'NR==FNR{ if ($3>0 && $3<min) sys[$1]=1; next } ($1 in sys) && $2 !~ /^[!*]/ && $2 != "" {print $1}' /etc/passwd /etc/shadow 2>/dev/null)
  ((found == 0)) && result OK "No shared IDs, odd IDs or password-bearing system accounts found"
  return 0
}

sec_users() {
  local IFS=$' \n\t'
  local u g line members m category uid gid shell home rstat pgid ag
  local min max
  local -a human uid0 hidden empty admin_groups unauth
  min=$(uid_min_value); max=$(uid_max_value)
  backup /etc/passwd /etc/shadow /etc/group /etc/gshadow
  mapfile -t human < <(list_human_users)

  info "Account inventory"
  why "Every account is sorted using the administrator and standard-user lists you typed in from the README."
  {
    printf '  %-20s %-7s %-30s %s\n' "ACCOUNT" "UID" "CATEGORY" "SHELL"
    while IFS=: read -r u _ uid gid _ home shell; do
      [[ $uid =~ ^[0-9]+$ ]] || continue
      if ! { ((uid >= min && uid <= max)) || ((uid == 0)) || [[ $shell != */nologin && $shell != */false && -n $shell ]]; }; then continue; fi
      category=$(classify_account "$u")
      case $category in
        root) category="root" ;;
        uid0-extra) category="EXTRA UID 0 (high priority)" ;;
        admin) category="authorized administrator" ;;
        standard) category="authorized standard user" ;;
        unauthorized-human) lists_complete && category="NOT in README" || category="human (lists incomplete)" ;;
        system) category="system/service" ;;
      esac
      printf '  %-20s %-7s %-30s %s\n' "$u" "$uid" "$category" "$shell"
    done </etc/passwd
  } | tee -a "$LOG"

  info "Looking for extra 'root' accounts (UID 0)"
  why "Only root should have user ID 0. A second UID-0 account is a hidden copy of root - a classic backdoor."
  mapfile -t uid0 < <(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
  if ((${#uid0[@]} == 0)); then result OK "Only root has UID 0"; fi
  for u in "${uid0[@]}"; do
    result REVIEW "Account '$u' has UID 0 (it is secretly a root account) - HIGH PRIORITY"
    show_account_details "$u"
    delete_account "$u" uid0 || true
  done

  info "Comparing human accounts with the README lists"
  why "Every account that is not in the README is a way in for an attacker."
  if ! lists_complete; then
    result SKIPPED "README lists incomplete - cannot tell which accounts are unauthorized, so none will be offered for deletion"
    result REVIEW "Human-range accounts on this machine: ${human[*]:-none} (compare with the README by hand)"
  else
    unauth=()
    for u in "${human[@]}"; do is_authorized_user "$u" || unauth+=("$u"); done
    if ((${#unauth[@]} == 0)); then
      result OK "Every human-range account is listed in the README"
    else
      say "${#unauth[@]} account(s) are in neither README list: ${unauth[*]}"
      if [[ $RUN_MODE == fast ]]; then
        batch_reset
        batch_collect_unauthorized "${unauth[@]}"
        batch_run unauthorized "Unauthorized accounts (human accounts not in the README lists)" \
          "Each account is removed with plain 'userdel': its home directory is KEPT, no process is killed and nothing is forced. Extra UID-0 accounts, system/service accounts and home-directory removal are never part of a batch." \
          batch_apply_delete_account
        batch_offer_home_removals
      else
        for u in "${unauth[@]}"; do
          result REVIEW "User '$u' is NOT in the README"
          show_account_details "$u"
          delete_account "$u" human || true
        done
      fi
    fi
  fi
  if [[ $README_ADMINS_GIVEN -eq 1 || $README_USERS_GIVEN -eq 1 ]]; then
    for u in $AUTHORIZED_ADMINS $AUTHORIZED_USER_LIST; do
      account_exists "$u" && continue
      result REVIEW "User '$u' is in the README but does not exist on this machine"
      if confirm "Create user '$u'?"; then
        fix "Created user $u" useradd -m -s /bin/bash "$u"
      fi
    done
  fi

  check_unusual_accounts

  info "Looking for hidden users (low UID but a real login shell)"
  why "Attackers create accounts with system-looking IDs (below $min) so they don't show up in normal user lists."
  mapfile -t hidden < <(awk -F: -v min="$min" '
      $3>0 && $3<min && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7!="" {print $1" (UID "$3", shell "$7", home "$6")"}' /etc/passwd)
  if ((${#hidden[@]} == 0)); then result OK "No hidden users with login shells"; fi
  for line in "${hidden[@]}"; do
    u=${line%% *}
    if [[ $u == postgres ]]; then continue; fi   # the PostgreSQL account normally has a shell
    [[ $u == "$ACTIVE_USER" ]] && continue
    result REVIEW "System-range account with a login shell: $line (kept - system accounts are never deleted automatically)"
    if confirm "Change $u's shell to nologin instead (blocks logins)?"; then
      fix "Set shell of $u to /usr/sbin/nologin" usermod -s /usr/sbin/nologin "$u"
    fi
  done

  info "Checking who has administrator (sudo) rights"
  why "Only the README's administrators should be able to run commands as root; standard users must not have admin rights."
  [[ $RUN_MODE == fast ]] && batch_reset
  admin_groups=()
  for g in sudo admin wheel; do getent group "$g" >/dev/null && admin_groups+=("$g"); done
  if ((${#admin_groups[@]} == 0)); then
    result REVIEW "No sudo/admin/wheel group exists on this system"
  fi
  for g in "${admin_groups[@]}"; do
    members=$(getent group "$g" | cut -d: -f4)
    for m in ${members//,/ }; do
      if [[ $README_ADMINS_GIVEN -eq 0 ]]; then
        result REVIEW "'$m' is in the '$g' group (no admin list given to compare)"
        continue
      fi
      is_admin_user "$m" && continue
      category=$(classify_account "$m")
      if [[ $category == standard ]]; then
        result REVIEW "Standard user '$m' has administrator rights through group '$g'"
      else
        result REVIEW "'$m' is in the '$g' (admin) group but is NOT an authorized administrator"
      fi
      group_removal_offer "$m" "$g" "$category" "Remove '$m' from the '$g' group?"
    done
  done
  if [[ $README_ADMINS_GIVEN -eq 1 && ${#admin_groups[@]} -gt 0 ]]; then
    ag=${admin_groups[0]}
    for u in $AUTHORIZED_ADMINS; do
      account_exists "$u" || continue
      if user_in_group "$u" sudo || user_in_group "$u" admin || user_in_group "$u" wheel; then continue; fi
      result REVIEW "Authorized administrator '$u' lacks administrator rights"
      group_add_offer "$u" "$ag"
    done
    result OK "Administrator group membership checked against the README"
  fi

  info "Checking other powerful groups (root, shadow, disk, docker, lxd...)"
  why "Members of these groups can read password hashes, raw disks, or become root another way."
  for g in root shadow disk kmem docker lxd; do
    getent group "$g" >/dev/null || continue
    members=$(getent group "$g" | cut -d: -f4)
    for m in ${members//,/ }; do
      is_admin_user "$m" && continue
      result REVIEW "'$m' is in the powerful '$g' group"
      [[ $README_ADMINS_GIVEN -eq 1 ]] || continue
      group_removal_offer "$m" "$g" "$(classify_account "$m")" "Remove '$m' from '$g'?"
    done
  done
  # Fast mode: ONE approval for every membership removal/addition above (plus the sudoers rules).
  [[ $RUN_MODE == fast ]] && fast_group_batch

  info "Checking privileged primary groups"
  while IFS=: read -r u _ uid gid _ _ shell; do
    [[ $uid =~ ^[0-9]+$ ]] || continue
    for g in sudo docker lxd disk shadow; do
      pgid=$(getent group "$g" | awk -F: '{print $3}' 2>/dev/null || true)
      if [[ -n $pgid && $gid == "$pgid" ]] && ! is_admin_user "$u"; then
        result REVIEW "User '$u' has privileged primary group '$g'. Verify account authorization."
      fi
    done
  done </etc/passwd

  info "Looking for accounts with NO password"
  why "An account with an empty password can be logged into by anyone."
  mapfile -t empty < <(awk -F: '$2=="" {print $1}' /etc/shadow)
  if ((${#empty[@]} == 0)); then result OK "No accounts with empty passwords"; fi
  for u in "${empty[@]}"; do
    result REVIEW "Account '$u' has an EMPTY password"
    if lists_complete && ! is_authorized_user "$u"; then
      if confirm "Lock the password of '$u'?"; then fix "Locked password of $u" passwd -l "$u"; fi
    fi
  done

  warn "Before setting a shared password, verify that the primary auto-login account is not among the selected users."
  if confirm "Set a strong password for the authorized users other than the account running this script?"; then
    set_user_passwords
  else
    result SKIPPED "Authorized-user password changes skipped"
  fi

  info "Checking the root account"
  why "On Ubuntu/Mint/Debian, admins use sudo, so nobody needs to log in as root directly."
  rstat=$(passwd -S root 2>/dev/null | awk '{print $2}')
  if [[ $rstat == L* ]]; then
    result OK "Root password is locked (use sudo instead)"
  elif [[ -z ${SUDO_USER:-} || $SUDO_USER == root ]]; then
    result SKIPPED "Root is not locked, but you ran this as root without sudo - locking root could lock you out"
  elif ! { user_in_group "$SUDO_USER" sudo || user_in_group "$SUDO_USER" admin || user_in_group "$SUDO_USER" wheel; }; then
    result SKIPPED "Root is not locked, but $SUDO_USER is not in the sudo group yet - not locking root"
  elif confirm "Lock root's password (you will still use sudo)?"; then
    fix "Locked root's password" passwd -l root
  fi
}

password_is_strong() {
  local p=$1
  [[ ${#p} -ge ${PW_MINLEN:-12} && $p =~ [A-Z] && $p =~ [a-z] && $p =~ [0-9] && $p =~ [^A-Za-z0-9] ]]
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
    [[ $u == "$ACTIVE_USER" || $u == "${SUDO_USER:-}" ]] && continue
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
      printf '%s  ? New password (${PW_MINLEN:-12}+ chars, upper, lower, number, symbol; blank = skip): %s' "$C_YLW" "$C_RST"
      IFS= read -rs p1 </dev/tty; echo
      [[ -z $p1 ]] && { result SKIPPED "Password changes skipped"; return; }
      if ! password_is_strong "$p1"; then warn "Too weak. Use ${PW_MINLEN:-12}+ characters with upper, lower, number and symbol."; continue; fi
      printf '%s  ? Type it again: %s' "$C_YLW" "$C_RST"
      IFS= read -rs p2 </dev/tty; echo
      [[ $p1 == "$p2" ]] && break
      warn "They didn't match - try again."
    done
    NEW_PASSWORD=$p1
  elif ! password_is_strong "$NEW_PASSWORD"; then
    result FAILED "NEW_PASSWORD in the config file is too weak (need ${PW_MINLEN:-12}+ chars, upper, lower, number, symbol)"; return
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
  local u min max warn_age enc cp ca pwq_args
  local -a chage_args=()
  info "Password policy (login.defs, pwquality, PAM) - values you entered for this image"
  why "Length, aging, history and complexity come from the README answers; a skipped value is not touched."

  if [[ ! -f /etc/login.defs ]]; then
    result REVIEW "/etc/login.defs not found - password aging was not configured (unsupported layout)"
  else
    stage_begin /etc/login.defs
    [[ -n $PW_MIN_DAYS ]]  && stage_set "pass_min_days[ \\t]" "PASS_MIN_DAYS $PW_MIN_DAYS"
    [[ -n $PW_MAX_DAYS ]]  && stage_set "pass_max_days[ \\t]" "PASS_MAX_DAYS $PW_MAX_DAYS"
    [[ -n $PW_WARN_DAYS ]] && stage_set "pass_warn_age[ \\t]" "PASS_WARN_AGE $PW_WARN_DAYS"
    enc=$(awk 'toupper($1)=="ENCRYPT_METHOD"{print toupper($2)}' /etc/login.defs)
    if [[ -z $enc || $enc == DES || $enc == MD5 ]]; then
      stage_set "encrypt_method[ \\t]" "ENCRYPT_METHOD SHA512"
    fi
    stage_commit "Password aging defaults (login.defs)"
  fi

  [[ -n $PW_MAX_DAYS ]]  && chage_args+=(-M "$PW_MAX_DAYS")
  [[ -n $PW_MIN_DAYS ]]  && chage_args+=(-m "$PW_MIN_DAYS")
  [[ -n $PW_WARN_DAYS ]] && chage_args+=(-W "$PW_WARN_DAYS")
  if ((${#chage_args[@]} > 0)); then
    info "Applying password aging to existing human accounts"
    while IFS=: read -r u _ _ min max warn_age _; do
      account_exists "$u" || continue
      list_human_users | grep -qx "$u" || continue
      [[ -z $PW_MIN_DAYS  || $min == "$PW_MIN_DAYS" ]]   \
        && [[ -z $PW_MAX_DAYS  || $max == "$PW_MAX_DAYS" ]] \
        && [[ -z $PW_WARN_DAYS || $warn_age == "$PW_WARN_DAYS" ]] && continue
      fix "Password aging for $u (${chage_args[*]})" chage "${chage_args[@]}" "$u"
    done < <(awk -F: '{print $1":"$2":"$3":"$4":"$5":"$6":"$7}' /etc/shadow)
  fi

  info "Password length, complexity and history"
  if ! has_package libpam-pwquality; then
    if confirm "Install libpam-pwquality for the complexity settings?"; then
      apt_update_once || true
      fix "Installed libpam-pwquality" apt-get "${APT_OPTS[@]}" install libpam-pwquality
    fi
  fi
  if has_package libpam-pwquality && [[ -f /etc/security/pwquality.conf || -d /etc/security ]]; then
    stage_begin /etc/security/pwquality.conf
    [[ -n $PW_MINLEN ]] && stage_set "minlen[ \\t]*=" "minlen = $PW_MINLEN"
    if [[ $PW_COMPLEX -eq 1 ]]; then
      stage_set "dcredit[ \\t]*=" "dcredit = -1"
      stage_set "ucredit[ \\t]*=" "ucredit = -1"
      stage_set "lcredit[ \\t]*=" "lcredit = -1"
      stage_set "ocredit[ \\t]*=" "ocredit = -1"
      stage_set "difok[ \\t]*=" "difok = 3"
      stage_set "maxrepeat[ \\t]*=" "maxrepeat = 3"
    fi
    stage_set "usercheck[ \\t]*=" "usercheck = 1"
    stage_set "dictcheck[ \\t]*=" "dictcheck = 1"
    stage_set "enforce_for_root" "enforce_for_root"
    stage_commit "Password quality rules (/etc/security/pwquality.conf)"
  else
    result SKIPPED "pwquality.conf settings skipped (libpam-pwquality not installed)"
  fi

  ca=/etc/pam.d/common-auth
  if [[ -f $ca ]]; then
    stage_begin "$ca"
    stage_sed '/^[[:space:]]*auth[[:space:]].*pam_unix\.so/s/[[:space:]]nullok(_secure)?//g' "remove nullok from common-auth"
    stage_commit "No empty-password logins (common-auth)"
  else
    result SKIPPED "common-auth not found - nullok removal skipped (unsupported PAM layout)"
  fi

  cp=/etc/pam.d/common-password
  if [[ ! -f $cp ]]; then
    result SKIPPED "common-password not found - PAM password rules skipped (unsupported PAM layout)"
  elif ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so' "$cp"; then
    result REVIEW "common-password has no pam_unix password line - edit it by hand (unsupported layout, not modified)"
  else
    pwq_args="retry=3"
    [[ -n $PW_MINLEN ]] && pwq_args="$pwq_args minlen=$PW_MINLEN"
    [[ $PW_COMPLEX -eq 1 ]] && pwq_args="$pwq_args difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 maxrepeat=3"
    pwq_args="$pwq_args reject_username enforce_for_root"
    stage_begin "$cp"
    if grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$STAGE_TMP"; then
      stage_sed "s/^([[:space:]]*password[[:space:]]+[^[:space:]]+[[:space:]]+pam_pwquality\.so).*/\\1 $pwq_args/" "pam_pwquality arguments"
    elif find_pam_module pam_pwquality.so; then
      stage_sed "0,/^[[:space:]]*password[[:space:]].*pam_unix\.so/s//password\\trequisite\\t\\t\\tpam_pwquality.so $pwq_args\\n&/" "add pam_pwquality line"
    fi
    if [[ -n $PW_HISTORY ]]; then
      if grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*remember=' "$STAGE_TMP"; then
        stage_sed "/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/remember=[0-9]+/remember=$PW_HISTORY/" "pam_unix remember=$PW_HISTORY"
      else
        stage_sed "/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/\$/ remember=$PW_HISTORY/" "pam_unix remember=$PW_HISTORY"
      fi
    fi
    if ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*use_authtok' "$STAGE_TMP" && find_pam_module pam_pwquality.so; then
      stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/pam_unix\.so/pam_unix.so use_authtok try_first_pass/' "pam_unix use_authtok"
    fi
    if [[ -n $PW_MINLEN ]] && ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*minlen=' "$STAGE_TMP"; then
      stage_sed "/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/\$/ minlen=$PW_MINLEN/" "pam_unix minlen=$PW_MINLEN"
    fi
    stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/[[:space:]]+md5([[:space:]]|$)/ sha512\1/' "pam_unix SHA-512 hashing"
    stage_sed '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/[[:space:]]nullok(_secure)?//g' "remove nullok from the password stack"
    stage_commit "Password rules (common-password)"
    if [[ -n $PW_HISTORY && ! -e /etc/security/opasswd ]] && confirm "Create /etc/security/opasswd so password history works?"; then
      fix "Created /etc/security/opasswd (mode 600) so password history works" install -m 600 /dev/null /etc/security/opasswd
    fi
  fi
}

sec_lockout_extras() {
  local unlock ca=/etc/pam.d/common-auth cacct=/etc/pam.d/common-account out
  if [[ -z $LOCK_DENY || -z $LOCK_MINUTES ]]; then
    result SKIPPED "Account lockout skipped (you chose to leave it alone)"
    return 0
  fi
  unlock=$((LOCK_MINUTES * 60))
  if [[ ! -f $ca || ! -f $cacct ]]; then
    result REVIEW "common-auth/common-account not found - lockout not configured (unsupported PAM layout, nothing modified)"
    return 0
  fi
  if find_pam_module pam_faillock.so; then
    if ! awk '/^[[:space:]]*auth[[:space:]]/{if(prev ~ /\[success=1 default=ignore\][[:space:]]+pam_unix\.so/ && $0 ~ /requisite[[:space:]]+pam_deny\.so/) ok=1; prev=$0} END{exit !ok}' "$ca" \
       && ! grep -q 'pam_faillock\.so' "$ca"; then
      result REVIEW "common-auth does not have the standard Debian layout; check PAM faillock ordering manually (nothing modified)"
      return 0
    fi
    stage_begin /etc/security/faillock.conf
    stage_set "deny[ \t]*=" "deny = $LOCK_DENY"
    stage_set "unlock_time[ \t]*=" "unlock_time = $unlock"
    stage_set "fail_interval[ \t]*=" "fail_interval = $unlock"
    stage_commit "Account lockout: $LOCK_DENY failed attempts, $LOCK_MINUTES-minute lock"
    if ! grep -q 'pam_faillock\.so' "$ca"; then
      stage_begin "$ca"
      out=$(mktemp)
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
    stage_begin "$ca"
    if ! grep -q 'pam_tally2\.so' "$STAGE_TMP"; then
      stage_sed "0,/^[[:space:]]*auth[[:space:]]/s//auth\\trequired\\t\\t\\tpam_tally2.so onerr=fail audit deny=$LOCK_DENY unlock_time=$unlock\\n&/" "pam_tally2 deny=$LOCK_DENY unlock_time=$unlock"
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
    return 0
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
  local sshp=""
  if has_package openssh-server; then sshp=$(ssh_listen_ports | sed 's|$|/tcp|' | tr '\n' ' '); fi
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
    for p in $ports $sshp; do [[ $rule == "$p" || $rule == "${p%/*}" ]] && keep=1; done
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
sshd_test() { install -d -m 0755 -o root -g root /run/sshd && "$(command -v sshd || echo /usr/sbin/sshd)" -t; }

sec_ssh() {
  local conf=/etc/ssh/sshd_config f key sshunit=ssh
  info "SSH server settings"
  why "SSH lets people log in over the network. Root login and empty passwords must be off."
  if ! pkg_installed openssh-server || [[ ! -f $conf ]]; then
    result OK "SSH server is not installed"
    return
  fi
  if ! is_critical ssh openssh sshd openssh-server; then
    result REVIEW "SSH server is installed but the README doesn't list SSH as critical (the Services section can turn it off)"
  fi

  if [[ $HAS_SYSTEMD -eq 1 ]] && ! unit_exists ssh && unit_exists sshd; then sshunit=sshd; fi
  local -a settings=(
    "PermitEmptyPasswords no"
    "HostbasedAuthentication no"
    "IgnoreRhosts yes"
    "MaxAuthTries 4"
    "LoginGraceTime 60"
    "ClientAliveInterval 300"
    "ClientAliveCountMax 3"
    "PermitUserEnvironment no"
    "UsePAM yes"
    "StrictModes yes"
    "LogLevel VERBOSE"
    "Banner /etc/issue.net"
  )
  case $SSH_PASSWORD_AUTH in
    yes) settings+=("PasswordAuthentication yes") ;;
    no)  settings+=("PasswordAuthentication no") ;;
  esac
  if [[ $SSH_ROOT_LOGIN == no ]]; then settings+=("PermitRootLogin no"); fi
  if [[ $SSH_ALLOW_FORWARDING -ne 1 ]]; then
    settings+=("X11Forwarding no" "AllowAgentForwarding no" "AllowTcpForwarding no")
  fi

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
      local s pattern="${settings[0]%% *}"
      for s in "${settings[@]:1}"; do pattern="$pattern|${s%% *}"; done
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
    if unit_active "$sshunit"; then
      fix "Reload SSH so the new settings take effect" systemctl reload-or-restart "$sshunit"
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
# disable_unit UNIT... - stop + disable, then verify the unit really stopped
disable_unit() {
  local u rc=0
  for u in "$@"; do
    if [[ $HAS_SYSTEMD -ne 1 ]]; then
      result REVIEW "systemd is not running - stop and disable $u by hand"
      BATCH_REASON="systemd is not running"; rc=1
      continue
    fi
    if fix "Stopped and disabled $u" systemctl disable --now "$u"; then
      if unit_active "$u"; then
        result FAILED "$u is still running after 'disable --now' - investigate (socket activation or a restart policy?)"
        BATCH_REASON="$u is still running after 'disable --now'"; rc=1
      fi
    else
      BATCH_REASON="systemctl disable --now $u failed (see $LOG)"; rc=1
    fi
  done
  return $rc
}

sec_services() {
  local IFS=$' \n\t'
  local entry kw pk un po kind pkgs name u any_unit
  info "Checking network services against the README"
  why "Every running service is something an attacker can try to break into. Keep only what the README needs."
  [[ $HAS_SYSTEMD -eq 1 ]] || warn "systemd is not running here (container?) - can only remove packages, not stop services"
  [[ $INV_BUILT -eq 1 ]] || build_service_inventory
  local fast=0
  [[ $RUN_MODE == fast ]] && { fast=1; batch_reset; SVC_UNINSTALL=(); }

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
        if [[ $fast -eq 1 ]]; then
          [[ -n $pkgs ]] && svc_queue remove "$name" "$pkgs" "$any_unit"
        elif [[ -n $pkgs ]] && ask "Remove $name completely ($pkgs)?" y; then
          # shellcheck disable=SC2086
          fix "Removed $name" apt-get "${APT_OPTS[@]}" purge $pkgs
        fi ;;
      careful)
        result REVIEW "'$name' is installed but not listed as critical in the README"
        if ask "Stop and disable $name? (say NO if anyone needs to log in over SSH)" n strict; then
          disable_unit $any_unit
        fi ;;
      situational)
        result REVIEW "'$name' is installed ($pkgs) but the README doesn't list it as critical"
        if [[ $fast -eq 1 ]]; then
          svc_queue disable "$name" "$pkgs" "$any_unit"
        elif ask "Stop and disable $name?" y; then
          disable_unit $any_unit
          if [[ -n $pkgs ]] && ask "Also uninstall $name ($pkgs)?" n strict; then
            # shellcheck disable=SC2086
            fix "Removed $name" apt-get "${APT_OPTS[@]}" purge $pkgs
          fi
        fi ;;
    esac
  done

  # Everything the broader inventory found that is NOT a catalog service: units, hand-started
  # daemons and listening sockets. Only unit files can be disabled; the rest is investigation.
  local i
  for ((i = 0; i < INV_N; i++)); do
    [[ ${INV_SRC[i]} == catalog ]] && continue
    if [[ ${INV_SEL[i]} -eq 1 ]]; then result OK "README-required '${INV_NAME[i]}' kept (${INV_SRC[i]%%:*})"; continue; fi
    case ${INV_SRC[i]} in
      unit|unit-custom)
        if [[ ${INV_SRC[i]} == unit-custom ]]; then
          result REVIEW "Service '${INV_NAME[i]}' (${INV_UNITS[i]}) is not in the README list and its unit file belongs to no package"
        else
          result REVIEW "Service '${INV_NAME[i]}' (${INV_UNITS[i]}) is not in the README list"
        fi
        if [[ $fast -eq 1 ]]; then
          svc_queue disable "${INV_NAME[i]}" "" "${INV_UNITS[i]}" "${INV_SRC[i]}"
        elif ask "Stop and disable ${INV_UNITS[i]}? (say NO if you are unsure what it does)" n strict; then
          disable_unit ${INV_UNITS[i]}
        fi ;;
      process:*)
        result REVIEW "Process '${INV_NAME[i]}' (user ${INV_SRC[i]#process:}) runs from a non-standard folder - investigate it manually; it is not stopped automatically" ;;
      socket)
        result REVIEW "Something listens on ${INV_LIVE[i]}(process '${INV_NAME[i]}') and matches no known service - identify it with: sudo ss -tulpn" ;;
    esac
  done
  [[ $fast -eq 1 ]] && svc_flush
  return 0
}

# ============================================================================
# SECTION: Prohibited software
# ============================================================================
RE_HACKING='^(john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|ophcrack-cli|hashcat|nikto|sqlmap|wireshark-gtk|tshark|ettercap-common|ettercap-graphical|ettercap-text-only|kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|rarcrack|reaver|bully|wifite|bettercap|responder|yersinia|netsniff-ng|masscan|zmap|hping3|crackmapexec|enum4linux|smbmap|nbtscan|gobuster|dirb|dirbuster|wfuzz|ffuf|beef-xss|set|maltego|recon-ng|theharvester|weevely|chntpw|samdump2|bloodhound|python3-impacket|impacket-scripts|netcat-traditional|netcat|cryptcat|cewl|macchanger|proxychains|proxychains4|mitmproxy|sslstrip|driftnet|thc-ipv6|thc-hydra|burpsuite|zaproxy|airgeddon|kismet-plugins|pixiewps|mdk3|mdk4|cowpatty|asleap|fern-wifi-cracker|sipcrack|patator|brutespray|dnsenum|dnsrecon|fierce|wpscan|joomscan|commix|routersploit|exploitdb|social-engineer-toolkit|veil|shellter|backdoor-factory|nishang|powersploit|mimikatz|lazagne|freeciv-server)$'
RE_GAMES='^(aisleriot|gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|gnome-2048|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|minetest|minetest-server|luanti|supertux|supertuxkart|0ad|freeciv|freeciv-client-gtk3|freeciv-client-gtk4|wesnoth|wesnoth-core|openttd|frozen-bubble|pingus|neverball|neverputt|extremetuxracer|xonotic|armagetronad|chromium-bsu|freedoom|prboom-plus|openarena|nethack-console|nethack-x11|bsdgames|pacman4console|ninvaders|moon-buggy|steam|steam-installer|steam-launcher|lutris|playonlinux|mahjongg|kpat|ksudoku|kmines|kmahjongg|knights|pychess|gnuchess|xboard|tuxpaint|warzone2100|alien-arena|assaultcube|teeworlds|hedgewars|scummvm|dosbox|mame|retroarch|snes9x-gtk|fceux|mupen64plus-ui-console|dolphin-emu|pcsx2|openra|redeclipse|sauerbraten|tuxmath|gbrainy|kobodeluxe|xmoto|mines|solitaire)$'
RE_P2P='^(transmission|transmission-gtk|transmission-qt|transmission-cli|transmission-common|transmission-daemon|deluge|deluged|deluge-gtk|deluge-web|qbittorrent|qbittorrent-nox|ktorrent|vuze|frostwire|rtorrent|amule|amule-daemon|nicotine|gtk-gnutella|bittornado|tixati|fragments|biglybt)$'
RE_REMOTE='^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc-standalone-server|tigervnc-scraping-server|vino|xrdp|realvnc-vnc-server|nomachine)$'
RE_REVIEW='^(wireshark|wireshark-common|wireshark-qt|netcat-openbsd|tcpdump|socat|telnet|ftp|tnftp|tor|torbrowser-launcher|aria2|hexchat|irssi|weechat|pidgin|remmina|nfs-common|smbclient|rdesktop|freerdp2-x11|ophcrack-data)$'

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
  FAST_LOOSE=()
  [[ $RUN_MODE == fast ]] && batch_reset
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
  if [[ -n $EXTRA_PROHIBITED ]]; then
    local -a extra=() notinst=()
    local tok
    for tok in $EXTRA_PROHIBITED; do
      if in_list "$tok" "${installed[@]}"; then
        extra+=("$tok")
      elif have snap && snap list "$tok" >/dev/null 2>&1; then
        result REVIEW "Prohibited snap package from the README: $tok"
        if [[ $RUN_MODE == fast ]]; then sw_queue snap "README-prohibited" "$tok"
        elif ask "Remove snap '$tok'?" y; then fix "Removed snap $tok" snap remove --purge "$tok"; fi
      else
        notinst+=("$tok")
      fi
    done
    ((${#notinst[@]} > 0)) && result OK "README-prohibited names that are not installed: ${notinst[*]}"
    ((${#extra[@]} > 0)) && _software_group "packages the README lists as prohibited" "${extra[@]}"
  fi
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
      if [[ $RUN_MODE == fast ]]; then sw_queue snap "prohibited software" "$s"
      elif ask "Remove snap '$s'?" y; then fix "Removed snap $s" snap remove --purge "$s"; fi
    done
  fi
  if have flatpak; then
    local f
    while read -r f; do
      [[ -z $f ]] && continue
      if grep -Eiq 'transmission|qbittorrent|deluge|nicotine|steam|minetest|supertux|wireshark|teamviewer|anydesk|rustdesk|lutris' <<<"$f"; then
        result REVIEW "Prohibited flatpak app: $f"
        if [[ $RUN_MODE == fast ]]; then sw_queue flatpak "prohibited software" "$f"
        elif ask "Remove flatpak '$f'?" y; then fix "Removed flatpak $f" flatpak uninstall -y --noninteractive "$f"; fi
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
    if [[ $RUN_MODE == fast ]]; then
      FAST_LOOSE=("${loose[@]}")
      say "These are offered in the media and suspicious files batch."
    elif ask "Delete these ${#loose[@]} file(s)?" n strict; then
      fix "Deleted ${#loose[@]} suspicious program files" rm -f -- "${loose[@]}"
    fi
  fi
  [[ $RUN_MODE == fast ]] && batch_run software "Prohibited software" \
    "Packages are purged one at a time after a simulation; anything that would also remove core system packages, or that is on the required/protected list, is refused and reported." \
    batch_apply_software
  return 0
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
  if [[ $RUN_MODE == fast ]]; then
    for p in "${remove[@]}"; do sw_queue apt "$label" "$p"; done
    return
  fi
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
  mapfile -t other < <(find /home /root /srv /opt /tmp /var/tmp /var/www -xdev -type f \( \
      -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' -o -iname '*password*' -o -iname '*passwd*' -o -iname '*creditcard*' \
      -o -iname '*credit_card*' -o -iname '*ssn*' -o -iname '*.kdbx' -o -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*hashes*' \) \
      -not -path '*/.mozilla/*' -not -path '*/.cache/*' -not -path '*/.config/*' -not -path "$WORK_DIR/*" -print 2>/dev/null | sort)

  if [[ $RUN_MODE == fast ]]; then
    FAST_MEDIA=("${media[@]}"); FAST_OTHER=("${other[@]}")
    fast_files_batch
    return 0
  fi
  if [[ ${#media[@]} -eq 0 ]]; then
    result OK "No media files found"
  else
    result REVIEW "Found ${#media[@]} media/torrent file(s)"
    show_list 20 "${media[@]}"
    if ask "Delete ALL ${#media[@]} media/torrent files listed above?" y; then
      fix "Deleted ${#media[@]} media/torrent files" rm -f -- "${media[@]}"
    elif ask "Review them one at a time instead?"; then
      for media_file in "${media[@]}"; do
        if confirm "Delete $media_file ?"; then fix "Deleted $media_file" rm -f -- "$media_file"; fi
      done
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
  settings+=("net.ipv4.tcp_syncookies=1")
  if is_critical router forwarding ip_forward vpn docker; then
    # Routing, VPN and container networking need forwarding; strict reverse-path filtering can break them.
    local -a kept=()
    local s0
    for s0 in "${settings[@]}"; do
      case $s0 in *rp_filter*) ;; *) kept+=("$s0") ;; esac
    done
    settings=("${kept[@]}")
    result OK "README requires forwarding/VPN/Docker: IPv4 forwarding and rp_filter were left unchanged"
  else
    settings+=("net.ipv4.ip_forward=0" "net.ipv6.conf.all.forwarding=0")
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
  elif plan_excluded "Load ${#wrong[@]} kernel setting(s) that are not active yet"; then
    result SKIPPED "Skipped (excluded from the batch): Load ${#wrong[@]} kernel setting(s) that are not active yet"
  else
    run sysctl --system
    local still=()
    for s in "${settings[@]}"; do
      key=${s%%=*}; val=${s#*=}
      local cur; cur=$(sysctl -n "$key" 2>/dev/null) || continue
      [[ $cur == "$val" ]] || still+=("$key")
    done
    if [[ ${#still[@]} -eq 0 ]]; then result CHANGED "Load ${#wrong[@]} kernel setting(s) that are not active yet (loaded with sysctl --system)"
    else result FAILED "Load ${#wrong[@]} kernel setting(s) that are not active yet: some could not be loaded now (${still[*]}) - they apply after a reboot"; fi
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
    if ! id "$u" >/dev/null 2>&1 || { lists_complete && [[ $u != root ]] && ! in_list "$u" $all_auth; }; then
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

  if [[ -d /var/www && $RUN_MODE != fast ]]; then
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
      if lists_complete && ask "Remove '$u' from Samba?" y; then fix "Removed Samba user $u" smbpasswd -x "$u"; fi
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

# ============================================================================
# FAST MODE: batch approvals
#
#   * A batch collects every item of one category, prints the full list, and asks ONCE:
#       y = apply all | n = skip all | r = review one by one (the old per-item prompts)
#       y except NAME,NUMBER,...  = apply all but the named/numbered items
#   * Every item that is applied, skipped or failed is logged and ends up in the summary.
#   * The safeguards stay inside batches: root, the account running the script, the sudo
#     user, the auto-login user and anything required/protected are refused; accounts are
#     removed with plain userdel (home kept); nothing is killed or forced; a failing item
#     is reported and the batch carries on.
#   * "Plan" items come from a silent dry run of an existing section (MODE=audit): the
#     section reports what it WOULD change, the operator approves that list, and the same
#     section is then run for real with its own yes/no questions pre-approved.
# ============================================================================
US=$'\x1f'
BATCH_LEDGER=()             # "batch US STATUS US label US note"
BATCH_ORDER=()
declare -A BATCH_TITLE=()
B_KIND=(); B_KEY=(); B_ALIAS=(); B_LABEL=(); B_PROMPT=(); B_DATA=(); B_DETAIL=(); B_GROUP=()
BATCH_SKIP=(); BATCH_SKIPWHY=()
BATCH_CHOICE=none
BATCH_REASON=""
BATCH_HOMES=()
SVC_UNINSTALL=()
FAST_LOOSE=(); FAST_MEDIA=(); FAST_OTHER=()
PLAN_SECS=(); declare -A PLAN_TITLE=(); PLAN_FINDINGS=()
declare -A FILES_SEEN=()

batch_reset() {
  B_KIND=(); B_KEY=(); B_ALIAS=(); B_LABEL=(); B_PROMPT=(); B_DATA=(); B_DETAIL=(); B_GROUP=()
  BATCH_SKIP=(); BATCH_SKIPWHY=()
  PLAN_SECS=(); PLAN_TITLE=(); PLAN_FINDINGS=()
}

# batch_add KEY "ALIASES" "LABEL" "PROMPT" "DATA" [DETAIL_FN] [GROUP]
#   KEY/ALIASES are the names the operator can use in "y except NAME"; LABEL is the one line shown.
batch_add() {
  B_KIND+=(fn); B_KEY+=("$1"); B_ALIAS+=("${2,,}"); B_LABEL+=("$3")
  B_PROMPT+=("${4:-$3}"); B_DATA+=("${5:-}"); B_DETAIL+=("${6:-}"); B_GROUP+=("${7:-}")
}

# batch_add_plan SLUG "GROUP TITLE" "ALIASES" SECTION_FN "PLANNED CHANGE TEXT"
batch_add_plan() {
  B_KIND+=(plan); B_KEY+=("$1"); B_ALIAS+=("${3,,}"); B_LABEL+=("$5")
  B_PROMPT+=("$5"); B_DATA+=("$4"); B_DETAIL+=(""); B_GROUP+=("$2")
}

# ledger BATCH STATUS LABEL [NOTE]   (STATUS: APPLIED | SKIPPED | FAILED | NONE)
ledger() {
  BATCH_LEDGER+=("$1$US$2$US$3$US${4:-}")
  [[ " ${BATCH_ORDER[*]-} " == *" $1 "* ]] || BATCH_ORDER+=("$1")
  _log "BATCH[$1] $2: $3${4:+ - $4}"
}

# ---------- safeguards -------------------------------------------------------
# Prints why an account must never be touched by a batch (status 0), or nothing (status 1).
batch_account_refusal() {
  local u=$1 reason
  if reason=$(protected_account_reason "$u"); then printf '%s' "$reason"; return 0; fi
  if is_critical "$u"; then printf 'it is on the required/protected list'; return 0; fi
  return 1
}

batch_service_refusal() { # NAME UNITS PKGS
  local IFS=$' \n\t'
  local t
  for t in $1 $2 $3; do
    t=${t%.service}
    case ${t,,} in
      ssh|sshd|openssh-server|ssh.socket) printf 'SSH is never stopped or removed by this script'; return 0 ;;
    esac
    if is_critical "$t" "${t%.socket}"; then printf 'it is on the required/protected list'; return 0; fi
  done
  return 1
}

# ---------- the prompt -------------------------------------------------------
# batch_parse_excludes "mysql, bob 3 5-7"  -> BATCH_SKIP[i]=1 for each match; status 1 if a token matches nothing
batch_parse_excludes() {
  local IFS=$' \n\t'
  local raw=${1//,/ } tok a b i j found n=${#B_KEY[@]}
  local -a bad=()
  for ((i = 0; i < n; i++)); do BATCH_SKIP[i]=0; BATCH_SKIPWHY[i]=""; done
  for tok in $raw; do
    if [[ $tok =~ ^[0-9]+$ ]]; then
      if ((tok >= 1 && tok <= n)); then BATCH_SKIP[tok-1]=1; BATCH_SKIPWHY[tok-1]="excluded by you"; else bad+=("$tok"); fi
    elif [[ $tok =~ ^([0-9]+)-([0-9]+)$ ]]; then
      a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
      if ((a >= 1 && b >= a && b <= n)); then
        for ((j = a; j <= b; j++)); do BATCH_SKIP[j-1]=1; BATCH_SKIPWHY[j-1]="excluded by you"; done
      else bad+=("$tok"); fi
    else
      found=0
      for ((i = 0; i < n; i++)); do
        if [[ ${B_KEY[i],,} == "${tok,,}" ]] || in_list "${tok,,}" ${B_ALIAS[i]}; then
          BATCH_SKIP[i]=1; BATCH_SKIPWHY[i]="excluded by you"; found=1
        fi
      done
      ((found == 1)) || bad+=("$tok")
    fi
  done
  if ((${#bad[@]} > 0)); then
    warn "Not recognised, so NOTHING was applied yet: ${bad[*]} - use the names or numbers shown in the list."
    return 1
  fi
  return 0
}

batch_print_list() {
  local i n=${#B_KEY[@]} lastg="__none__"
  local line
  {
    printf '\n'
    for ((i = 0; i < n; i++)); do
      if [[ ${B_GROUP[i]} != "$lastg" ]]; then
        lastg=${B_GROUP[i]}
        [[ -n $lastg ]] && printf '  -- %s --\n' "$lastg"
      fi
      printf '  %3d) %s\n' "$((i + 1))" "${B_LABEL[i]}"
    done
    printf '\n'
  } | tee -a "$LOG" "$REPORT" | while IFS= read -r line; do
    # the log and the report keep the full text; the screen is shortened to stay readable
    if ((${#line} > 190)); then printf '%s ...\n' "${line:0:186}"; else printf '%s\n' "$line"; fi
  done
}

# batch_ask -> BATCH_CHOICE = all | none | review ; BATCH_SKIP[] filled for "y except ..."
batch_ask() {
  local IFS=$' \n\t'
  local n=${#B_KEY[@]} ans lower i re
  re='^((y|yes)[[:space:]]+)?(except|excluding|but[[:space:]]+not|not)[[:space:]:]+(.+)$'
  for ((i = 0; i < n; i++)); do BATCH_SKIP[i]=0; BATCH_SKIPWHY[i]=""; done
  BATCH_CHOICE=none
  while true; do
    printf '%s  ? %d item(s): y = apply ALL | n = skip ALL | r = review one by one | y except NAME,NUMBER,...  [n]: %s' "$C_YLW" "$n" "$C_RST" >&2
    if ! IFS= read -r ans; then printf '\n' >&2; ans=n; fi
    lower=${ans,,}
    lower=${lower#"${lower%%[![:space:]]*}"}; lower=${lower%"${lower##*[![:space:]]}"}
    case $lower in
      ""|n|no)  BATCH_CHOICE=none;   return 0 ;;
      y|yes)    BATCH_CHOICE=all;    return 0 ;;
      r|review) BATCH_CHOICE=review; return 0 ;;
    esac
    if [[ $lower =~ $re ]]; then
      if batch_parse_excludes "${BASH_REMATCH[4]}"; then BATCH_CHOICE=all; return 0; fi
      continue
    fi
    warn "Answer y, n, r, or 'y except NAME,NUMBER,...' (ranges such as 3-5 work too)."
  done
}

# batch_run NAME "TITLE" "WHY" APPLY_FN   - show the list, ask once, apply, log everything
batch_run() {
  local IFS=$' \n\t'
  local name=$1 title=$2 whytext=$3 apply=$4
  local n=${#B_KEY[@]} i s skipped=0 names=""
  BATCH_TITLE[$name]=$title
  if ((n == 0)); then
    for s in ${PLAN_SECS[@]+"${PLAN_SECS[@]}"}; do plan_replay "$s"; done
    result OK "$title: nothing needs changing"
    ledger "$name" NONE "nothing needs changing"
    batch_reset
    return 0
  fi
  header "BATCH: $title - $n item(s)"
  [[ -n $whytext ]] && why "$whytext"
  batch_print_list
  batch_ask
  if [[ $BATCH_CHOICE == none ]]; then
    for ((i = 0; i < n; i++)); do BATCH_SKIP[i]=1; BATCH_SKIPWHY[i]="declined (you answered n)"; done
  fi
  for ((i = 0; i < n; i++)); do
    if [[ ${BATCH_SKIP[i]} -eq 1 ]]; then
      skipped=$((skipped + 1))
      [[ " $names " == *" ${B_KEY[i]} "* ]] || names="$names ${B_KEY[i]}"
    fi
  done
  if [[ $BATCH_CHOICE == review ]]; then say "Reviewing $n item(s) one at a time."
  elif ((skipped == n)); then say "Skipping all $n item(s)."
  elif ((skipped > 0)); then say "Applying $((n - skipped)) of $n item(s); skipping $skipped (${names# })"
  else say "Applying all $n item(s)."; fi
  batch_execute "$name" "$apply" "$([[ $BATCH_CHOICE == review ]] && echo 1 || echo 0)"
  batch_reset
}

batch_execute() { # NAME APPLY_FN REVIEW(0|1)
  local IFS=$' \n\t'
  local name=$1 apply=$2 review=$3 i s n=${#B_KEY[@]} rc
  local -A secran=()
  for ((i = 0; i < n; i++)); do
    if [[ ${BATCH_SKIP[i]} -eq 1 ]]; then
      result SKIPPED "[$name] ${BATCH_SKIPWHY[i]:-skipped}: ${B_LABEL[i]}"
      ledger "$name" SKIPPED "${B_LABEL[i]}" "${BATCH_SKIPWHY[i]:-skipped}"
      continue
    fi
    if [[ ${B_KIND[i]} == plan ]]; then
      s=${B_DATA[i]}
      [[ -n ${secran[$s]:-} ]] && continue
      secran[$s]=1
      batch_run_section "$name" "$s" "$review" "$i"
      continue
    fi
    if [[ $review -eq 1 ]]; then
      [[ -n ${B_DETAIL[i]} ]] && "${B_DETAIL[i]}" "${B_KEY[i]}"
      if ! confirm "${B_PROMPT[i]}"; then
        result SKIPPED "[$name] declined in review: ${B_LABEL[i]}"
        ledger "$name" SKIPPED "${B_LABEL[i]}" "declined in review"
        continue
      fi
    fi
    BATCH_REASON=""
    if "$apply" "$i"; then rc=0; else rc=$?; fi
    case $rc in
      0) ledger "$name" APPLIED "${B_LABEL[i]}" ;;
      2) ledger "$name" SKIPPED "${B_LABEL[i]}" "${BATCH_REASON:-refused}" ;;
      *) ledger "$name" FAILED  "${B_LABEL[i]}" "${BATCH_REASON:-see $LOG}" ;;
    esac
  done
  # Sections that were planned but never run (all declined / nothing to change): show what they found.
  for s in ${PLAN_SECS[@]+"${PLAN_SECS[@]}"}; do
    [[ -n ${secran[$s]:-} ]] || plan_replay "$s"
  done
}

# batch_run_section NAME SECTION_FN REVIEW FIRST_ITEM_INDEX
#   Runs a planned section for real. Approved batch: its own yes/no questions are pre-approved and
#   items the operator excluded are skipped. Review: the section runs with its normal prompts.
batch_run_section() {
  local name=$1 sec=$2 review=$3 idx=$4 mark j r status text
  local title=${B_GROUP[idx]}
  local -a excl=()
  for ((j = 0; j < ${#B_KEY[@]}; j++)); do
    [[ ${B_KIND[j]} == plan && ${B_DATA[j]} == "$sec" && ${BATCH_SKIP[j]} -eq 1 ]] && excl+=("${B_LABEL[j]}")
  done
  mark=${#RESULTS[@]}
  if [[ $review -eq 1 ]]; then
    if ! confirm "Run '$title' now, with its normal one-by-one prompts?"; then
      for ((j = 0; j < ${#B_KEY[@]}; j++)); do
        [[ ${B_KIND[j]} == plan && ${B_DATA[j]} == "$sec" ]] && ledger "$name" SKIPPED "${B_LABEL[j]}" "declined in review"
      done
      plan_replay "$sec"
      return 0
    fi
    PLAN_EXCLUDE=()
    run_hardening_section "$sec"
  else
    PLAN_EXCLUDE=("${excl[@]+"${excl[@]}"}")
    BATCH_AUTO=1
    run_hardening_section "$sec"
    BATCH_AUTO=0
    PLAN_EXCLUDE=()
  fi
  for r in "${RESULTS[@]:mark}"; do
    status=${r%%|*}; text=${r#*|}; text=${text#*|}
    case $status in
      CHANGED) ledger "$name" APPLIED "$text" ;;
      FAILED)  ledger "$name" FAILED "$text" ;;
    esac
  done
  # Every approved plan item must end up in the ledger: if nothing reported it as changed or
  # failed, say so (for example its prerequisite was excluded or declined).
  local desc found
  for ((j = 0; j < ${#B_KEY[@]}; j++)); do
    [[ ${B_KIND[j]} == plan && ${B_DATA[j]} == "$sec" && ${BATCH_SKIP[j]} -eq 0 ]] || continue
    desc=${B_LABEL[j]%% -> *}; found=0
    for r in "${RESULTS[@]:mark}"; do
      status=${r%%|*}; text=${r#*|}; text=${text#*|}
      [[ $status == CHANGED || $status == FAILED ]] || continue
      [[ $text == "$desc"* ]] && { found=1; break; }
    done
    ((found == 1)) || ledger "$name" SKIPPED "${B_LABEL[j]}" "not applied (a prerequisite was skipped, or it was no longer needed when the batch ran)"
  done
}

# plan_collect SECTION_FN SLUG "Group title" "alias alias"
#   Silent dry run: nothing is written, nothing is printed. Each change the section WOULD make
#   becomes one numbered batch item; its manual-review findings are kept for later.
plan_collect() {
  local fn=$1 slug=$2 title=$3 aliases=$4
  local r status text saved_mode=$MODE saved_section=$CURRENT_SECTION
  local -a saved=("${RESULTS[@]+"${RESULTS[@]}"}") mine=()
  RESULTS=(); MODE=audit; PLAN_CAPTURE=1; BATCH_AUTO=1; PLAN_INSTALLED=()
  run_hardening_section "$fn"
  mine=("${RESULTS[@]+"${RESULTS[@]}"}")
  RESULTS=("${saved[@]+"${saved[@]}"}")
  MODE=$saved_mode; PLAN_CAPTURE=0; BATCH_AUTO=0; PLAN_INSTALLED=()
  CURRENT_SECTION=$saved_section
  PLAN_SECS+=("$fn"); PLAN_TITLE[$fn]=$title
  for r in "${mine[@]+"${mine[@]}"}"; do
    status=${r%%|*}; text=${r#*|}; text=${text#*|}
    case $status in
      CHANGED) batch_add_plan "$slug" "$title" "$aliases" "$fn" "$text" ;;
      REVIEW)  PLAN_FINDINGS+=("$fn$US$text") ;;
    esac
  done
}

# plan_replay SECTION_FN - print the manual-review findings of a section that was not run
plan_replay() {
  local e sec text saved=$CURRENT_SECTION
  for e in ${PLAN_FINDINGS[@]+"${PLAN_FINDINGS[@]}"}; do
    sec=${e%%"$US"*}; text=${e#*"$US"}
    [[ $sec == "$1" ]] || continue
    CURRENT_SECTION=$sec
    result REVIEW "$text"
  done
  CURRENT_SECTION=$saved
}

# ---------- batch: unauthorized accounts --------------------------------------
batch_collect_unauthorized() {
  local IFS=$' \n\t'
  local u uid last home reason
  for u in "$@"; do
    if reason=$(batch_account_refusal "$u"); then
      result REVIEW "User '$u' is NOT in the README, but a batch will not touch it: $reason"
      ledger unauthorized SKIPPED "$u" "refused: $reason"
      continue
    fi
    uid=$(id -u "$u" 2>/dev/null || echo '?')
    home=$(getent passwd "$u" | cut -d: -f6)
    last=""
    have lastlog && last=$(lastlog -u "$u" 2>/dev/null | awk 'NR==2{$1=""; sub(/^ +/,""); print}')
    batch_add "$u" "" \
      "$(printf '%-16s uid %-6s %-22s last login: %s' "$u" "$uid" "human, NOT in README" "${last:-unknown}")" \
      "Delete account '$u' (uid $uid)? Its home directory '$home' is KEPT for forensics." "" show_account_details
  done
}

batch_apply_delete_account() {
  local i=$1 u=${B_KEY[i]} reason cat
  account_exists "$u" || { BATCH_REASON="account no longer exists"; return 2; }
  if reason=$(batch_account_refusal "$u"); then
    BATCH_REASON="refused: $reason"; result REVIEW "Not deleting '$u': $reason."; return 2
  fi
  cat=$(classify_account "$u")
  if [[ $cat != unauthorized-human ]]; then BATCH_REASON="not an unauthorized human account any more ($cat)"; return 2; fi
  delete_account "$u" human batch || return 1
  return 0
}

# Home directories are NEVER part of a batch: one question per directory, as before.
batch_offer_home_removals() {
  local home
  for home in ${BATCH_HOMES[@]+"${BATCH_HOMES[@]}"}; do
    if [[ -d $home && ! -L $home && $home == /home/?* && $home != *..* ]] \
       && ! awk -F: -v h="$home" '$6==h{f=1} END{exit !f}' /etc/passwd; then
      if confirm "Also remove the leftover home directory $home? (keep it if you may need to inspect it)"; then
        fix "Removed home directory $home" rm -rf --one-file-system -- "$home"
      else
        say "Kept $home"
      fi
    fi
  done
  BATCH_HOMES=()
}

# ---------- batch: group and sudo cleanup -------------------------------------
# group_removal_offer MEMBER GROUP CATEGORY PROMPT
group_removal_offer() {
  local m=$1 g=$2 category=$3 prompt=$4 reason
  if [[ $RUN_MODE != fast ]]; then
    if confirm "$prompt"; then fix "Removed $m from group $g" gpasswd -d "$m" "$g"; fi
    return 0
  fi
  if reason=$(batch_account_refusal "$m"); then
    result REVIEW "Not removing '$m' from '$g': $reason. Handle it from a different account if it really is wrong."
    ledger groups SKIPPED "$m: remove from group $g" "refused: $reason"
    return 0
  fi
  case $category in
    system|uid0-extra|root)
      say "'$m' is a $category account: that is always asked one at a time, never in a batch."
      if confirm "$prompt ($category account)"; then fix "Removed $m from group $g" gpasswd -d "$m" "$g"; fi
      return 0 ;;
  esac
  batch_add "$m" "$m:$g $g" \
    "$(printf '%-16s REMOVE from group %-8s (%s)' "$m" "$g" "$category")" "$prompt" "remove|$g"
  return 0
}

group_add_offer() { # USER GROUP
  local u=$1 ag=$2
  if [[ $RUN_MODE != fast ]]; then
    if confirm "Add '$u' to the '$ag' group?"; then fix "Added $u to group $ag" usermod -aG "$ag" "$u"; fi
    return 0
  fi
  batch_add "$u" "$u:$ag $ag" \
    "$(printf '%-16s ADD to group %-8s (authorized administrator without admin rights)' "$u" "$ag")" \
    "Add '$u' to the '$ag' group?" "add|$ag"
}

batch_apply_group() {
  local i=$1 u=${B_KEY[i]} action g reason
  IFS='|' read -r action g <<<"${B_DATA[i]}"
  case $action in
    remove)
      if reason=$(batch_account_refusal "$u"); then
        BATCH_REASON="refused: $reason"; result REVIEW "Not removing '$u' from '$g': $reason"; return 2
      fi
      if [[ ",$(getent group "$g" | cut -d: -f4)," != *",$u,"* ]]; then BATCH_REASON="no longer a member"; return 2; fi
      fix "Removed $u from group $g" gpasswd -d "$u" "$g" || { BATCH_REASON="gpasswd -d failed (see $LOG)"; return 1; } ;;
    add)
      account_exists "$u" || { BATCH_REASON="account does not exist"; return 2; }
      fix "Added $u to group $g" usermod -aG "$g" "$u" || { BATCH_REASON="usermod -aG failed (see $LOG)"; return 1; } ;;
    *) BATCH_REASON="unknown action"; return 1 ;;
  esac
  return 0
}

fast_group_batch() {
  plan_collect sec_sudoers sudoers "Sudo rules (/etc/sudoers, /etc/sudoers.d) - checked with visudo, rolled back on failure" "sudoers sudo rules visudo"
  batch_run groups "Group and sudo cleanup" \
    "Unexpected admin/privileged group memberships are removed and missing authorized administrators are added, together with unsafe sudo rules. root, the account running this script, the sudo user, the auto-login user and required/protected names are never touched; system/service accounts are asked one at a time." \
    batch_apply_group
}

# ---------- batch: services -----------------------------------------------------
# svc_queue ACTION(remove|disable) NAME PKGS UNITS [SOURCE]
svc_queue() {
  local IFS=$' \n\t'
  local action=$1 name=$2 pkgs=$3 units=$4 src=${5:-catalog} state="" u what prompt aliases=""
  for u in $units; do
    aliases="$aliases ${u%.service}"
    [[ $u == *.socket || $u == *.path ]] && continue
    state="$state$u=$(unit_state_str "$u") "
  done
  aliases="$aliases $pkgs"
  if [[ $action == remove ]]; then
    what="REMOVE package(s): $pkgs"; prompt="Remove $name completely ($pkgs)?"
  else
    what="STOP+DISABLE: ${units:-(no systemd unit)}"; prompt="Stop and disable $name?"
  fi
  batch_add "$name" "$aliases" \
    "$(printf '%-18s %-12s %s   [%s]' "$name" "${src%%:*}" "$what" "${state% }")" \
    "$prompt" "$action|$name|$pkgs|$units"
}

# purge_one PKG -> 0 removed | 1 failed | 2 refused. Simulates first; never removes core packages.
purge_one() {
  local p=$1 removed
  if grep -Eq "$PROTECTED_RE" <<<"$p"; then
    BATCH_REASON="refused: '$p' is a protected core package"; result REVIEW "Not removing '$p': it is a protected core package."; return 2
  fi
  removed=$(apt-get -s purge "$p" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}')
  if grep -Eq "$PROTECTED_RE" <<<"$removed"; then
    BATCH_REASON="refused: it would also remove core system packages ($(grep -E "$PROTECTED_RE" <<<"$removed" | head -3 | tr '\n' ' '))"
    result REVIEW "Not removing '$p' automatically: it would also remove core system packages. Remove it by hand if needed."
    return 2
  fi
  if ! fix "Removed $p" apt-get "${APT_OPTS[@]}" purge "$p"; then BATCH_REASON="apt-get purge failed (see $LOG)"; return 1; fi
  return 0
}

batch_apply_service() {
  local IFS=$' \n\t'
  local i=$1 action name pkgs units p rc=0 r
  IFS='|' read -r action name pkgs units <<<"${B_DATA[i]}"
  if r=$(batch_service_refusal "$name" "$units" "$pkgs"); then
    BATCH_REASON="refused: $r"; result REVIEW "Not touching service '$name': $r"; return 2
  fi
  case $action in
    remove|uninstall)
      for p in $pkgs; do
        purge_one "$p"; r=$?
        case $r in 1) rc=1 ;; 2) [[ $rc -eq 0 ]] && rc=2 ;; esac
      done
      return $rc ;;
    disable)
      if [[ -n $units ]]; then disable_unit $units; rc=$?
      else result OK "'$name' has no systemd unit to stop"; fi
      if ((rc == 0)) && [[ -n $pkgs ]]; then SVC_UNINSTALL+=("$name|$pkgs"); fi
      return $rc ;;
  esac
  BATCH_REASON="unknown action"; return 1
}

svc_flush() {
  local e name pkgs
  batch_run services "Services not marked as required" \
    "Every service below is NOT on your required list. Required/protected services and SSH are never listed or touched. Packages are only removed for the 'REMOVE' lines (insecure services such as telnet)." \
    batch_apply_service
  if ((${#SVC_UNINSTALL[@]} > 0)); then
    batch_reset
    for e in "${SVC_UNINSTALL[@]}"; do
      name=${e%%|*}; pkgs=${e#*|}
      batch_add "$name" "$pkgs" "$(printf '%-18s UNINSTALL package(s): %s' "$name" "$pkgs")" \
        "Also uninstall $name ($pkgs)?" "uninstall|$name|$pkgs|"
    done
    SVC_UNINSTALL=()
    batch_run services-uninstall "Uninstall the packages of the services just disabled (optional)" \
      "These services are already stopped and disabled. Uninstalling them is optional; answer n to keep the packages." \
      batch_apply_service
  fi
}

# ---------- batch: prohibited software -------------------------------------------
sw_queue() { # KIND(apt|snap|flatpak) CATEGORY NAME
  batch_add "$3" "$1:$3" "$(printf '%-8s %-34s %s' "[$1]" "$2" "$3")" "Remove $1 package '$3' ($2)?" "$1|$3"
}

batch_apply_software() {
  local i=$1 kind name
  IFS='|' read -r kind name <<<"${B_DATA[i]}"
  if is_critical "$name"; then
    BATCH_REASON="refused: it is on the required/protected list"; result REVIEW "Not removing '$name': it is on the required/protected list."; return 2
  fi
  case $kind in
    apt) purge_one "$name"; return $? ;;
    snap)
      fix "Removed snap $name" snap remove --purge "$name" || { BATCH_REASON="snap remove failed (see $LOG)"; return 1; } ;;
    flatpak)
      fix "Removed flatpak $name" flatpak uninstall -y --noninteractive "$name" || { BATCH_REASON="flatpak uninstall failed (see $LOG)"; return 1; } ;;
    *) BATCH_REASON="unknown kind"; return 1 ;;
  esac
  return 0
}

# ---------- batch: media and suspicious files -------------------------------------
find_webshells() {
  [[ -d /var/www ]] || return 0
  grep -rlE --include='*.php*' '(eval|assert)[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13|\$_(GET|POST|REQUEST|COOKIE))|(shell_exec|passthru|system|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)' /var/www 2>/dev/null
}

files_queue() { # KIND PATH
  local kind=$1 f=$2 owner
  [[ -n $f ]] || return 0
  [[ -n ${FILES_SEEN[$f]:-} ]] && return 0
  FILES_SEEN[$f]=1
  owner=$(stat -c %U -- "$f" 2>/dev/null || echo '?')
  batch_add "$f" "$(basename -- "$f")" "$(printf '%-10s %s  (owner %s)' "[$kind]" "$f" "$owner")" "Delete $f ?" "$kind"
}

fast_files_batch() {
  local IFS=$' \n\t'
  local f
  local -a shells=()
  FILES_SEEN=()
  batch_reset
  mapfile -t shells < <(find_webshells)
  ((${#FAST_MEDIA[@]} > 0))  && result REVIEW "Found ${#FAST_MEDIA[@]} media/torrent file(s)"
  ((${#FAST_LOOSE[@]} > 0))  && result REVIEW "Found ${#FAST_LOOSE[@]} hacking-tool file(s) outside the package system"
  ((${#FAST_OTHER[@]} > 0))  && result REVIEW "Found ${#FAST_OTHER[@]} file(s) that may hold stolen data or passwords - open and check each one"
  if ((${#shells[@]} > 0)); then
    result REVIEW "Found ${#shells[@]} possible web shell file(s) in /var/www"
    if is_critical apache apache2 httpd nginx web webserver http https php; then
      warn "The README requires a web server: check the web-shell entries before approving them."
    fi
  fi
  for f in "${shells[@]}";      do files_queue webshell "$f"; done
  for f in "${FAST_LOOSE[@]}";  do files_queue tool "$f"; done
  for f in "${FAST_MEDIA[@]}";  do files_queue media "$f"; done
  for f in "${FAST_OTHER[@]}";  do files_queue data "$f"; done
  FAST_LOOSE=(); FAST_MEDIA=(); FAST_OTHER=()
  batch_run files "Media and suspicious files" \
    "Plain 'rm' of single files (never a directory). Answer the FORENSICS QUESTIONS first - they sometimes ask about these files. 'data' entries (password lists, captures) and 'webshell' entries deserve a look before you approve them." \
    batch_apply_file
}

batch_apply_file() {
  local i=$1 f=${B_KEY[i]} kind=${B_DATA[i]}
  if [[ ! -e $f && ! -L $f ]]; then BATCH_REASON="no longer exists"; return 2; fi
  if [[ -d $f && ! -L $f ]]; then BATCH_REASON="is a directory - not removed"; return 2; fi
  if grep -Eq "$CP_PROTECT_RE" <<<"$f"; then BATCH_REASON="refused: matches the required/protected list"; result REVIEW "Not deleting $f: matches the required/protected list."; return 2; fi
  fix "Deleted $kind file $f" rm -f -- "$f" || { BATCH_REASON="rm failed (see $LOG)"; return 1; }
  return 0
}

# ---------- batch: safe configuration ------------------------------------------------
fast_safe_config() {
  batch_reset
  header "Safe configuration"
  say "Checking what would change. Nothing is modified during this check."
  plan_collect sec_password_extras password "Password policy (login.defs, pwquality, PAM)" "login.defs pwquality pam chage aging passwords nullok"
  plan_collect sec_lockout_extras  lockout  "Account lockout (PAM faillock)" "faillock pam"
  plan_collect sec_kernel          sysctl   "Kernel and network settings (sysctl, core dumps)" "kernel network core limits"
  plan_collect sec_permissions     permissions "File permissions (system files, home folders, world-writable, SUID/SGID, capabilities)" "perms suid sgid files"
  plan_collect sec_logging         logging  "Logging and auditing (rsyslog, auditd)" "auditd rsyslog audit"
  plan_collect sec_apparmor        apparmor "AppArmor" "aa"
  plan_collect sec_desktop         desktop  "Login screen, screen lock and removable media" "screenlock dconf lightdm gdm usb automount"
  batch_run safeconfig "Safe configuration" \
    "Every change is backed up first, validated where a validator exists, and rolled back if validation fails. Exclude one change by its number, or a whole group by its name (password, lockout, sysctl, permissions, logging, apparmor, desktop)." \
    true
}

# ---------- batch: updates -------------------------------------------------------------
fast_updates() {
  local sim inst rem
  batch_reset
  header "Updates"
  say "Checking APT sources, security-update settings and pending upgrades. Nothing is modified during this check."
  plan_collect sec_updates_extras updates "APT sources and automatic security updates" "apt sources unattended-upgrades holds snap"
  sim=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null || true)
  inst=$(awk '/^Inst /{n++} END{print n+0}' <<<"$sim")
  rem=$(awk '/^Remv /{n++} END{print n+0}' <<<"$sim")
  if ((rem > 0)); then
    warn "The upgrade would REMOVE $rem package(s): $(awk '/^Remv /{print $2}' <<<"$sim" | head -10 | tr '\n' ' ')- apt will ask you to confirm that part."
  fi
  batch_add upgrade "upgrade apt full-upgrade packages" \
    "Package upgrade: apt-get update, then full-upgrade ($inst package(s) to install/upgrade and $rem to remove per the current package lists; local config files are kept)" \
    "Run apt update and apt full-upgrade now?" "$rem" "" "Package upgrade"
  batch_run updates "Updates (APT sources, security-update settings, package upgrade)" \
    "One approval for the APT trust/automatic-update settings and the package upgrade. Packages are never removed silently: if the upgrade wants to remove any, apt asks you itself." \
    batch_apply_upgrade
}

batch_apply_upgrade() {
  local i=$1 cmd=full-upgrade help rem rc
  help=$(apt-get --help 2>&1 || true)
  [[ $help == *full-upgrade* ]] || cmd=dist-upgrade
  if ! apt_update_once; then BATCH_REASON="apt-get update failed (check connectivity)"; return 1; fi
  rem=$(apt-get -s "$cmd" 2>/dev/null | awk '/^Remv /{n++} END{print n+0}')
  if ((rem > 0)); then
    warn "apt wants to REMOVE $rem package(s) in this upgrade - answer apt's own question to continue or stop."
    apt-get -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$cmd"
    rc=$?
  else
    apt-get "${APT_OPTS[@]}" "$cmd" 2>&1 | tee -a "$LOG"
    rc=${PIPESTATUS[0]}
  fi
  if ((rc == 0)); then result CHANGED "Package upgrade completed (apt-get $cmd)"; return 0; fi
  result FAILED "Package upgrade ended with status $rc (see $LOG)"
  BATCH_REASON="apt-get $cmd exited with status $rc"
  return 1
}

# ---------- mode switch, flows, summary ------------------------------------------------
choose_run_mode() {
  local ans
  header "How should approvals be asked?"
  say "FAST    - changes are grouped into a few batch approvals. Each batch prints every item first, then you answer once: y (all), n (none), r (review one by one) or 'y except NAME,NUMBER'."
  say "CAREFUL - one prompt per item, exactly like the original script."
  say "In BOTH modes these are always asked one at a time: deleting an extra UID-0 account, removing a home directory, enabling the firewall, and anything about a system or service account."
  while true; do
    if ! prompt_into ans "Run mode: fast or careful" "fast"; then
      RUN_MODE=careful
      warn "No input available - using CAREFUL mode."
      break
    fi
    case ${ans,,} in
      f|fast|1)    RUN_MODE=fast;    break ;;
      c|careful|2) RUN_MODE=careful; break ;;
      *) warn "Type fast or careful." ;;
    esac
  done
  result OK "Approval mode: $RUN_MODE"
}

run_fast_flow() {
  say "FAST mode: changes are approved in batches. Every batch lists its items before asking."
  run_hardening_section sec_users
  run_hardening_section fast_safe_config
  run_hardening_section configure_ufw
  if confirm "Apply SSH server hardening (SSH stays running; every edit is validated with sshd -t and rolled back on failure)?"; then
    run_hardening_section sec_ssh
  fi
  run_hardening_section fast_updates
  run_hardening_section sec_services
  run_hardening_section sec_software
  run_hardening_section sec_files
  if confirm "Run the backdoor and persistence review (cron, PAM, startup, suspicious files)? Its findings are still approved one at a time."; then
    run_hardening_section sec_backdoors
  fi
  if confirm "Harden the application services you marked as required?"; then
    run_hardening_section sec_apps
  fi
  if confirm "Review Firefox security preferences and policies?"; then
    run_hardening_section sec_browser
  fi
}

# CAREFUL mode: one prompt per item - this is the original flow, unchanged.
run_careful_flow() {
  if confirm "Run the account and group review (compares accounts with your README lists; offers to delete unauthorized accounts)?"; then
    run_hardening_section sec_users
  fi

  if confirm "Apply the password policy (length, aging, history, complexity, nullok) using your answers?"; then
    run_hardening_section sec_password_extras
  fi
  if confirm "Configure account lockout (${LOCK_DENY:-unchanged} failed attempts / ${LOCK_MINUTES:-unchanged} minutes)?"; then
    run_hardening_section sec_lockout_extras
  fi

  if confirm "Apply kernel and network hardening (IPv4 forwarding is kept if the README requires it)?"; then
    run_hardening_section sec_kernel
  fi
  run_hardening_section configure_ufw

  if confirm "Apply SSH server hardening (SSH stays running; every edit is validated with sshd -t and rolled back on failure)?"; then
    run_hardening_section sec_ssh
  fi

  if confirm "Check APT sources, package trust and automatic security updates?"; then
    run_hardening_section sec_updates_extras
  fi
  run_hardening_section update_packages

  if confirm "Review installed services against your required list (asks before each disable or removal)?"; then
    run_hardening_section sec_services
  fi
  if confirm "Search for prohibited packages (built-in categories plus the names you entered) and manually copied tools?"; then
    run_hardening_section sec_software
  fi
  if confirm "Search for media, torrents, packet captures and password-list files?"; then
    run_hardening_section sec_files
  fi
  if confirm "Audit and correct important system, home-directory and special-file permissions?"; then
    run_hardening_section sec_permissions
  fi
  if confirm "Audit sudoers rules and remove unsafe privilege grants?"; then
    run_hardening_section sec_sudoers
  fi
  if confirm "Run the backdoor and persistence review (cron, PAM, startup, suspicious files)?"; then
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
  if confirm "Harden the application services you marked as required?"; then
    run_hardening_section sec_apps
  fi
  if confirm "Review Firefox security preferences and policies?"; then
    run_hardening_section sec_browser
  fi
}


batch_summary_text() { # CAP (0 = list everything)
  local cap=$1 b e batch st label note shown label_status
  local -A cnt=()
  printf '\n===== BATCH SUMMARY =====\n'
  if ((${#BATCH_ORDER[@]} == 0)); then printf 'No batch approvals were used.\n'; return 0; fi
  for b in "${BATCH_ORDER[@]}"; do
    cnt=()
    for e in "${BATCH_LEDGER[@]}"; do
      IFS=$US read -r batch st label note <<<"$e"
      [[ $batch == "$b" ]] && cnt[$st]=$(( ${cnt[$st]:-0} + 1 ))
    done
    printf '\n%s\n  changed: %d   skipped: %d   failed: %d\n' "${BATCH_TITLE[$b]:-$b}" \
      "${cnt[APPLIED]:-0}" "${cnt[SKIPPED]:-0}" "${cnt[FAILED]:-0}"
    [[ -n ${cnt[NONE]:-} ]] && printf '  nothing needed changing\n'
    for st in FAILED SKIPPED APPLIED; do
      shown=0
      for e in "${BATCH_LEDGER[@]}"; do
        IFS=$US read -r batch label_status label note <<<"$e"
        [[ $batch == "$b" && $label_status == "$st" ]] || continue
        if ((cap > 0 && shown >= cap)); then continue; fi
        shown=$((shown + 1))
        printf '    %-8s %s%s\n' "$([[ $st == APPLIED ]] && echo CHANGED || echo "$st")" "$label" "${note:+ - $note}"
      done
      if ((cap > 0 && ${cnt[$st]:-0} > cap)); then
        printf '    ... %d more %s (full list in %s)\n' "$(( ${cnt[$st]} - cap ))" "$st" "$REPORT"
      fi
    done
  done
}

print_batch_summary() {
  batch_summary_text 30 | tee -a "$LOG"
  batch_summary_text 0 >>"$REPORT"
}

show_run_plan() {
  header "What this run will use (all of it came from you)"
  say "Authorized administrators : ${AUTHORIZED_ADMINS:-none / not given}"
  say "Authorized standard users : ${AUTHORIZED_USER_LIST:-none / not given}"
  say "Required services/software: ${CRITICAL_SERVICES:-none selected}"
  say "Extra firewall ports      : ${EXTRA_PORTS:-none}"
  say "Prohibited packages       : ${EXTRA_PROHIBITED:-none entered (built-in categories are still scanned)}"
  say "Password policy           : length ${PW_MINLEN:-unchanged}, age ${PW_MIN_DAYS:-unchanged}-${PW_MAX_DAYS:-unchanged} days, warn ${PW_WARN_DAYS:-unchanged}, history ${PW_HISTORY:-unchanged}, complexity $([[ $PW_COMPLEX -eq 1 ]] && echo on || echo off)"
  say "Lockout                   : ${LOCK_DENY:-unchanged} failed logins / ${LOCK_MINUTES:-unchanged} minutes"
  say "SSH                       : root login ${SSH_ROOT_LOGIN}, password auth ${SSH_PASSWORD_AUTH}, forwarding $([[ $SSH_ALLOW_FORWARDING -eq 1 ]] && echo kept || echo disabled)"
  say "IPv4 forwarding           : $(is_critical router forwarding ip_forward vpn docker && echo 'kept (README requires it)' || echo 'will be disabled')"
  say "Approval mode            : $RUN_MODE"
  say "Account running this script (never deleted): $ACTIVE_USER"
}

main() {
  require_root
  : >"$REPORT"
  chmod 600 "$REPORT"
  say "Starting the Linux hardening helper - Version 3 (final.sh). Nothing about this image is assumed; you will be asked."
  say "Log: $LOG"
  say "Backups: $BACKUP_DIR"
  detect_os
  detect_active_user
  say "Detected system: $OS_NAME; desktop: ${DESKTOP:-none}; display manager: ${DISPLAY_MANAGER:-none}; running as: $ACTIVE_USER"
  if ! have apt-get || ! have dpkg-query; then
    err "apt-get/dpkg were not found. This script supports APT-based systems (Debian, Ubuntu, Linux Mint) only."
    exit 1
  fi
  if [[ $IS_MINT -eq 0 && $IS_DEBIAN -eq 0 && $IS_UBUNTU -eq 0 ]]; then
    warn "This script targets Debian, Linux Mint and Ubuntu. '$OS_NAME' may not use the expected package or configuration paths."
    if ! confirm "Continue on this unrecognized distribution?"; then
      say "Cancelled on an unsupported distribution."
      exit 1
    fi
  fi
  capability_report

  warn "Reminders (check them against THIS image's README):"
  warn "1) Read all desktop forensics questions before changing the image."
  warn "2) Do not stop or remove anything the README says is required (you will list it shortly)."
  warn "3) Do not change timezone/date/time."
  warn "4) Do not change the primary auto-login user's password."

  if ! confirm "Continue with the hardening steps?"; then
    say "Cancelled without making changes."
    exit 0
  fi

  choose_run_mode

  run_hardening_section snapshot_state
  run_hardening_section collect_readme_info
  run_hardening_section collect_policy_settings
  run_hardening_section collect_special_requirements
  run_hardening_section select_required_services
  show_run_plan
  if ! confirm "Proceed using these answers?"; then
    say "Cancelled without making changes. Run the script again to re-enter the answers."
    exit 0
  fi

  if [[ $RUN_MODE == fast ]]; then
    run_fast_flow
  else
    run_careful_flow
  fi

  run_hardening_section run_read_only_audits
  print_final_summary
  if [[ $RUN_MODE == fast ]]; then run_hardening_section print_batch_summary; fi

  say "Finished. Review the log, the report and the backup directory:"
  say "$LOG"
  say "$REPORT"
  say "$BACKUP_DIR"
  warn "Manually verify the CyberPatriot Scoring Report and every README requirement."
}

main "$@"

