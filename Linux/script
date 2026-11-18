#!/usr/bin/env bash
# ==============================================================================
# CyberPatriot Unified Linux Hardening & Auditing Script (Debian & Linux Mint)
# ==============================================================================
# Purpose : Modular, idempotent security auditing and remediation framework
#           tailored for CyberPatriot Debian and Linux Mint competition images.
# Usage   : sudo ./cp_harden.sh [--audit | --apply]
# ==============================================================================

set -uo pipefail

# ------------------------------------------------------------------------------
# Global State & Constants
# ------------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/cp_config.env"
TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
LOG_FILE="/var/log/cp_hardening_${TIMESTAMP}.log"
BACKUP_DIR="/root/cp_backups/${TIMESTAMP}"
MEDIA_REPORT="/var/log/cp_media_found.txt"

MODE="audit"
OS_TYPE=""
OS_CODENAME=""
UPSTREAM_CODENAME=""

# Dynamic image-specific arrays/strings populated from cp_config.env or prompt
AUTHORIZED_ADMINS=""
AUTHORIZED_USERS=""
CRITICAL_SERVICES=""
ALLOWED_PORTS=""
PROHIBITED_PACKAGES=""

# Tracking arrays for final executive summary
declare -a FIXED_ITEMS=()
declare -a WARN_ITEMS=()
declare -a ERROR_ITEMS=()
declare -A BACKED_UP_FILES=()

# Terminal color codes (disabled automatically if not attached to a TTY)
if [[ -t 1 ]]; then
    C_RESET="\033[0m"
    C_INFO="\033[1;34m"
    C_WARN="\033[1;33m"
    C_FIXED="\033[1;32m"
    C_ERROR="\033[1;31m"
    C_BOLD="\033[1m"
else
    C_RESET=""
    C_INFO=""
    C_WARN=""
    C_FIXED=""
    C_ERROR=""
    C_BOLD=""
fi

# ------------------------------------------------------------------------------
# Logging & Backup Helpers
# ------------------------------------------------------------------------------
log_info() {
    local msg="$1"
    printf "%b[INFO]%b  %s\n" "$C_INFO" "$C_RESET" "$msg"
}

log_warn() {
    local msg="$1"
    WARN_ITEMS+=("$msg")
    printf "%b[WARN]%b  %s\n" "$C_WARN" "$C_RESET" "$msg"
}

log_fixed() {
    local msg="$1"
    FIXED_ITEMS+=("$msg")
    printf "%b[FIXED]%b %s\n" "$C_FIXED" "$C_RESET" "$msg"
}

log_error() {
    local msg="$1"
    ERROR_ITEMS+=("$msg")
    printf "%b[ERROR]%b %s\n" "$C_ERROR" "$C_RESET" "$msg" >&2
}

# Preserve original configuration files under /root/cp_backups/<timestamp>/
# before modifying them in --apply mode. Each file is backed up at most once.
backup_file() {
    local target="$1"
    if [[ "$MODE" != "apply" ]]; then
        return 0
    fi
    if [[ -e "$target" && -z "${BACKED_UP_FILES[$target]+x}" ]]; then
        mkdir -p "$BACKUP_DIR" 2>/dev/null || true
        if cp --parents -a "$target" "$BACKUP_DIR/" 2>/dev/null; then
            BACKED_UP_FILES["$target"]=1
            log_info "Backed up ${target} -> ${BACKUP_DIR}${target}"
        else
            log_warn "Could not back up ${target} before modification."
        fi
    fi
}

# Helper: Check if an item exists in a space-separated list
in_list() {
    local needle="$1"
    local haystack="$2"
    local item
    for item in $haystack; do
        if [[ "$item" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

# Helper: Check if a service (or common unit alias) is protected in CRITICAL_SERVICES
is_critical_service() {
    local svc="$1"
    svc="${svc%.service}"
    local crit
    for crit in $CRITICAL_SERVICES; do
        crit="${crit%.service}"
        if [[ "$svc" == "$crit" ]]; then
            return 0
        fi
        case "$crit" in
            ssh|sshd)
                [[ "$svc" == "ssh" || "$svc" == "sshd" ]] && return 0
                ;;
            apache2|httpd)
                [[ "$svc" == "apache2" || "$svc" == "httpd" ]] && return 0
                ;;
            mysql|mariadb)
                [[ "$svc" == "mysql" || "$svc" == "mariadb" ]] && return 0
                ;;
            samba|smbd|nmbd)
                [[ "$svc" == "samba" || "$svc" == "smbd" || "$svc" == "nmbd" ]] && return 0
                ;;
            ftp|vsftpd|proftpd)
                [[ "$svc" == "vsftpd" || "$svc" == "proftpd" ]] && return 0
                ;;
            cups|cupsd)
                [[ "$svc" == "cups" || "$svc" == "cups-browsed" ]] && return 0
                ;;
        esac
    done
    return 1
}

# Helper: Idempotently update or append a whitespace-separated key-value directive
# (e.g., /etc/login.defs, /etc/ssh/sshd_config)
set_space_kv() {
    local file="$1"
    local key="$2"
    local value="$3"

    backup_file "$file"
    if grep -Eq "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+" "$file"; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+.*|${key} ${value}|" "$file"
    else
        printf "\n%s %s\n" "$key" "$value" >> "$file"
    fi
}

# Helper: Idempotently update or append an '=' separated key-value directive
# (e.g., /etc/security/pwquality.conf, /etc/sysctl.conf)
set_equals_kv() {
    local file="$1"
    local key="$2"
    local value="$3"

    backup_file "$file"
    if grep -Eq "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=" "$file"; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|" "$file"
    else
        printf "\n%s = %s\n" "$key" "$value" >> "$file"
    fi
}

# ------------------------------------------------------------------------------
# Guardrails, CLI Parsing, OS Detection & Dynamic Configuration
# ------------------------------------------------------------------------------
usage() {
    cat <<EOF
Usage: sudo $0 [--audit | --apply]

Options:
  --audit   Inspect system and report vulnerabilities without changing files (default).
  --apply   Apply hardening remediations, create timestamped backups, and log changes.
  -h, --help Show this help message.
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --audit)
                MODE="audit"
                shift
                ;;
            --apply)
                MODE="apply"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                printf "[ERROR] Unknown argument: %s\n" "$1" >&2
                usage
                exit 1
                ;;
        esac
    done
}

check_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        printf "[ERROR] This script must be executed with root privileges (e.g., sudo %s --%s).\n" "$0" "$MODE" >&2
        exit 1
    fi
}

setup_logging() {
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    touch "$LOG_FILE" 2>/dev/null || {
        printf "[ERROR] Unable to create log file at %s\n" "$LOG_FILE" >&2
        exit 1
    }
    chmod 640 "$LOG_FILE" 2>/dev/null || true

    # Pipe all subsequent stdout and stderr to both console and log file
    exec > >(tee -a "$LOG_FILE") 2>&1

    log_info "=================================================================="
    log_info "CyberPatriot Linux Hardening Framework started at $(date)"
    log_info "Execution Mode : ${MODE^^}"
    log_info "Log File       : ${LOG_FILE}"
    if [[ "$MODE" == "apply" ]]; then
        log_info "Backup Dir     : ${BACKUP_DIR}"
    fi
    log_info "=================================================================="
    log_warn "REMINDER: Read and answer all Desktop Forensics Questions BEFORE running --apply!"
}

detect_os() {
    if [[ ! -r /etc/os-release ]]; then
        log_error "/etc/os-release not found. Cannot determine target operating system."
        exit 1
    fi

    # shellcheck disable=SC1091
    source /etc/os-release

    local id_lower="${ID,,}"
    local id_like_lower="${ID_LIKE,,}"
    local name_lower="${NAME,,}"

    if [[ "$id_lower" == "linuxmint" || "$name_lower" == *"linux mint"* ]]; then
        OS_TYPE="Mint"
        OS_CODENAME="${VERSION_CODENAME:-virginia}"
        if [[ -r /etc/upstream-release/lsb-release ]]; then
            UPSTREAM_CODENAME="$(awk -F= '/^DISTRIB_CODENAME=/{print $2}' /etc/upstream-release/lsb-release | tr -d '"')"
        fi
        UPSTREAM_CODENAME="${UPSTREAM_CODENAME:-${UBUNTU_CODENAME:-jammy}}"
    elif [[ "$id_lower" == "debian" || "$id_like_lower" == *"debian"* ]]; then
        OS_TYPE="Debian"
        OS_CODENAME="${VERSION_CODENAME:-bookworm}"
        UPSTREAM_CODENAME="$OS_CODENAME"
    else
        log_error "Unsupported OS detected (ID=${ID:-unknown}). This script supports Debian and Linux Mint only."
        exit 1
    fi

    log_info "Detected OS_TYPE=${OS_TYPE} (Release: ${PRETTY_NAME:-$OS_TYPE}, Codename: ${OS_CODENAME})"
}

load_or_prompt_config() {
    if [[ -f "$CONFIG_FILE" ]]; then
        log_info "Loading image-specific parameters from ${CONFIG_FILE}"
        # shellcheck disable=SC1090
        source "$CONFIG_FILE"
    else
        log_warn "Configuration file ${CONFIG_FILE} not found. Entering interactive setup."
        printf "\nEnter space-separated values from the CyberPatriot README:\n" > /dev/tty

        read -rp "1. AUTHORIZED_ADMINS (e.g., alice bob): " AUTHORIZED_ADMINS < /dev/tty
        read -rp "2. AUTHORIZED_USERS (standard non-admin users, e.g., charlie dave): " AUTHORIZED_USERS < /dev/tty
        read -rp "3. CRITICAL_SERVICES (services to NEVER disable, e.g., ssh apache2): " CRITICAL_SERVICES < /dev/tty
        read -rp "4. ALLOWED_PORTS (ports to allow in UFW, e.g., 22 80 443): " ALLOWED_PORTS < /dev/tty
        read -rp "5. PROHIBITED_PACKAGES (extra packages to purge, e.g., zangband doona): " PROHIBITED_PACKAGES < /dev/tty

        # Persist configuration for repeatable --audit -> --apply runs
        cat > "$CONFIG_FILE" <<EOF
# Auto-generated CyberPatriot image configuration (${TIMESTAMP})
AUTHORIZED_ADMINS="${AUTHORIZED_ADMINS}"
AUTHORIZED_USERS="${AUTHORIZED_USERS}"
CRITICAL_SERVICES="${CRITICAL_SERVICES}"
ALLOWED_PORTS="${ALLOWED_PORTS}"
PROHIBITED_PACKAGES="${PROHIBITED_PACKAGES}"
EOF
        chmod 600 "$CONFIG_FILE" 2>/dev/null || true
        log_info "Saved configuration to ${CONFIG_FILE} for future runs."
    fi

    # Normalize whitespace
    AUTHORIZED_ADMINS="$(echo "${AUTHORIZED_ADMINS:-}" | xargs)"
    AUTHORIZED_USERS="$(echo "${AUTHORIZED_USERS:-}" | xargs)"
    CRITICAL_SERVICES="$(echo "${CRITICAL_SERVICES:-}" | xargs)"
    ALLOWED_PORTS="$(echo "${ALLOWED_PORTS:-}" | xargs)"
    PROHIBITED_PACKAGES="$(echo "${PROHIBITED_PACKAGES:-}" | xargs)"

    if [[ -z "$AUTHORIZED_ADMINS" ]]; then
        log_error "AUTHORIZED_ADMINS is empty! Refusing to proceed to prevent locking out all administrators."
        exit 1
    fi

    log_info "Configured Admins   : ${AUTHORIZED_ADMINS}"
    log_info "Configured Users    : ${AUTHORIZED_USERS:-<none>}"
    log_info "Critical Services   : ${CRITICAL_SERVICES:-<none>}"
    log_info "Allowed UFW Ports   : ${ALLOWED_PORTS:-<none>}"
    log_info "Extra Prohibited Pkg: ${PROHIBITED_PACKAGES:-<none>}"
}

# ------------------------------------------------------------------------------
# Module A: User & Account Auditing (audit_and_manage_users)
# ------------------------------------------------------------------------------
audit_and_manage_users() {
    log_info "--- [Module A] User & Account Auditing ---"

    local all_authorized="${AUTHORIZED_ADMINS} ${AUTHORIZED_USERS}"
    local user uid

    # 1. Inspect existing human users (UID >= 1000 and UID != 65534)
    while IFS=: read -r user _ uid _ _ _ _; do
        if [[ "$uid" -ge 1000 && "$uid" -ne 65534 ]]; then
            if ! in_list "$user" "$all_authorized"; then
                log_warn "Unauthorized human account detected: '${user}' (UID ${uid})"
                if [[ "$MODE" == "apply" ]]; then
                    passwd -l "$user" >/dev/null 2>&1 || true
                    log_fixed "Locked unauthorized account '${user}'."
                    local confirm_del="n"
                    read -rp "Delete unauthorized user '${user}' and home directory? [y/N]: " confirm_del < /dev/tty || true
                    if [[ "${confirm_del,,}" == "y" || "${confirm_del,,}" == "yes" ]]; then
                        if deluser --remove-home "$user" >/dev/null 2>&1; then
                            log_fixed "Deleted unauthorized user '${user}' and home directory."
                        else
                            log_error "Failed to delete user '${user}' (account remains locked)."
                        fi
                    else
                        log_info "Retained '${user}' in locked state per operator choice."
                    fi
                fi
                continue
            fi

            # Enforce sudo/adm group membership for authorized accounts
            if in_list "$user" "$AUTHORIZED_ADMINS"; then
                if ! id -nG "$user" 2>/dev/null | grep -qw "sudo"; then
                    log_warn "Authorized admin '${user}' is missing from 'sudo' group."
                    if [[ "$MODE" == "apply" ]]; then
                        usermod -aG sudo "$user" && log_fixed "Added '${user}' to 'sudo' group."
                    fi
                fi
            else
                if id -nG "$user" 2>/dev/null | grep -qw "sudo"; then
                    log_warn "Standard user '${user}' has unauthorized 'sudo' privileges."
                    if [[ "$MODE" == "apply" ]]; then
                        gpasswd -d "$user" sudo >/dev/null 2>&1 && log_fixed "Removed '${user}' from 'sudo' group."
                    fi
                fi
                if id -nG "$user" 2>/dev/null | grep -qw "adm"; then
                    log_warn "Standard user '${user}' has unauthorized 'adm' privileges."
                    if [[ "$MODE" == "apply" ]]; then
                        gpasswd -d "$user" adm >/dev/null 2>&1 && log_fixed "Removed '${user}' from 'adm' group."
                    fi
                fi
            fi

            # Enforce password aging policy on existing authorized users
            local max_days min_days warn_days
            max_days="$(chage -l "$user" 2>/dev/null | awk -F: '/Maximum number of days/{gsub(/ /,"",$2); print $2}')"
            min_days="$(chage -l "$user" 2>/dev/null | awk -F: '/Minimum number of days/{gsub(/ /,"",$2); print $2}')"
            warn_days="$(chage -l "$user" 2>/dev/null | awk -F: '/Number of days of warning/{gsub(/ /,"",$2); print $2}')"

            if [[ "$max_days" != "90" || "$min_days" != "7" || "$warn_days" != "14" ]]; then
                log_warn "User '${user}' password aging non-compliant (Max=${max_days}, Min=${min_days}, Warn=${warn_days})."
                if [[ "$MODE" == "apply" ]]; then
                    chage -M 90 -m 7 -W 14 "$user" && log_fixed "Applied password aging (90/7/14) to '${user}'."
                fi
            fi
        fi
    done < /etc/passwd

    # 2. Check for missing authorized users and create if configured in --apply mode
    for user in $all_authorized; do
        if ! id "$user" >/dev/null 2>&1; then
            log_warn "Authorized user '${user}' does not exist on the system."
            if [[ "$MODE" == "apply" ]]; then
                local create_ans="y"
                read -rp "Create missing authorized user '${user}'? [Y/n]: " create_ans < /dev/tty || true
                if [[ "${create_ans,,}" != "n" && "${create_ans,,}" != "no" ]]; then
                    if useradd -m -s /bin/bash "$user" >/dev/null 2>&1; then
                        # Set temporary compliant password and force immediate change on next login
                        echo "${user}:CyberPatriot!2026#" | chpasswd 2>/dev/null || true
                        passwd -e "$user" >/dev/null 2>&1 || true
                        chage -M 90 -m 7 -W 14 "$user" >/dev/null 2>&1 || true
                        if in_list "$user" "$AUTHORIZED_ADMINS"; then
                            usermod -aG sudo "$user" >/dev/null 2>&1 || true
                        fi
                        log_fixed "Created user '${user}', enforced password expiration (passwd -e), and set aging (90/7/14)."
                    else
                        log_error "Failed to create missing user '${user}'."
                    fi
                fi
            fi
        fi
    done

    # 3. Scan /etc/passwd for non-root UID 0 accounts
    local uid0_users
    uid0_users="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)"
    if [[ -n "$uid0_users" ]]; then
        for user in $uid0_users; do
            log_warn "CRITICAL: Unauthorized UID 0 account detected: '${user}'!"
            if [[ "$MODE" == "apply" ]]; then
                passwd -l "$user" >/dev/null 2>&1 || true
                usermod -s /usr/sbin/nologin "$user" >/dev/null 2>&1 || true
                log_fixed "Locked UID 0 account '${user}' and disabled shell (review /etc/passwd manually to delete)."
            fi
        done
    else
        log_info "No unauthorized UID 0 accounts found."
    fi

    # 4. Scan /etc/shadow for empty passwords and lock root account password
    local empty_pw_users
    empty_pw_users="$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null)"
    if [[ -n "$empty_pw_users" ]]; then
        for user in $empty_pw_users; do
            log_warn "Account with empty password hash in /etc/shadow: '${user}'"
            if [[ "$MODE" == "apply" ]]; then
                passwd -l "$user" >/dev/null 2>&1 && log_fixed "Locked empty-password account '${user}'."
            fi
        done
    fi

    local root_status
    root_status="$(passwd -S root 2>/dev/null | awk '{print $2}')"
    if [[ "$root_status" != "L" ]]; then
        log_warn "Root account password is NOT locked (status: ${root_status:-unknown})."
        if [[ "$MODE" == "apply" ]]; then
            passwd -l root >/dev/null 2>&1 && log_fixed "Locked root account password (passwd -l root)."
        fi
    else
        log_info "Root account password is properly locked."
    fi

    # 5. Audit sudoers for NOPASSWD or !authenticate entries
    local nopasswd_hits
    nopasswd_hits="$(grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -vE '^[[:space:]]*#' || true)"
    if [[ -n "$nopasswd_hits" ]]; then
        log_warn "Dangerous NOPASSWD/!authenticate directive found in sudoers:\n${nopasswd_hits}"
    fi

    # 6. Backdoor & Suspicious Cron / Process Check
    local suspicious_regex='(nc\.traditional|\bnc\b.*-[el]|ncat|socat|/dev/tcp/|bash[[:space:]]+-i|sh[[:space:]]+-i|python[0-9]*.*socket|kneelB4zod|perl[[:space:]]+-e|php[[:space:]]+-r|base64[[:space:]]+-d|0\.0\.0\.0:1337|:1337|:4444)'
    local cron_user

    # Check root and user crontabs
    for cron_user in root $(awk -F: '$3 >= 1000 && $3 != 65534 {print $1}' /etc/passwd); do
        local user_cron
        user_cron="$(crontab -u "$cron_user" -l 2>/dev/null | grep -vE '^[[:space:]]*#' || true)"
        if [[ -n "$user_cron" ]] && echo "$user_cron" | grep -Eq "$suspicious_regex"; then
            log_warn "Suspicious crontab entry detected for user '${cron_user}':"
            echo "$user_cron" | grep -E "$suspicious_regex" | while IFS= read -r line; do
                log_warn "  -> Cron [${cron_user}]: ${line}"
            done
        fi
    done

    # Check system /etc/cron* directories
    local sys_cron_hits
    sys_cron_hits="$(grep -rnE "$suspicious_regex" /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
    if [[ -n "$sys_cron_hits" ]]; then
        log_warn "Suspicious scheduled job found in /etc/cron*:\n${sys_cron_hits}"
    fi

    # Identify active suspicious processes with PIDs for operator action
    local proc_hits
    proc_hits="$(ps -eo pid,user,args --no-headers | grep -E "$suspicious_regex" | grep -v "grep" || true)"
    if [[ -n "$proc_hits" ]]; then
        log_warn "Suspicious running processes detected (verify and run 'sudo kill -9 <PID>'):"
        echo "$proc_hits" | while IFS= read -r pline; do
            local spid
            spid="$(echo "$pline" | awk '{print $1}')"
            log_warn "  -> PID ${spid}: ${pline}"
        done
    else
        log_info "No obvious reverse-shell or netcat backdoor processes detected."
    fi
}

# ------------------------------------------------------------------------------
# Module B: Password Policy & PAM Hardening (harden_passwords_and_pam)
# ------------------------------------------------------------------------------
harden_passwords_and_pam() {
    log_info "--- [Module B] Password Policy & PAM Hardening ---"

    # 1. Install libpam-pwquality non-interactively
    if ! dpkg-query -W -f='${Status}' libpam-pwquality 2>/dev/null | grep -q "install ok installed"; then
        log_warn "Package 'libpam-pwquality' is not installed."
        if [[ "$MODE" == "apply" ]]; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
            if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpam-pwquality >/dev/null 2>&1; then
                log_fixed "Installed 'libpam-pwquality'."
            else
                log_error "Failed to install 'libpam-pwquality'."
            fi
        fi
    else
        log_info "Package 'libpam-pwquality' is installed."
    fi

    # 2. Enforce /etc/login.defs aging settings
    if [[ -f /etc/login.defs ]]; then
        local defs_ok=true
        grep -Eq "^[[:space:]]*PASS_MAX_DAYS[[:space:]]+90([[:space:]]|$)" /etc/login.defs || defs_ok=false
        grep -Eq "^[[:space:]]*PASS_MIN_DAYS[[:space:]]+7([[:space:]]|$)" /etc/login.defs || defs_ok=false
        grep -Eq "^[[:space:]]*PASS_WARN_AGE[[:space:]]+14([[:space:]]|$)" /etc/login.defs || defs_ok=false

        if [[ "$defs_ok" == false ]]; then
            log_warn "/etc/login.defs password aging parameters do not match 90/7/14."
            if [[ "$MODE" == "apply" ]]; then
                set_space_kv /etc/login.defs "PASS_MAX_DAYS" "90"
                set_space_kv /etc/login.defs "PASS_MIN_DAYS" "7"
                set_space_kv /etc/login.defs "PASS_WARN_AGE" "14"
                log_fixed "Enforced PASS_MAX_DAYS=90, PASS_MIN_DAYS=7, PASS_WARN_AGE=14 in /etc/login.defs."
            fi
        else
            log_info "/etc/login.defs password aging settings are compliant."
        fi
    fi

    # 3. Configure /etc/security/pwquality.conf
    if [[ -f /etc/security/pwquality.conf ]]; then
        local pwq_ok=true
        for kv in "minlen:12" "ucredit:-1" "lcredit:-1" "dcredit:-1" "ocredit:-1"; do
            local k="${kv%%:*}"
            local v="${kv##*:}"
            grep -Eq "^[[:space:]]*${k}[[:space:]]*=[[:space:]]*${v}([[:space:]]|$)" /etc/security/pwquality.conf || pwq_ok=false
        done

        if [[ "$pwq_ok" == false ]]; then
            log_warn "/etc/security/pwquality.conf missing strict complexity settings."
            if [[ "$MODE" == "apply" ]]; then
                set_equals_kv /etc/security/pwquality.conf "minlen" "12"
                set_equals_kv /etc/security/pwquality.conf "ucredit" "-1"
                set_equals_kv /etc/security/pwquality.conf "lcredit" "-1"
                set_equals_kv /etc/security/pwquality.conf "dcredit" "-1"
                set_equals_kv /etc/security/pwquality.conf "ocredit" "-1"
                log_fixed "Configured complexity rules in /etc/security/pwquality.conf."
            fi
        else
            log_info "/etc/security/pwquality.conf complexity rules are compliant."
        fi
    fi

    # 4. Configure /etc/pam.d/common-password (pwquality & remember=5)
    if [[ -f /etc/pam.d/common-password ]]; then
        local pam_pw_ok=true
        if grep -q "pam_pwquality.so" /etc/pam.d/common-password; then
            for opt in "minlen=12" "ucredit=-1" "lcredit=-1" "dcredit=-1" "ocredit=-1"; do
                grep -E "^[[:space:]]*password.*pam_pwquality\.so" /etc/pam.d/common-password | grep -qw "$opt" || pam_pw_ok=false
            done
        else
            pam_pw_ok=false
        fi
        grep -E "^[[:space:]]*password.*pam_unix\.so" /etc/pam.d/common-password | grep -qw "remember=5" || pam_pw_ok=false

        if [[ "$pam_pw_ok" == false ]]; then
            log_warn "/etc/pam.d/common-password missing pwquality complexity or password history (remember=5)."
            if [[ "$MODE" == "apply" ]]; then
                backup_file /etc/pam.d/common-password
                # Strip existing copies of target options on pam_pwquality.so before appending cleanly
                if grep -Eq "^[[:space:]]*password.*pam_pwquality\.so" /etc/pam.d/common-password; then
                    sed -i -E '/^[[:space:]]*password.*pam_pwquality\.so/{
                        s/[[:space:]]+(minlen|ucredit|lcredit|dcredit|ocredit)=[^[:space:]]+//g
                        s|$| minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1|
                    }' /etc/pam.d/common-password
                else
                    sed -i -E '/^[[:space:]]*password.*pam_unix\.so/i password requisite pam_pwquality.so retry=3 minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1' /etc/pam.d/common-password
                fi

                # Strip existing remember= on pam_unix.so and append remember=5
                sed -i -E '/^[[:space:]]*password.*pam_unix\.so/{
                    s/[[:space:]]+remember=[^[:space:]]+//g
                    s|$| remember=5|
                }' /etc/pam.d/common-password
                log_fixed "Enforced pwquality complexity and remember=5 in /etc/pam.d/common-password."
            fi
        else
            log_info "/etc/pam.d/common-password is compliant."
        fi
    fi

    # 5. Remove nullok from /etc/pam.d/common-auth
    if [[ -f /etc/pam.d/common-auth ]]; then
        if grep -E "^[[:space:]]*auth.*pam_unix\.so" /etc/pam.d/common-auth | grep -qw "nullok"; then
            log_warn "'nullok' option is enabled in /etc/pam.d/common-auth (allows blank password login)."
            if [[ "$MODE" == "apply" ]]; then
                backup_file /etc/pam.d/common-auth
                sed -i -E '/^[[:space:]]*auth.*pam_unix\.so/ s/[[:space:]]*\bnullok\b//g' /etc/pam.d/common-auth
                log_fixed "Removed 'nullok' from /etc/pam.d/common-auth."
            fi
        else
            log_info "/etc/pam.d/common-auth does not allow null passwords."
        fi
    fi

    # 6. Configure PAM Account Lockout (CyberPatriot Debian 12 / Mint 21 Answer Key standard)
    local faillock_missing=false
    for f in /usr/share/pam-configs/faillock /usr/share/pam-configs/faillock_reset /usr/share/pam-configs/faillock_notify; do
        [[ ! -f "$f" ]] && faillock_missing=true
    done
    grep -q "pam_faillock.so" /etc/pam.d/common-auth 2>/dev/null || faillock_missing=true

    if [[ "$faillock_missing" == true ]]; then
        log_warn "PAM account lockout (pam_faillock) profiles are not fully configured/active."
        if [[ "$MODE" == "apply" ]]; then
            mkdir -p /usr/share/pam-configs
            for f in /usr/share/pam-configs/faillock /usr/share/pam-configs/faillock_reset /usr/share/pam-configs/faillock_notify; do
                [[ -f "$f" ]] && backup_file "$f"
            done

            printf "Name: Lockout on failed logins\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n" > /usr/share/pam-configs/faillock
            printf "Name: Reset lockout on success\nDefault: no\nPriority: 0\nAuth-Type: Additional\nAuth:\n\trequired\tpam_faillock.so authsucc\n" > /usr/share/pam-configs/faillock_reset
            printf "Name: Notify on account lockout\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\n" > /usr/share/pam-configs/faillock_notify

            if DEBIAN_FRONTEND=noninteractive pam-auth-update --enable faillock faillock_reset faillock_notify --force >/dev/null 2>&1; then
                log_fixed "Configured pam_faillock profiles and updated PAM stack via pam-auth-update --force."
            else
                log_error "pam-auth-update encountered an error activating faillock profiles."
            fi
        fi
    else
        log_info "PAM account lockout (pam_faillock) is configured and active."
    fi
}

# ------------------------------------------------------------------------------
# Module C: Prohibited Software, Media Sweeper & Forensics (purge_prohibited_items)
# ------------------------------------------------------------------------------
purge_prohibited_items() {
    log_info "--- [Module C] Prohibited Software, Media Sweeper & Forensics ---"

    # Default prohibited packages synthesized from CyberPatriot Answer Keys & Commands reference
    local default_prohibited="nmap zenmap wireshark wireshark-common wireshark-qt tshark john john-data hydra hydra-gtk aircrack-ng nikto netcat-traditional ophcrack ophcrack-cli transmission-gtk transmission-common deluge qbittorrent aisleriot gnome-mines gnome-sudoku zangband doona xprobe ettercap-common ettercap-graphical freeciv"
    local combined_prohibited="${default_prohibited} ${PROHIBITED_PACKAGES}"
    local purged_any=false
    local pkg

    # 1. Check and purge prohibited packages
    for pkg in $combined_prohibited; do
        # Never auto-purge a package if it matches a service explicitly marked critical
        if is_critical_service "$pkg" && ! in_list "$pkg" "$PROHIBITED_PACKAGES"; then
            log_info "Skipping '${pkg}' because it matches CRITICAL_SERVICES."
            continue
        fi

        if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
            log_warn "Prohibited package installed: '${pkg}'"
            if [[ "$MODE" == "apply" ]]; then
                if DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq "$pkg" >/dev/null 2>&1; then
                    log_fixed "Purged prohibited package '${pkg}'."
                    purged_any=true
                else
                    log_error "Failed to purge package '${pkg}'."
                fi
            fi
        fi
    done

    if [[ "$MODE" == "apply" && "$purged_any" == true ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get autoremove -y -qq >/dev/null 2>&1 || true
    fi

    # 2. Check and remove standalone backdoor binaries/archives documented in CyberPatriot keys
    local malicious_files=(
        "/usr/bin/nc.traditional"
        "/usr/share/zod/kneelB4zod.py"
        "/usr/games/pyrdp-master.zip"
    )
    local mfile
    for mfile in "${malicious_files[@]}"; do
        if [[ -e "$mfile" ]]; then
            log_warn "Known prohibited/backdoor file detected: ${mfile}"
            if [[ "$MODE" == "apply" ]]; then
                backup_file "$mfile"
                if rm -f "$mfile"; then
                    log_fixed "Removed prohibited/backdoor file: ${mfile}"
                else
                    log_error "Failed to remove ${mfile}"
                fi
            fi
        fi
    done

    # 3. Audit SUID binaries against standard Debian/Mint baseline
    log_info "Scanning filesystem for SUID binaries (find / -perm -4000)..."
    local standard_suid_regex='^(/usr)?/(bin/(su|sudo|passwd|chsh|chfn|newgrp|gpasswd|mount|umount|pkexec|fusermount|fusermount3|ntfs-3g)|sbin/(unix_chkpwd|pppd|mount\.nfs|mount\.cifs)|lib/(dbus-1\.0/dbus-daemon-launch-helper|openssh/ssh-keysign|polkit-1/polkit-agent-helper-1|xorg/Xorg\.wrap|chromium/chrome-sandbox|snapd/snap-confine))$'
    local suid_list
    suid_list="$(find / -xdev -perm -4000 -type f 2>/dev/null | sort)"
    local unusual_suid=0

    while IFS= read -r sbin; do
        [[ -z "$sbin" ]] && continue
        if ! echo "$sbin" | grep -Eq "$standard_suid_regex"; then
            log_warn "Unusual SUID binary found (review manually): ${sbin}"
            ((unusual_suid++))
        fi
    done <<< "$suid_list"

    if [[ "$unusual_suid" -eq 0 ]]; then
        log_info "All detected SUID binaries match standard system defaults."
    fi

    # 4. Update locate database and scan /home for prohibited media files (non-destructive)
    if command -v updatedb >/dev/null 2>&1; then
        updatedb 2>/dev/null || true
    fi

    if [[ -d /home ]]; then
        local media_tmp
        media_tmp="$(mktemp)"
        find /home -type f \( \
            -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.mov" -o \
            -iname "*.avi" -o -iname "*.mkv" -o -iname "*.flac" -o \
            -iname "*.wav" -o -iname "*.ogg" -o -iname "*.jpg" -o \
            -iname "*.png" -o -iname "*.gif" \
        \) 2>/dev/null | sort > "$media_tmp"

        local media_count
        media_count="$(wc -l < "$media_tmp" | tr -d ' ')"

        if [[ "$media_count" -gt 0 ]]; then
            cp "$media_tmp" "$MEDIA_REPORT"
            chmod 640 "$MEDIA_REPORT" 2>/dev/null || true
            log_warn "Found ${media_count} media file(s) under /home. Saved full list to ${MEDIA_REPORT} (NOT auto-deleted)."
        else
            log_info "No prohibited media files found under /home."
        fi
        rm -f "$media_tmp"
    fi
}

# ------------------------------------------------------------------------------
# Module D: Firewall, Services & SSH Hardening (harden_network_and_services)
# ------------------------------------------------------------------------------
harden_network_and_services() {
    log_info "--- [Module D] Firewall, Services & SSH Hardening ---"

    # 1. UFW Installation & Configuration
    if ! command -v ufw >/dev/null 2>&1; then
        log_warn "UFW firewall is not installed."
        if [[ "$MODE" == "apply" ]]; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >/dev/null 2>&1 && log_fixed "Installed UFW."
        fi
    fi

    if command -v ufw >/dev/null 2>&1; then
        local ufw_status
        ufw_status="$(ufw status 2>/dev/null | head -n 1)"
        if [[ "$ufw_status" != "Status: active" ]]; then
            log_warn "UFW firewall is currently INACTIVE."
        else
            log_info "UFW firewall is active."
        fi

        if is_critical_service "ssh" && ! in_list "22" "$ALLOWED_PORTS" && ! in_list "22/tcp" "$ALLOWED_PORTS" && ! in_list "ssh" "$ALLOWED_PORTS"; then
            log_warn "SSH is listed in CRITICAL_SERVICES, but port 22/ssh is NOT in ALLOWED_PORTS!"
        fi

        if [[ "$MODE" == "apply" ]]; then
            ufw default deny incoming >/dev/null 2>&1 || true
            ufw default allow outgoing >/dev/null 2>&1 || true
            ufw logging on >/dev/null 2>&1 || true

            local port
            for port in $ALLOWED_PORTS; do
                if ufw allow "$port" >/dev/null 2>&1; then
                    log_info "UFW rule ensured: allow ${port}"
                else
                    log_warn "Invalid port/rule syntax in ALLOWED_PORTS: '${port}'"
                fi
            done

            if ufw --force enable >/dev/null 2>&1; then
                log_fixed "Enabled UFW with default deny incoming, allow outgoing, logging on, and allowed ports."
            else
                log_error "Failed to enable UFW."
            fi
        fi
    fi

    # 2. Audit Active Services & Disable Non-Critical Dangerous Services
    log_info "Enumerating active systemd services..."
    local active_services
    active_services="$(systemctl list-units --type=service --state=active --no-pager --no-legend 2>/dev/null | awk '{print $1}')"
    log_info "Active services count: $(echo "$active_services" | wc -w | tr -d ' ')"

    local dangerous_services="avahi-daemon cups cups-browsed telnet telnetd inetutils-inetd vsftpd proftpd tftpd-hpa snmpd apache2 nginx mysql mariadb smbd nmbd samba squid dovecot rpcbind nfs-server"
    local dsvc

    for dsvc in $dangerous_services; do
        if is_critical_service "$dsvc"; then
            log_info "Preserving critical service '${dsvc}' per CRITICAL_SERVICES."
            continue
        fi

        if systemctl is-active --quiet "${dsvc}.service" 2>/dev/null || systemctl is-enabled --quiet "${dsvc}.service" 2>/dev/null; then
            log_warn "Unnecessary/insecure service active or enabled: '${dsvc}'"
            if [[ "$MODE" == "apply" ]]; then
                if systemctl disable --now "${dsvc}.service" >/dev/null 2>&1; then
                    log_fixed "Stopped and disabled service '${dsvc}'."
                else
                    log_error "Failed to disable service '${dsvc}'."
                fi
            fi
        fi
    done

    # 3. SSH Daemon Hardening
    local sshd_cfg="/etc/ssh/sshd_config"
    if [[ -f "$sshd_cfg" ]]; then
        local ssh_directives=(
            "PermitRootLogin:no"
            "PermitEmptyPasswords:no"
            "X11Forwarding:no"
            "MaxAuthTries:4"
            "Protocol:2"
            "UsePAM:yes"
        )
        local ssh_needs_fix=false
        local item key val

        for item in "${ssh_directives[@]}"; do
            key="${item%%:*}"
            val="${item##*:}"
            if ! grep -Eq "^[[:space:]]*${key}[[:space:]]+${val}([[:space:]]|$)" "$sshd_cfg"; then
                log_warn "SSH config ${sshd_cfg} missing '${key} ${val}'."
                ssh_needs_fix=true
            fi
        done

        # Also check drop-in overrides in /etc/ssh/sshd_config.d/ for insecure overrides
        if [[ -d /etc/ssh/sshd_config.d ]]; then
            local bad_dropins
            bad_dropins="$(grep -rnE "^[[:space:]]*(PermitRootLogin[[:space:]]+yes|PermitEmptyPasswords[[:space:]]+yes|X11Forwarding[[:space:]]+yes)" /etc/ssh/sshd_config.d/ 2>/dev/null || true)"
            if [[ -n "$bad_dropins" ]]; then
                log_warn "Insecure SSH drop-in override found in /etc/ssh/sshd_config.d/:\n${bad_dropins}"
                ssh_needs_fix=true
            fi
        fi

        if [[ "$MODE" == "apply" && "$ssh_needs_fix" == true ]]; then
            backup_file "$sshd_cfg"
            for item in "${ssh_directives[@]}"; do
                key="${item%%:*}"
                val="${item##*:}"
                set_space_kv "$sshd_cfg" "$key" "$val"
            done

            # Neutralize insecure overrides in sshd_config.d if present
            if [[ -d /etc/ssh/sshd_config.d ]]; then
                local dropin
                for dropin in /etc/ssh/sshd_config.d/*.conf; do
                    [[ -f "$dropin" ]] || continue
                    if grep -Eq "^[[:space:]]*(PermitRootLogin|PermitEmptyPasswords|X11Forwarding)[[:space:]]+yes" "$dropin"; then
                        backup_file "$dropin"
                        sed -i -E 's/^[[:space:]]*(PermitRootLogin|PermitEmptyPasswords|X11Forwarding)[[:space:]]+yes/# &/' "$dropin"
                    fi
                done
            fi

            # Validate configuration syntax with sshd -t before restarting
            if sshd -t >/dev/null 2>&1; then
                log_fixed "Hardened ${sshd_cfg} and validated syntax via 'sshd -t'."
                if systemctl is-active --quiet ssh.service 2>/dev/null; then
                    systemctl restart ssh.service && log_fixed "Restarted 'ssh' service."
                elif systemctl is-active --quiet sshd.service 2>/dev/null; then
                    systemctl restart sshd.service && log_fixed "Restarted 'sshd' service."
                fi
            else
                # Handle modern OpenSSH builds where deprecated 'Protocol 2' causes sshd -t failure
                sed -i -E '/^[[:space:]]*Protocol[[:space:]]+2/d' "$sshd_cfg"
                if sshd -t >/dev/null 2>&1; then
                    log_warn "Removed deprecated 'Protocol 2' directive rejected by installed OpenSSH version; remaining directives validated."
                    log_fixed "Hardened ${sshd_cfg} and validated syntax via 'sshd -t'."
                    if systemctl is-active --quiet ssh.service 2>/dev/null; then
                        systemctl restart ssh.service && log_fixed "Restarted 'ssh' service."
                    elif systemctl is-active --quiet sshd.service 2>/dev/null; then
                        systemctl restart sshd.service && log_fixed "Restarted 'sshd' service."
                    fi
                else
                    log_error "sshd -t validation failed! Restoring ${sshd_cfg} from backup."
                    cp -a "${BACKUP_DIR}${sshd_cfg}" "$sshd_cfg"
                fi
            fi
        elif [[ "$ssh_needs_fix" == false ]]; then
            log_info "SSH daemon configuration is compliant."
        fi
    else
        log_info "OpenSSH server configuration (${sshd_cfg}) not present on system."
    fi
}

# ------------------------------------------------------------------------------
# Module E: OS-Specific Display Manager & Kernel Hardening (harden_os_and_sysctl)
# ------------------------------------------------------------------------------
harden_os_and_sysctl() {
    log_info "--- [Module E] OS-Specific Display Manager & Kernel Hardening ---"

    # 1. OS-Specific Display Manager Hardening
    if [[ "$OS_TYPE" == "Mint" ]]; then
        local ldm_conf="/etc/lightdm/lightdm.conf"
        local ldm_ok=true

        if [[ -f "$ldm_conf" ]]; then
            grep -Eq "^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*false" "$ldm_conf" || ldm_ok=false
            grep -Eq "^[[:space:]]*greeter-hide-users[[:space:]]*=[[:space:]]*true" "$ldm_conf" || ldm_ok=false
        else
            ldm_ok=false
        fi

        # Check LightDM drop-ins for insecure overrides
        if [[ -d /etc/lightdm/lightdm.conf.d ]]; then
            if grep -rnEq "^[[:space:]]*(allow-guest[[:space:]]*=[[:space:]]*true|greeter-hide-users[[:space:]]*=[[:space:]]*false)" /etc/lightdm/lightdm.conf.d/ 2>/dev/null; then
                ldm_ok=false
            fi
        fi

        if [[ "$ldm_ok" == false ]]; then
            log_warn "Linux Mint LightDM is missing 'allow-guest=false' or 'greeter-hide-users=true' under [Seat:*]."
            if [[ "$MODE" == "apply" ]]; then
                mkdir -p /etc/lightdm
                if [[ -f "$ldm_conf" ]]; then
                    backup_file "$ldm_conf"
                else
                    printf "[Seat:*]\n" > "$ldm_conf"
                fi

                # Ensure [Seat:*] header exists
                if ! grep -Eq "^\[Seat:\*\]" "$ldm_conf"; then
                    printf "\n[Seat:*]\n" >> "$ldm_conf"
                fi

                # Remove existing allow-guest / greeter-hide-users lines and insert cleanly under [Seat:*]
                sed -i -E '/^[[:space:]]*#?[[:space:]]*(allow-guest|greeter-hide-users)[[:space:]]*=/d' "$ldm_conf"
                sed -i -E '/^\[Seat:\*\]/a allow-guest=false\ngreeter-hide-users=true' "$ldm_conf"

                # Comment out conflicting drop-ins if present
                if [[ -d /etc/lightdm/lightdm.conf.d ]]; then
                    local ldrop
                    for ldrop in /etc/lightdm/lightdm.conf.d/*.conf; do
                        [[ -f "$ldrop" ]] || continue
                        if grep -Eq "^[[:space:]]*(allow-guest[[:space:]]*=[[:space:]]*true|greeter-hide-users[[:space:]]*=[[:space:]]*false)" "$ldrop"; then
                            backup_file "$ldrop"
                            sed -i -E 's/^[[:space:]]*(allow-guest[[:space:]]*=[[:space:]]*true|greeter-hide-users[[:space:]]*=[[:space:]]*false)/# &/' "$ldrop"
                        fi
                    done
                fi
                log_fixed "Hardened LightDM (${ldm_conf}) with allow-guest=false and greeter-hide-users=true."
            fi
        else
            log_info "Linux Mint LightDM configuration is compliant."
        fi
    elif [[ "$OS_TYPE" == "Debian" ]]; then
        if [[ -f /etc/gdm3/daemon.conf ]]; then
            if grep -Eq "^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=[[:space:]]*true" /etc/gdm3/daemon.conf; then
                log_warn "Debian GDM3 has automatic or timed login enabled in /etc/gdm3/daemon.conf."
                if [[ "$MODE" == "apply" ]]; then
                    backup_file /etc/gdm3/daemon.conf
                    sed -i -E 's/^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=.*/\1 = false/' /etc/gdm3/daemon.conf
                    log_fixed "Disabled automatic/timed login in /etc/gdm3/daemon.conf."
                fi
            else
                log_info "Debian GDM3 automatic login settings are compliant."
            fi
        elif [[ -f /etc/lightdm/lightdm.conf ]]; then
            log_info "Debian system uses LightDM; verifying guest session is disabled."
            if ! grep -Eq "^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*false" /etc/lightdm/lightdm.conf; then
                log_warn "Debian LightDM missing allow-guest=false."
                if [[ "$MODE" == "apply" ]]; then
                    backup_file /etc/lightdm/lightdm.conf
                    grep -Eq "^\[Seat:\*\]" /etc/lightdm/lightdm.conf || printf "\n[Seat:*]\n" >> /etc/lightdm/lightdm.conf
                    sed -i -E '/^[[:space:]]*#?[[:space:]]*allow-guest[[:space:]]*=/d' /etc/lightdm/lightdm.conf
                    sed -i -E '/^\[Seat:\*\]/a allow-guest=false' /etc/lightdm/lightdm.conf
                    log_fixed "Disabled guest login in /etc/lightdm/lightdm.conf."
                fi
            fi
        else
            log_info "Debian headless/non-GDM environment detected; skipping GUI display manager tweaks."
        fi
    fi

    # 2. Kernel Sysctl Hardening (/etc/sysctl.d/99-cyberpatriot.conf)
    local sysctl_file="/etc/sysctl.d/99-cyberpatriot.conf"
    local sysctl_params=(
        "net.ipv4.tcp_syncookies=1"
        "net.ipv4.ip_forward=0"
        "net.ipv4.icmp_echo_ignore_broadcasts=1"
        "net.ipv4.conf.all.accept_source_route=0"
        "net.ipv4.conf.default.accept_source_route=0"
        "net.ipv4.conf.all.accept_redirects=0"
        "net.ipv4.conf.default.accept_redirects=0"
        "net.ipv4.conf.all.send_redirects=0"
        "net.ipv4.conf.default.send_redirects=0"
        "kernel.randomize_va_space=2"
        "net.ipv4.tcp_rfc1337=1"
    )

    local sysctl_drift=false
    local sparam skey sval current_val
    for sparam in "${sysctl_params[@]}"; do
        skey="${sparam%%=*}"
        sval="${sparam##*=}"
        current_val="$(sysctl -n "$skey" 2>/dev/null || echo "missing")"
        if [[ "$current_val" != "$sval" ]]; then
            log_warn "Kernel parameter '${skey}' is '${current_val}' (expected '${sval}')."
            sysctl_drift=true
        fi
    done

    if [[ "$MODE" == "apply" && ( "$sysctl_drift" == true || ! -f "$sysctl_file" ) ]]; then
        [[ -f "$sysctl_file" ]] && backup_file "$sysctl_file"
        cat > "$sysctl_file" <<EOF
# CyberPatriot Kernel & Network Security Hardening (${TIMESTAMP})
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
kernel.randomize_va_space = 2
net.ipv4.tcp_rfc1337 = 1
EOF
        chmod 644 "$sysctl_file"

        # Synchronize matching keys in /etc/sysctl.conf to prevent conflicting overrides
        if [[ -f /etc/sysctl.conf ]]; then
            for sparam in "${sysctl_params[@]}"; do
                skey="${sparam%%=*}"
                sval="${sparam##*=}"
                if grep -Eq "^[[:space:]]*${skey}[[:space:]]*=" /etc/sysctl.conf; then
                    set_equals_kv /etc/sysctl.conf "$skey" "$sval"
                fi
            done
        fi

        if sysctl --system >/dev/null 2>&1; then
            log_fixed "Applied hardened sysctl parameters via ${sysctl_file} and 'sysctl --system'."
        else
            log_error "Failed to reload sysctl settings via 'sysctl --system'."
        fi
    elif [[ "$sysctl_drift" == false ]]; then
        log_info "All kernel sysctl hardening parameters are active and compliant."
    fi

    # 3. Critical Identity File Permissions
    local perm_targets=(
        "/etc/passwd:644:root:root"
        "/etc/group:644:root:root"
        "/etc/shadow:640:root:shadow"
        "/etc/gshadow:640:root:shadow"
    )
    local pentry pfile exp_mode exp_owner exp_group cur_stat cur_mode cur_owner cur_group

    for pentry in "${perm_targets[@]}"; do
        IFS=: read -r pfile exp_mode exp_owner exp_group <<< "$pentry"
        [[ -e "$pfile" ]] || continue

        cur_stat="$(stat -c "%a:%U:%G" "$pfile" 2>/dev/null)"
        IFS=: read -r cur_mode cur_owner cur_group <<< "$cur_stat"

        if [[ "$cur_mode" != "$exp_mode" || "$cur_owner" != "$exp_owner" || "$cur_group" != "$exp_group" ]]; then
            log_warn "Insecure permissions/ownership on ${pfile}: ${cur_mode} ${cur_owner}:${cur_group} (expected ${exp_mode} ${exp_owner}:${exp_group})."
            if [[ "$MODE" == "apply" ]]; then
                chown "${exp_owner}:${exp_group}" "$pfile" && chmod "$exp_mode" "$pfile"
                log_fixed "Enforced ${exp_mode} ${exp_owner}:${exp_group} on ${pfile}."
            fi
        else
            log_info "Permissions verified on ${pfile} (${exp_mode} ${exp_owner}:${exp_group})."
        fi
    done
}

# ------------------------------------------------------------------------------
# Module F: System Updates, APT & Unattended Upgrades (update_system)
# ------------------------------------------------------------------------------
update_system() {
    log_info "--- [Module F] System Updates, APT & Unattended Upgrades ---"

    # 1. Verify Official Repositories based on OS_TYPE
    if [[ "$OS_TYPE" == "Debian" ]]; then
        local sources_file="/etc/apt/sources.list"
        local repos_valid=true

        if [[ ! -f "$sources_file" ]] || \
           ! grep -Eq "^[[:space:]]*deb[[:space:]]+https?://deb\.debian\.org/debian[[:space:]]+${OS_CODENAME}[[:space:]]+" "$sources_file" || \
           ! grep -Eq "^[[:space:]]*deb[[:space:]]+https?://security\.debian\.org/debian-security[[:space:]]+${OS_CODENAME}-security[[:space:]]+" "$sources_file"; then
            repos_valid=false
        fi

        if [[ "$repos_valid" == false ]]; then
            log_warn "Official Debian (${OS_CODENAME}) repositories missing or corrupted in ${sources_file}."
            if [[ "$MODE" == "apply" ]]; then
                [[ -f "$sources_file" ]] && backup_file "$sources_file"
                cat > "$sources_file" <<EOF
deb https://deb.debian.org/debian ${OS_CODENAME} main contrib non-free non-free-firmware
deb https://deb.debian.org/debian ${OS_CODENAME}-updates main contrib non-free non-free-firmware
deb https://security.debian.org/debian-security ${OS_CODENAME}-security main contrib non-free non-free-firmware
EOF
                chmod 644 "$sources_file"
                log_fixed "Restored official Debian (${OS_CODENAME}) repositories in ${sources_file}."
            fi
        else
            log_info "Official Debian (${OS_CODENAME}) APT repositories are active."
        fi
    elif [[ "$OS_TYPE" == "Mint" ]]; then
        local mint_repo_file="/etc/apt/sources.list.d/official-package-repositories.list"
        local mint_repos_valid=true

        if ! grep -rnEq "^[[:space:]]*deb[[:space:]]+https?://packages\.linuxmint\.com[[:space:]]+${OS_CODENAME}[[:space:]]+" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || \
           ! grep -rnEq "^[[:space:]]*deb[[:space:]]+https?://(archive|security)\.ubuntu\.com/ubuntu[[:space:]]+${UPSTREAM_CODENAME}" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null; then
            mint_repos_valid=false
        fi

        if [[ "$mint_repos_valid" == false ]]; then
            log_warn "Official Linux Mint (${OS_CODENAME}/${UPSTREAM_CODENAME}) APT repositories missing or corrupted."
            if [[ "$MODE" == "apply" ]]; then
                mkdir -p /etc/apt/sources.list.d
                [[ -f "$mint_repo_file" ]] && backup_file "$mint_repo_file"
                cat > "$mint_repo_file" <<EOF
deb http://packages.linuxmint.com ${OS_CODENAME} main upstream import backport
deb http://archive.ubuntu.com/ubuntu ${UPSTREAM_CODENAME} main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu ${UPSTREAM_CODENAME}-updates main restricted universe multiverse
deb http://archive.ubuntu.com/ubuntu ${UPSTREAM_CODENAME}-backports main restricted universe multiverse
deb http://security.ubuntu.com/ubuntu/ ${UPSTREAM_CODENAME}-security main restricted universe multiverse
EOF
                chmod 644 "$mint_repo_file"
                log_fixed "Restored official Linux Mint (${OS_CODENAME}/${UPSTREAM_CODENAME}) repositories in ${mint_repo_file}."
            fi
        else
            log_info "Official Linux Mint (${OS_CODENAME}/${UPSTREAM_CODENAME}) APT repositories are active."
        fi
    fi

    # 2. Update Package Lists & Upgrade Packages
    if [[ "$MODE" == "apply" ]]; then
        log_info "Running apt-get update and non-interactive system upgrade (preserving local service configs)..."
        if DEBIAN_FRONTEND=noninteractive apt-get update -qq; then
            if DEBIAN_FRONTEND=noninteractive apt-get \
                -o Dpkg::Options::="--force-confdef" \
                -o Dpkg::Options::="--force-confold" \
                upgrade -y -qq; then
                DEBIAN_FRONTEND=noninteractive apt-get autoremove -y --purge -qq >/dev/null 2>&1 || true
                log_fixed "Completed full system package upgrade and autoremove."
            else
                log_error "apt-get upgrade encountered errors."
            fi
        else
            log_error "apt-get update failed; verify network connectivity and repository URLs."
        fi
    else
        log_info "[AUDIT] Skipping apt-get upgrade in audit mode."
    fi

    # 3. Install & Configure unattended-upgrades (/etc/apt/apt.conf.d/20auto-upgrades)
    local auto_upg_file="/etc/apt/apt.conf.d/20auto-upgrades"
    local auto_upg_ok=true

    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        auto_upg_ok=false
    fi
    if [[ ! -f "$auto_upg_file" ]] || \
       ! grep -Eq '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1";' "$auto_upg_file" || \
       ! grep -Eq '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1";' "$auto_upg_file"; then
        auto_upg_ok=false
    fi

    if [[ "$auto_upg_ok" == false ]]; then
        log_warn "Automatic daily updates (unattended-upgrades / 20auto-upgrades) are not fully enabled."
        if [[ "$MODE" == "apply" ]]; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades >/dev/null 2>&1 || true
            [[ -f "$auto_upg_file" ]] && backup_file "$auto_upg_file"
            cat > "$auto_upg_file" <<EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
            chmod 644 "$auto_upg_file"
            log_fixed "Installed unattended-upgrades and enabled daily updates in ${auto_upg_file}."
        fi
    else
        log_info "Automatic daily updates (${auto_upg_file}) are properly configured."
    fi
}

# ------------------------------------------------------------------------------
# Executive Summary Report
# ------------------------------------------------------------------------------
print_summary() {
    printf "\n%b==================================================================%b\n" "$C_BOLD" "$C_RESET"
    printf "%b                 CYBERPATRIOT HARDENING SUMMARY                   %b\n" "$C_BOLD" "$C_RESET"
    printf "%b==================================================================%b\n" "$C_BOLD" "$C_RESET"
    printf "Execution Mode : %s\n" "${MODE^^}"
    printf "Target OS      : %s (%s)\n" "$OS_TYPE" "$OS_CODENAME"
    printf "Full Log Path  : %s\n" "$LOG_FILE"
    if [[ "$MODE" == "apply" ]]; then
        printf "Backup Path    : %s\n" "$BACKUP_DIR"
    fi
    if [[ -f "$MEDIA_REPORT" ]]; then
        printf "Media Report   : %s\n" "$MEDIA_REPORT"
    fi
    printf "------------------------------------------------------------------\n"
    printf "%b[FIXED] Actions Taken : %d%b\n" "$C_FIXED" "${#FIXED_ITEMS[@]}" "$C_RESET"
    printf "%b[WARN]  Warnings      : %d%b\n" "$C_WARN" "${#WARN_ITEMS[@]}" "$C_RESET"
    printf "%b[ERROR] Errors        : %d%b\n" "$C_ERROR" "${#ERROR_ITEMS[@]}" "$C_RESET"
    printf "------------------------------------------------------------------\n"

    if [[ "${#FIXED_ITEMS[@]}" -gt 0 ]]; then
        printf "\n%bRemediations Applied:%b\n" "$C_FIXED" "$C_RESET"
        local item
        for item in "${FIXED_ITEMS[@]}"; do
            printf "  [+] %s\n" "$item"
        done
    fi

    if [[ "${#WARN_ITEMS[@]}" -gt 0 ]]; then
        printf "\n%bWarnings Requiring Operator Attention:%b\n" "$C_WARN" "$C_RESET"
        local warn
        for warn in "${WARN_ITEMS[@]}"; do
            printf "  [!] %s\n" "$warn"
        done
    fi

    if [[ "${#ERROR_ITEMS[@]}" -gt 0 ]]; then
        printf "\n%bErrors Encountered:%b\n" "$C_ERROR" "$C_RESET"
        local err
        for err in "${ERROR_ITEMS[@]}"; do
            printf "  [X] %s\n" "$err"
        done
    fi

    if [[ "$MODE" == "audit" ]]; then
        printf "\n%bAudit complete. No system files were modified. Run 'sudo %s --apply' to remediate.%b\n" "$C_INFO" "$0" "$C_RESET"
    fi
    printf "%b==================================================================%b\n" "$C_BOLD" "$C_RESET"
}

# ------------------------------------------------------------------------------
# Main Orchestrator
# ------------------------------------------------------------------------------
main() {
    parse_args "$@"
    check_root
    setup_logging
    detect_os
    load_or_prompt_config

    audit_and_manage_users
    harden_passwords_and_pam
    purge_prohibited_items
    harden_network_and_services
    harden_os_and_sysctl
    update_system

    print_summary
}

main "$@"
