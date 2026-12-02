#!/usr/bin/env bash
#
# CyberPatriot Debian 12 hardening helper - Version 3 (merged)
# Base: the Version 2 Debian 12 helper (README + answer-key driven, interactive).
# Merged in: the additional fixes and checks from the CyberPatriot Toolkit
# harden.sh, rewritten to use this script's prompts, logging and layout.
#
# Run: sudo bash cyberpatriot-debian12.sh
#
# This script is intentionally interactive. It backs up files before editing,
# asks [y/N] before every change that deletes accounts, files or packages (the
# default answer is always No), and does not stop SSH or the CyberPatriot CCS Client.
#
# Target: Debian 12 (apt/dpkg, systemd, PAM). Distro-specific logic kept from
# the toolkit: Debian/Ubuntu/Linux Mint detection, pam_tally2 fallback when
# pam_faillock is missing, LightDM/GDM/SDDM handling, Mint's
# mintupdate-automation, snap/flatpak cleanup. Package manager: apt/dpkg only.

set -Eeuo pipefail
IFS=$'\n\t'
umask 022
export LC_ALL=C

LOG="/var/log/cyberpatriot-hardening-v2-$(date +%Y%m%d-%H%M%S).log"
BACKUP_DIR="/var/backups/cyberpatriot-hardening-v2-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
touch "$LOG"
chmod 600 "$LOG"

# Extra README details (asked once at start; see prompt_readme_extras).
AUTHORIZED_ADMINS=()
CRITICAL_SERVICES=(ssh)
EXTRA_PORTS=()

# System facts (filled in by detect_os).
OS_ID="unknown"; OS_NAME="Unknown Linux"; OS_LIKE=""
IS_MINT=0; IS_DEBIAN=0; IS_UBUNTU=0; HAS_SYSTEMD=0; DESKTOP=""

APT_UPDATED=0
OWNED_DB=""
INSTALLED_PKGS=()
CONF_CHANGED=0   # set to 1 by set_conf_line / set_ini_value / write_if_changed when a file changed

say()  { printf '\n\033[1;34m[INFO]\033[0m %s\n' "$*" | tee -a "$LOG"; }
warn() { printf '\n\033[1;33m[REVIEW]\033[0m %s\n' "$*" | tee -a "$LOG"; }
ok()   { printf '\033[1;32m[OK]\033[0m %s\n' "$*" | tee -a "$LOG"; }
err()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" | tee -a "$LOG" >&2; }

confirm() {
    local answer
    read -r -p "$1 [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]]
}

# Back a file up once per run (a second call must not overwrite the original copy).
backup_file() {
    local file="$1"
    if [[ -e "$file" && ! -e "$BACKUP_DIR$file" ]]; then
        mkdir -p "$BACKUP_DIR$(dirname "$file")"
        cp -a "$file" "$BACKUP_DIR$file"
        say "Backed up $file"
    fi
}

restore_file() {
    local file="$1"
    if [[ -e "$BACKUP_DIR$file" ]]; then
        cp -a "$BACKUP_DIR$file" "$file"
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

# ------------------------------- shared helpers --------------------------------

have() { command -v "$1" >/dev/null 2>&1; }

unit_exists()  { ((HAS_SYSTEMD)) && systemctl cat "$1" >/dev/null 2>&1; }
unit_active()  { systemctl is-active --quiet "$1" 2>/dev/null; }
unit_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }

# joined ITEM... : print the items separated by spaces (IFS is newline/tab in this script)
joined() { local IFS=' '; printf '%s' "$*"; }

in_list() { # in_list WORD ITEM...
    local w="$1" x
    shift
    for x in "$@"; do
        if [[ "$x" == "$w" ]]; then return 0; fi
    done
    return 1
}

# is_critical KEYWORD... : true if any keyword was listed as a README critical service
is_critical() {
    local k c
    for k in "$@"; do
        for c in "${CRITICAL_SERVICES[@]}"; do
            if [[ "${c,,}" == "${k,,}" ]]; then return 0; fi
        done
    done
    return 1
}

user_in_group() { # user_in_group USER GROUP
    local -a gs=()
    IFS=' ' read -r -a gs <<<"$(id -nG "$1" 2>/dev/null || true)"
    in_list "$2" "${gs[@]}"
}

list_human_users() { # users with a UID in the normal login range
    local min max
    min="$(awk '/^UID_MIN/{print $2}' /etc/login.defs 2>/dev/null || true)"; min="${min:-1000}"
    max="$(awk '/^UID_MAX/{print $2}' /etc/login.defs 2>/dev/null || true)"; max="${max:-60000}"
    awk -F: -v min="$min" -v max="$max" '$3>=min && $3<=max {print $1}' /etc/passwd
}

human_homes() { awk -F: '$3>=1000 && $3<60000 {print $6}' /etc/passwd; }

show_list() { # show_list MAX ITEM... : print the first MAX items, everything goes to the log
    local max="$1" count=0 line
    shift
    for line in "$@"; do
        count=$((count + 1))
        if ((count <= max)); then printf '    %s\n' "$line"; fi
        printf '    %s\n' "$line" >> "$LOG"
    done
    if ((count > max)); then
        printf '    ... and %d more (full list in %s)\n' "$((count - max))" "$LOG"
    fi
}

# run_fix "description" COMMAND... : run a command, log its output, report the result
run_fix() {
    local desc="$1"
    shift
    if "$@" >>"$LOG" 2>&1; then
        ok "$desc"
        return 0
    fi
    err "Failed: $desc (details in $LOG)"
    return 1
}

apt_update_once() {
    if ((APT_UPDATED)); then return 0; fi
    say "Refreshing the package lists (apt-get update)."
    if apt-get update >>"$LOG" 2>&1; then
        APT_UPDATED=1
    else
        warn "apt-get update failed - is the network working? Package installs may fail."
    fi
}

# ensure_pkg PACKAGE "reason" : offer to install a package; returns 1 if it is not available
ensure_pkg() {
    local pkg="$1" reason="$2"
    if has_package "$pkg"; then return 0; fi
    if confirm "Install $pkg ($reason)?"; then
        apt_update_once
        if DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >>"$LOG" 2>&1; then
            ok "Installed $pkg"
            return 0
        fi
        err "Could not install $pkg"
        return 1
    fi
    warn "Skipped installing $pkg."
    return 1
}

find_pam_module() {
    local d
    for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/aarch64-linux-gnu/security \
             /usr/lib/aarch64-linux-gnu/security /lib/i386-linux-gnu/security /lib/security /usr/lib/security; do
        if [[ -e "$d/$1" ]]; then return 0; fi
    done
    return 1
}

# install_if_changed NEWFILE TARGET : back up and replace TARGET when the content differs
install_if_changed() {
    local new="$1" target="$2"
    if [[ -f "$target" ]] && cmp -s "$new" "$target"; then
        rm -f "$new"
        return 0
    fi
    backup_file "$target"
    mkdir -p "$(dirname "$target")"
    cat "$new" > "$target"
    rm -f "$new"
    CONF_CHANGED=1
    return 0
}

write_if_changed() { # write_if_changed TARGET < new content on stdin (use a here-doc or here-string)
    local new
    new="$(mktemp)"
    cat > "$new"
    install_if_changed "$new" "$1"
}

# set_conf_line FILE KEY_REGEX NEW_LINE [STOP_REGEX] [COMMENT_CHARS]
#   Idempotent "setting" editor. KEY_REGEX is a lowercase regex for the start of the
#   setting. Replaces the first active line (and comments out later duplicates); if
#   there is none, replaces the first commented one; otherwise inserts NEW_LINE before
#   the first line matching STOP_REGEX (e.g. an sshd "Match" block) or appends it.
set_conf_line() {
    local file="$1" tmp new
    tmp="$(mktemp)"; new="$(mktemp)"
    if [[ -f "$file" ]]; then cat "$file" > "$tmp"; fi
    KEYRE="$2" NEWLINE="$3" STOPRE="${4:-}" CMT="${5:-#}" awk '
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
                if (mode=="active" && i>target && i<=limit && tolower(line[i]) ~ ("^[ \t]*" keyre)) { print substr(cmt,1,1) " " line[i] "   " substr(cmt,1,1) " (duplicate, disabled by cyberpatriot hardening)"; continue }
                print line[i]
            }
            if (!target && !stopline) print nl
        }' "$tmp" > "$new"
    rm -f "$tmp"
    install_if_changed "$new" "$file"
}

# set_ini_value FILE SECTION KEY VALUE : set KEY=VALUE inside [SECTION] of an ini-style file
set_ini_value() {
    local file="$1" tmp new
    tmp="$(mktemp)"; new="$(mktemp)"
    if [[ -f "$file" ]]; then cat "$file" > "$tmp"; fi
    SEC="$2" KEY="$3" VAL="$4" awk '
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
    ' "$tmp" > "$new"
    rm -f "$tmp"
    install_if_changed "$new" "$file"
}

reload_unit() { # reload_unit UNIT : reload (or restart) a running unit
    if unit_active "$1"; then
        run_fix "Reloaded $1" systemctl reload-or-restart "$1" || true
    fi
}

# restart_or_rollback UNIT FILE... : restart; if the unit will not come back, restore the files
restart_or_rollback() {
    local unit="$1" f
    shift
    if ((HAS_SYSTEMD == 0)); then return 0; fi
    if systemctl restart "$unit" >>"$LOG" 2>&1 && sleep 2 && unit_active "$unit"; then
        ok "Restarted $unit with the new settings."
        return 0
    fi
    for f in "$@"; do restore_file "$f"; done
    systemctl restart "$unit" >>"$LOG" 2>&1 || true
    err "$unit would not start with the new settings - changes rolled back (see $LOG)."
    return 0
}

# scan_roots: "/" plus every other local disk partition (a separate /home or /var).
scan_roots() {
    local tgt src fst
    printf '/\n'
    if ! have findmnt; then return 0; fi
    while read -r tgt src fst; do
        if [[ "$tgt" == "/" || ! -d "$tgt" ]]; then continue; fi
        case "$fst" in
            ext2|ext3|ext4|xfs|f2fs|jfs|reiserfs|nilfs2) if [[ "$src" == /dev/* && "$src" != *\[* ]]; then printf '%s\n' "$tgt"; fi ;;
            btrfs) if [[ "$src" == /dev/* ]]; then printf '%s\n' "$tgt"; fi ;;
            zfs) if [[ "$src" != *\[* ]]; then printf '%s\n' "$tgt"; fi ;;
        esac
    done < <(findmnt -rn -o TARGET,SOURCE,FSTYPE 2>/dev/null)
}

# not_owned: read paths on stdin, print the ones that no installed package provides
build_owned_db() {
    if [[ -n "$OWNED_DB" ]]; then return 0; fi
    OWNED_DB="$(mktemp)"
    cat /var/lib/dpkg/info/*.list 2>/dev/null | awk '{
        print
        if ($0 ~ /^\/(lib|lib32|lib64|bin|sbin)\//) print "/usr" $0
        else if ($0 ~ /^\/usr\/(lib|lib32|lib64|bin|sbin)\//) print substr($0, 5)
    }' | sort -u > "$OWNED_DB" || true
}

not_owned() {
    build_owned_db
    awk 'NR==FNR { own[$0]=1; next } !($0 in own)' "$OWNED_DB" - | grep -Ev "$CP_PROTECT_RE" || true
}

detect_os() {
    local k v
    if [[ -r /etc/os-release ]]; then
        while IFS='=' read -r k v; do
            v="${v#\"}"; v="${v%\"}"
            case "$k" in
                ID) OS_ID="$v" ;;
                PRETTY_NAME) OS_NAME="$v" ;;
                ID_LIKE) OS_LIKE="$v" ;;
            esac
        done < /etc/os-release
    fi
    case "$OS_ID" in
        linuxmint) IS_MINT=1 ;;
        ubuntu)    IS_UBUNTU=1 ;;
        debian)    IS_DEBIAN=1 ;;
        *)
            if [[ "$OS_LIKE" == *ubuntu* ]]; then IS_UBUNTU=1
            elif [[ "$OS_LIKE" == *debian* ]]; then IS_DEBIAN=1; fi ;;
    esac
    if [[ -d /run/systemd/system ]]; then HAS_SYSTEMD=1; fi
    if has_package cinnamon || has_package cinnamon-core; then DESKTOP="cinnamon"
    elif has_package mate-session-manager; then DESKTOP="mate"
    elif has_package xfce4-session; then DESKTOP="xfce"
    elif has_package gnome-shell; then DESKTOP="gnome"
    elif has_package plasma-workspace; then DESKTOP="kde"
    fi
}

# Extra README details needed by the added checks (admins, critical services, extra ports).
prompt_readme_extras() {
    local line svc
    local -a tmp=()
    say "A few README details are needed for the extra checks (press Enter to skip any of them)."

    read -r -p "Authorized ADMINISTRATORS from the README (space-separated, blank = none given): " line
    IFS=' ' read -r -a AUTHORIZED_ADMINS <<<"${line//,/ }"

    say "Critical service keywords: ssh apache nginx mysql mariadb postgresql php ftp vsftpd proftpd pure-ftpd samba dns bind mail postfix dovecot cups nfs snmp vnc squid dhcp ldap telnet"
    read -r -p "CRITICAL SERVICES the README says must keep running (blank = ssh only): " line
    line="${line,,}"
    IFS=' ' read -r -a tmp <<<"${line//,/ }"
    CRITICAL_SERVICES=(ssh)
    for svc in "${tmp[@]}"; do
        svc="${svc%.service}"
        if ! in_list "$svc" "${CRITICAL_SERVICES[@]}"; then CRITICAL_SERVICES+=("$svc"); fi
    done

    read -r -p "Extra firewall ports to allow, e.g. 8080/tcp 5000 (blank = none): " line
    IFS=' ' read -r -a EXTRA_PORTS <<<"${line//,/ }"

    if ((${#AUTHORIZED_ADMINS[@]} > 0)); then say "Administrators: $(joined "${AUTHORIZED_ADMINS[@]}")"; else say "Administrators: (none given)"; fi
    say "Critical services: $(joined "${CRITICAL_SERVICES[@]}")"
    if ((${#AUTHORIZED_ADMINS[@]} == 0)); then
        warn "No admin list given: admin-group and sudo-rule fixes will only be reported, not applied."
    fi
}

# Safe to keep: on the README list, an entered admin, or the person running sudo.
is_protected_user() {
    local u="$1"
    if is_authorized_user "$u"; then return 0; fi
    if in_list "$u" "${AUTHORIZED_ADMINS[@]}"; then return 0; fi
    if [[ -n "${SUDO_USER:-}" && "$u" == "$SUDO_USER" ]]; then return 0; fi
    return 1
}

# ------------------------- constants (lists and catalogs) -------------------------

# Service catalog: keywords | packages | systemd units | firewall ports | kind
#   kind: bad - insecure, remove unless the README needs it; situational - fine if the README
#   needs it, otherwise disable; careful - never stopped by this script (SSH).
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

RE_HACKING='^(john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|ophcrack-cli|hashcat|nikto|sqlmap|wireshark|wireshark-qt|wireshark-gtk|wireshark-common|tshark|ettercap-common|ettercap-graphical|ettercap-text-only|kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|rarcrack|reaver|bully|wifite|bettercap|responder|yersinia|netsniff-ng|masscan|zmap|hping3|crackmapexec|enum4linux|smbmap|nbtscan|gobuster|dirb|dirbuster|wfuzz|ffuf|beef-xss|set|maltego|recon-ng|theharvester|weevely|chntpw|samdump2|bloodhound|python3-impacket|impacket-scripts|netcat-traditional|netcat|cryptcat|cewl|macchanger|proxychains|proxychains4|mitmproxy|sslstrip|driftnet|thc-ipv6|thc-hydra|burpsuite|zaproxy|airgeddon|kismet-plugins|pixiewps|mdk3|mdk4|cowpatty|asleap|fern-wifi-cracker|sipcrack|patator|brutespray|dnsenum|dnsrecon|fierce|wpscan|joomscan|commix|routersploit|exploitdb|social-engineer-toolkit|veil|shellter|backdoor-factory|nishang|powersploit|mimikatz|lazagne|freeciv-server)$'
RE_GAMES='^(aisleriot|gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|gnome-2048|four-in-a-row|five-or-more|hitori|iagno|lightsoff|quadrapassel|swell-foop|tali|sgt-puzzles|minetest|minetest-server|luanti|supertux|supertuxkart|0ad|freeciv|freeciv-client-gtk3|freeciv-client-gtk4|wesnoth|wesnoth-core|openttd|frozen-bubble|pingus|neverball|neverputt|extremetuxracer|xonotic|armagetronad|chromium-bsu|freedoom|prboom-plus|openarena|nethack-console|nethack-x11|bsdgames|pacman4console|ninvaders|moon-buggy|steam|steam-installer|steam-launcher|lutris|playonlinux|mahjongg|kpat|ksudoku|kmines|kmahjongg|knights|pychess|gnuchess|xboard|tuxpaint|warzone2100|alien-arena|assaultcube|teeworlds|hedgewars|scummvm|dosbox|mame|retroarch|snes9x-gtk|fceux|mupen64plus-ui-console|dolphin-emu|pcsx2|openra|redeclipse|sauerbraten|tuxmath|gbrainy|kobodeluxe|xmoto|mines|solitaire)$'
RE_P2P='^(transmission|transmission-gtk|transmission-qt|transmission-cli|transmission-common|transmission-daemon|deluge|deluged|deluge-gtk|deluge-web|qbittorrent|qbittorrent-nox|ktorrent|vuze|frostwire|rtorrent|amule|amule-daemon|nicotine|gtk-gnutella|bittornado|tixati|fragments|biglybt)$'
RE_REMOTE='^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc-standalone-server|tigervnc-scraping-server|vino|xrdp|realvnc-vnc-server|nomachine)$'
RE_REVIEW='^(netcat-openbsd|tcpdump|socat|telnet|ftp|tnftp|tor|torbrowser-launcher|aria2|hexchat|irssi|weechat|pidgin|remmina|nfs-common|smbclient|rdesktop|freerdp2-x11|ophcrack-data)$'
PROTECTED_RE='^(ubuntu-desktop|ubuntu-desktop-minimal|ubuntu-standard|ubuntu-minimal|ubuntu-server|mint-meta-.*|cinnamon|cinnamon-core|cinnamon-desktop-environment|mate-desktop-environment.*|xubuntu-desktop|xfce4|gnome-shell|gnome-core|task-.*|xorg|xserver-xorg|xserver-xorg-core|linux-image-.*|linux-generic.*|systemd|sudo|apt|dpkg|network-manager|openssh-server|libc6|bash|coreutils|login|passwd|gdm3|lightdm)$'
CORE_LIMIT_RE='^([[:space:]]*[^#[:space:]][^[:space:]]*[[:space:]]+(soft|hard|-)[[:space:]]+core[[:space:]]+([1-9][0-9]*|unlimited|infinity|-1)([[:space:]].*)?)$'
SAFE_SUID_RE='/(passwd|chsh|chfn|gpasswd|newgrp|su|sudo|sudoedit|mount|umount|fusermount|fusermount3|pkexec|at|crontab|chage|expiry|ssh-agent|wall|write|bsd-write|dotlockfile|mlocate|plocate|locate|unix_chkpwd|pam_extrausers_chkpwd|vmware-user-suid-wrapper|Xorg\.wrap|Xorg|ntfs-3g|ping|ping6|traceroute6\.iputils|mount\.cifs|mount\.nfs|mount\.ecryptfs_private|pppd|dbus-daemon-launch-helper|polkit-agent-helper-1|ssh-keysign|snap-confine|chrome-sandbox|chrome_crashpad_handler|firejail|lxc-user-nic|ksu|staprun|exim4|sendmail|procmail|lockfile|mail-lock|mail-unlock|mail-touchlock|utempter|screen|chkpwd|pt_chown|dmcrypt-get-device|cgexec|newuidmap|newgidmap|landscape-sysinfo|vte-2\.91|gnome-pty-helper|kismet_cap_.*|spice-client-glib-usb-acl-helper|Xvnc|uuidd|mono-sgen|qemu-bridge-helper|cupsd|lppasswd|netreport|usernetctl|userhelper|bwrap|nvidia-modprobe|virtualbox.*|VBox.*|suexec|nfs|rsh|rlogin|rcp)$'
DANGER_SUID_RE='/(find|vi|vim|vim\.basic|vim\.tiny|nano|ed|bash|sh|dash|zsh|ksh|csh|tcsh|fish|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|lua[0-9.]*|php[0-9.]*|node|nodejs|cp|mv|ln|less|more|man|awk|gawk|mawk|nawk|tar|zip|unzip|env|tee|base64|dd|chmod|chown|chgrp|docker|gdb|strace|ltrace|nmap|nc|ncat|netcat|socat|wget|curl|cat|head|tail|sed|xxd|od|hexdump|rsync|scp|ssh|git|make|gcc|cc|busybox|taskset|nice|timeout|xargs|systemctl|journalctl|install|openssl|sqlite3|mysql|emacs|pico|view|rview|rvim|watch|time|stdbuf|flock|ionice|setarch|unshare|nsenter|chroot|runuser|start-stop-daemon|cpulimit|expect|tclsh|wish|gimp|ip|aria2c|rlwrap|script|pkexec_old)$'
SUSPICIOUS_RE='(\bnc\b|\bncat\b|netcat|/dev/tcp/|/dev/udp/|bash -i|sh -i|mkfifo|\bsocat\b|(curl|wget)[^|]*\|[[:space:]]*(sudo )?(ba)?sh|base64 (-d|--decode)|python[0-9.]* -c|perl -e|php -r|ruby -e|chmod [ugoa]*\+s|chmod [0-7]?[4-7][0-7]{3}|\bnohup\b|xmrig|minerd|cryptonight|/tmp/\.|/dev/shm/)'
CP_PROTECT_RE='[Cc][Yy][Bb][Ee][Rr][Pp][Aa][Tt][Rr][Ii][Oo][Tt]|CCS[A-Za-z]*|[Ss]coring'

FIREFOX_BAD_PREFS=(
  "dom.disable_open_during_load"            # Block pop-up windows
  "xpinstall.whitelist.required"            # Warn when websites try to install add-ons
  "xpinstall.signatures.required"           # Only signed add-ons
  "extensions.blocklist.enabled"            # Mozilla's list of known-bad add-ons
  "browser.safebrowsing.malware.enabled"    # Block dangerous and deceptive content
  "browser.safebrowsing.phishing.enabled"
  "browser.safebrowsing.downloads.enabled"  # Block dangerous downloads
)

# --------------------------- password policy (login.defs) ---------------------------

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

# Toolkit additions: maximum age, warning period, strong hash for new passwords.
set_login_defs_aging() {
    local file="/etc/login.defs" enc
    CONF_CHANGED=0
    set_conf_line "$file" "pass_max_days[ \\t]" $'PASS_MAX_DAYS\t90'
    set_conf_line "$file" "pass_warn_age[ \\t]" $'PASS_WARN_AGE\t14'
    enc="$(awk 'toupper($1)=="ENCRYPT_METHOD"{print toupper($2)}' "$file" | head -n 1 || true)"
    if [[ -z "$enc" || "$enc" == "DES" || "$enc" == "MD5" ]]; then
        set_conf_line "$file" "encrypt_method[ \\t]" "ENCRYPT_METHOD SHA512"
    fi
    if ((CONF_CHANGED)); then
        ok "Set PASS_MAX_DAYS 90, PASS_WARN_AGE 14 (and a strong ENCRYPT_METHOD if needed) in /etc/login.defs"
    else
        say "login.defs already has the password aging defaults."
    fi
}

# login.defs only affects NEW users, so apply the same rules to existing users.
apply_password_aging_to_users() {
    local u min max warn_age
    local -a human=()
    mapfile -t human < <(list_human_users)
    while IFS=: read -r u _ _ min max warn_age _; do
        if ! in_list "$u" "${human[@]}"; then continue; fi
        if [[ "$max" == "90" && "$min" == "7" && "$warn_age" == "14" ]]; then continue; fi
        run_fix "Password aging for $u: max 90, min 7, warn 14 days" chage -M 90 -m 7 -W 14 "$u" || true
    done < /etc/shadow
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

    # Complexity rules in pwquality.conf (toolkit).
    local conf="/etc/security/pwquality.conf" kv key re
    CONF_CHANGED=0
    for kv in "minlen = 12" "dcredit = -1" "ucredit = -1" "lcredit = -1" "ocredit = -1" \
              "difok = 3" "maxrepeat = 3" "usercheck = 1" "dictcheck = 1" "enforce_for_root"; do
        key="${kv%% *}"
        if [[ "$kv" == *=* ]]; then re="${key}[ \\t]*="; else re="$key"; fi
        set_conf_line "$conf" "$re" "$kv"
    done
    if ((CONF_CHANGED)); then ok "Set complexity rules in $conf"; fi

    local file="/etc/pam.d/common-password"
    backup_file "$file"
    local pwq_args="retry=3 minlen=12 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 maxrepeat=3 reject_username enforce_for_root"

    if grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$file"; then
        sed -i -E "s/^([[:space:]]*password[[:space:]]+[^[:space:]]+[[:space:]]+pam_pwquality\.so).*/\1 $pwq_args/" "$file"
    elif find_pam_module pam_pwquality.so; then
        sed -i -E "0,/^[[:space:]]*password[[:space:]].*pam_unix\.so/s//password\trequisite\t\t\tpam_pwquality.so $pwq_args\n&/" "$file"
        sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/{/use_authtok/!s/pam_unix\.so/pam_unix.so use_authtok try_first_pass/}' "$file"
    else
        warn "Could not find the expected pam_pwquality line. No PAM line was inserted automatically."
        warn "Inspect /etc/pam.d/common-password manually."
        return
    fi

    # Password history, length and hash on the pam_unix password line (toolkit).
    if grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*remember=' "$file"; then
        sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/remember=[0-9]+/remember=5/' "$file"
    else
        sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/$/ remember=5/' "$file"
    fi
    if ! grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix\.so.*minlen=' "$file"; then
        sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/$/ minlen=12/' "$file"
    fi
    sed -i -E '/^[[:space:]]*password[[:space:]].*pam_unix\.so/s/[[:space:]]+md5([[:space:]]|$)/ sha512\1/' "$file"
    if [[ ! -f /etc/security/opasswd ]]; then install -m 600 /dev/null /etc/security/opasswd; fi
    ok "Configured pam_pwquality minimum length 12, complexity rules and a 5-password history"
}

remove_nullok() {
    local file
    for file in /etc/pam.d/common-auth /etc/pam.d/common-password; do
        if [[ ! -f "$file" ]]; then continue; fi
        backup_file "$file"
        if grep -Eq 'pam_unix\.so.*nullok' "$file"; then
            sed -i -E '/pam_unix\.so/ s/[[:space:]]nullok(_secure)?//g' "$file"
            ok "Removed nullok from pam_unix entries in $(basename "$file")"
        else
            say "No pam_unix nullok option found in $(basename "$file")."
        fi
    done
}

configure_faillock() {
    warn "PAM account lockout changes can lock users out if configured incorrectly."
    if ! confirm "Configure the faillock PAM profiles from the Debian answer key?"; then
        warn "Skipped PAM faillock configuration."
        return
    fi

    local ca="/etc/pam.d/common-auth" cacct="/etc/pam.d/common-account"

    if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)\.so' "$ca" 2>/dev/null; then
        ok "Account lockout is already configured in common-auth."
    elif find_pam_module pam_faillock.so; then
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
    elif find_pam_module pam_tally2.so; then
        # Older systems (toolkit fallback): pam_tally2 instead of pam_faillock.
        backup_file "$ca"
        backup_file "$cacct"
        sed -i -E '0,/^[[:space:]]*auth[[:space:]]/s//auth\trequired\t\t\tpam_tally2.so onerr=fail audit deny=5 unlock_time=900\n&/' "$ca"
        if ! grep -q 'pam_tally2\.so' "$cacct"; then printf 'account\trequired\t\t\tpam_tally2.so\n' >> "$cacct"; fi
        ok "Enabled pam_tally2 lockout (5 tries, 15 minutes)."
    else
        warn "Neither pam_faillock nor pam_tally2 is available on this system."
        return
    fi

    if find_pam_module pam_faillock.so; then
        # Lockout thresholds and the account line (toolkit): 5 tries, 15 minute lock.
        CONF_CHANGED=0
        set_conf_line /etc/security/faillock.conf "deny[ \\t]*=" "deny = 5"
        set_conf_line /etc/security/faillock.conf "unlock_time[ \\t]*=" "unlock_time = 900"
        set_conf_line /etc/security/faillock.conf "fail_interval[ \\t]*=" "fail_interval = 900"
        if ((CONF_CHANGED)); then ok "faillock.conf: 5 tries, 15 minute lock."; fi
        if [[ -f "$cacct" ]] && ! grep -q 'pam_faillock\.so' "$cacct"; then
            backup_file "$cacct"
            printf 'account\trequired\t\t\tpam_faillock.so\n' >> "$cacct"
            ok "Added pam_faillock to common-account."
        fi
    fi
    warn "Test now: open a NEW terminal and run 'su - <an authorized user>'. Keep this window open until it works."
}

# ------------------------------- user and group review -------------------------------

delete_user() { # kill the user's processes, then remove the account (home is kept)
    pkill -KILL -u "$1" 2>/dev/null || true
    sleep 1
    userdel "$1" 2>/dev/null || userdel -f "$1"
}

password_is_strong() {
    local p="$1"
    [[ ${#p} -ge 12 && "$p" =~ [A-Z] && "$p" =~ [a-z] && "$p" =~ [0-9] && "$p" =~ [^A-Za-z0-9] ]]
}

set_user_passwords() {
    local u p1 p2 skip_line
    local -a targets=() skip=()
    say "Setting strong passwords for the authorized users (planted users often have weak ones)."
    warn "The README says not to change the primary auto-login user's password."
    read -r -p "Users to SKIP (space-separated, e.g. the auto-login user; blank = none): " skip_line
    IFS=' ' read -r -a skip <<<"${skip_line//,/ }"
    for u in "${AUTHORIZED_USERS[@]}" "${AUTHORIZED_ADMINS[@]}"; do
        if [[ -n "${SUDO_USER:-}" && "$u" == "$SUDO_USER" ]]; then continue; fi
        if in_list "$u" "${skip[@]}"; then continue; fi
        if in_list "$u" "${targets[@]}"; then continue; fi
        if id "$u" >/dev/null 2>&1; then targets+=("$u"); fi
    done
    if ((${#targets[@]} == 0)); then
        say "No other authorized users to set passwords for."
        return 0
    fi
    say "Users that will get the new password: $(joined "${targets[@]}")"
    say "(Your own account ${SUDO_USER:-root} is NOT changed.) Write the password down!"
    while true; do
        read -r -s -p "New password (12+ chars, upper, lower, number, symbol; blank = skip): " p1
        echo
        if [[ -z "$p1" ]]; then warn "Password changes skipped."; return 0; fi
        if ! password_is_strong "$p1"; then
            warn "Too weak. Use 12+ characters with upper, lower, number and symbol."
            continue
        fi
        read -r -s -p "Type it again: " p2
        echo
        if [[ "$p1" == "$p2" ]]; then break; fi
        warn "They did not match - try again."
    done
    for u in "${targets[@]}"; do
        if printf '%s:%s\n' "$u" "$p1" | chpasswd 2>>"$LOG"; then
            ok "Set a strong password for $u"
        else
            err "Could not set password for $u"
        fi
    done
}

lock_root_password() {
    local rstat
    rstat="$(passwd -S root 2>/dev/null | awk '{print $2}' || true)"
    if [[ "$rstat" == L* ]]; then
        ok "Root password is locked (use sudo instead)."
    elif [[ -z "${SUDO_USER:-}" || "$SUDO_USER" == "root" ]]; then
        warn "Root is not locked, but you ran this as root without sudo - locking root could lock you out."
    elif ! user_in_group "$SUDO_USER" sudo && ! user_in_group "$SUDO_USER" admin && ! user_in_group "$SUDO_USER" wheel; then
        warn "Root is not locked, but $SUDO_USER is not in the sudo group yet - not locking root."
    elif confirm "Lock root's password (you will still use sudo)?"; then
        run_fix "Locked root's password" passwd -l root || true
    fi
}

review_users_and_groups() {
    local u g m line uidmin
    local -a uid0=() human=() hidden=() empty=() members_arr=() admin_groups=()

    say "Looking for extra root accounts (UID 0)."
    mapfile -t uid0 < <(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
    if ((${#uid0[@]} == 0)); then ok "Only root has UID 0."; fi
    for u in "${uid0[@]}"; do
        warn "Account '$u' has UID 0 (it is secretly a root account)."
        if confirm "Delete the hidden root account '$u'?"; then
            run_fix "Deleted hidden root account $u" userdel -f "$u" || true
        fi
    done

    say "Comparing local accounts with the README list."
    mapfile -t human < <(list_human_users)
    for u in "${human[@]}"; do
        if is_protected_user "$u"; then continue; fi
        warn "User '$u' is NOT in the README authorized list."
        if confirm "Delete unauthorized user '$u'? (their home folder is kept for forensics)"; then
            if run_fix "Deleted unauthorized user $u" delete_user "$u"; then
                if [[ -d "/home/$u" ]]; then say "/home/$u was kept. Check it for forensics answers before removing it."; fi
            fi
        fi
    done
    for u in "${AUTHORIZED_USERS[@]}" "${AUTHORIZED_ADMINS[@]}"; do
        if id "$u" >/dev/null 2>&1; then continue; fi
        warn "User '$u' is in the README but does not exist on this machine."
        if confirm "Create user '$u'?"; then
            run_fix "Created user $u" useradd -m -s /bin/bash "$u" || true
        fi
    done

    say "Looking for hidden users (low UID but a real login shell)."
    uidmin="$(awk '/^UID_MIN/{print $2}' /etc/login.defs 2>/dev/null || true)"; uidmin="${uidmin:-1000}"
    mapfile -t hidden < <(awk -F: -v min="$uidmin" '$3>0 && $3<min && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7!="" {print $1" (UID "$3", shell "$7", home "$6")"}' /etc/passwd)
    if ((${#hidden[@]} == 0)); then ok "No hidden users with login shells."; fi
    for line in "${hidden[@]}"; do
        u="${line%% *}"
        if [[ "$u" == "postgres" ]]; then continue; fi   # the PostgreSQL account normally has a shell
        warn "Hidden user with a login shell: $line"
        if confirm "Delete '$u'? (say NO if it belongs to an installed program)"; then
            run_fix "Deleted hidden user $u" delete_user "$u" || true
        elif confirm "Change $u's shell to nologin instead (blocks logins)?"; then
            run_fix "Set shell of $u to /usr/sbin/nologin" usermod -s /usr/sbin/nologin "$u" || true
        fi
    done

    say "Checking who has administrator (sudo) rights."
    for g in sudo admin wheel; do
        if getent group "$g" >/dev/null; then admin_groups+=("$g"); fi
    done
    if ((${#AUTHORIZED_ADMINS[@]} == 0)); then
        warn "No admin list entered - admin group membership is only reported (see the audit)."
    else
        for g in "${admin_groups[@]}"; do
            IFS=',' read -r -a members_arr <<<"$(getent group "$g" | cut -d: -f4)"
            for m in "${members_arr[@]}"; do
                if in_list "$m" "${AUTHORIZED_ADMINS[@]}"; then continue; fi
                warn "'$m' is in the '$g' (admin) group but is NOT an authorized admin."
                if confirm "Remove '$m' from the '$g' group?"; then
                    run_fix "Removed $m from group $g" gpasswd -d "$m" "$g" || true
                fi
            done
        done
        if getent group sudo >/dev/null; then
            for u in "${AUTHORIZED_ADMINS[@]}"; do
                if ! id "$u" >/dev/null 2>&1; then continue; fi
                if user_in_group "$u" sudo; then continue; fi
                warn "Authorized admin '$u' is not in the sudo group."
                if confirm "Add '$u' to the sudo group?"; then
                    run_fix "Added $u to group sudo" usermod -aG sudo "$u" || true
                fi
            done
        fi

        say "Checking other powerful groups (root, shadow, disk, kmem, docker, lxd)."
        for g in root shadow disk kmem docker lxd; do
            if ! getent group "$g" >/dev/null; then continue; fi
            IFS=',' read -r -a members_arr <<<"$(getent group "$g" | cut -d: -f4)"
            for m in "${members_arr[@]}"; do
                if in_list "$m" "${AUTHORIZED_ADMINS[@]}"; then continue; fi
                warn "'$m' is in the powerful '$g' group."
                if confirm "Remove '$m' from '$g'?"; then
                    run_fix "Removed $m from group $g" gpasswd -d "$m" "$g" || true
                fi
            done
        done
    fi

    say "Looking for accounts with NO password."
    mapfile -t empty < <(awk -F: '$2=="" {print $1}' /etc/shadow)
    if ((${#empty[@]} == 0)); then ok "No accounts with empty passwords."; fi
    for u in "${empty[@]}"; do
        warn "Account '$u' has an EMPTY password."
        if ! is_protected_user "$u"; then
            if confirm "Lock the password of '$u'?"; then
                run_fix "Locked password of $u" passwd -l "$u" || true
            fi
        fi
    done

    lock_root_password
}

# --------------------------------- kernel / sysctl ---------------------------------

SYSCTL_FILE="/etc/sysctl.d/99-cyberpatriot-hardening.conf"

# Other sysctl files can override ours (the last one wins), so comment out their
# conflicting lines. Files in /usr/lib/sysctl.d that no package installed were planted.
disable_conflicting_sysctl_lines() { # args: KEY=VALUE settings
    local f s key val line
    local -a files=(/etc/sysctl.conf) more=() conflicts=()
    for f in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf; do
        if [[ -f "$f" && "$f" != "$SYSCTL_FILE" ]]; then files+=("$f"); fi
    done
    mapfile -t more < <(for f in /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf; do
        if [[ -f "$f" && ! -L "$f" ]]; then readlink -f "$f"; fi
    done | sort -u | not_owned)
    files+=("${more[@]}")
    for f in "${files[@]}"; do
        if [[ ! -f "$f" || -L "$f" ]]; then continue; fi
        conflicts=()
        for s in "$@"; do
            key="${s%%=*}"; val="${s#*=}"
            if grep -Eq "^[[:space:]]*${key//./\\.}[[:space:]]*=" "$f" && \
               ! grep -Eq "^[[:space:]]*${key//./\\.}[[:space:]]*=[[:space:]]*${val}[[:space:]]*$" "$f"; then
                conflicts+=("$key")
            fi
        done
        if ((${#conflicts[@]} == 0)); then continue; fi
        backup_file "$f"
        for key in "${conflicts[@]}"; do
            sed -i -E "s/^([[:space:]]*${key//./\\.}[[:space:]]*=.*)/# \1   # overridden by cyberpatriot hardening/" "$f"
        done
        ok "Commented out conflicting sysctl settings in $f: $(joined "${conflicts[@]}")"
    done
}

configure_core_dumps() {
    local lim
    say "Turning off core dumps (a crash dump can contain passwords and keys)."
    for lim in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
        if [[ ! -f "$lim" ]]; then continue; fi
        if [[ "$lim" != "/etc/security/limits.conf" ]] && ! grep -Eq "$CORE_LIMIT_RE" "$lim"; then continue; fi
        backup_file "$lim"
        sed -i -E "s/$CORE_LIMIT_RE/# \\1   # disabled by cyberpatriot hardening (core dumps off)/" "$lim"
        if [[ "$lim" == "/etc/security/limits.conf" ]]; then
            set_conf_line "$lim" "\\*[ \\t]+hard[ \\t]+core[ \\t]" "*               hard    core            0" "^#[ \\t]*end of file"
        fi
    done
    if [[ -f /etc/systemd/coredump.conf ]]; then
        set_ini_value /etc/systemd/coredump.conf Coredump Storage none
        set_ini_value /etc/systemd/coredump.conf Coredump ProcessSizeMax 0
    fi
    ok "Core dump limits checked (limits.conf, limits.d, coredump.conf)."
}

configure_sysctl() {
    local s key val cur keep_forwarding=0
    local -a settings=(
        "net.ipv4.tcp_syncookies=1"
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
    # The answer key turns IPv4 forwarding off. A README that lists a router/VPN/Docker
    # service may need it, so ask before disabling forwarding in that case only.
    if is_critical router forwarding ip_forward vpn docker; then
        warn "The README lists a service that may need IP forwarding (router/VPN/Docker)."
        if ! confirm "Still disable IP forwarding (answer key setting)?"; then keep_forwarding=1; fi
    fi
    if ((keep_forwarding == 0)); then
        settings+=("net.ipv4.ip_forward=0" "net.ipv6.conf.all.forwarding=0")
    fi

    backup_file "$SYSCTL_FILE"
    {
        printf '%s\n' "# CyberPatriot Debian 12 training baseline"
        printf '%s\n' "${settings[@]}"
    } > "$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    disable_conflicting_sysctl_lines "${settings[@]}"
    if ! sysctl --system >>"$LOG" 2>&1; then
        warn "sysctl --system reported errors (some keys may not exist on this kernel). See $LOG."
    fi
    ok "Enabled TCP SYN cookies and disabled IPv4 forwarding (plus the other kernel/network settings)."

    for s in "${settings[@]}"; do
        key="${s%%=*}"; val="${s#*=}"
        cur="$(sysctl -n "$key" 2>/dev/null || true)"
        if [[ -n "$cur" && "$cur" != "$val" ]]; then
            warn "$key is $cur right now (wanted $val). It may need a reboot."
        fi
    done
    configure_core_dumps
}

# ----------------------------------- firewall -----------------------------------

critical_ports() { # print the firewall ports needed by the README critical services
    local entry kw pk un po kind p
    local -a kwa pka pa
    for entry in "${SERVICE_CATALOG[@]}"; do
        IFS='|' read -r kw pk un po kind <<<"$entry"
        IFS=' ' read -r -a kwa <<<"$kw"
        IFS=' ' read -r -a pka <<<"$pk"
        if ! is_critical "${kwa[@]}"; then continue; fi
        for p in "${pka[@]}"; do
            if has_package "$p"; then
                IFS=' ' read -r -a pa <<<"$po"
                for p in "${pa[@]}"; do printf '%s\n' "$p"; done
                break
            fi
        done
    done
    for p in "${EXTRA_PORTS[@]}"; do printf '%s\n' "$p"; done
}

configure_ufw() {
    local p
    local -a ports=()
    if ! has_package ufw; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y ufw
    fi

    # The README explicitly requires remote SSH access. Add the SSH rule before
    # enabling UFW so a remote administrator is less likely to be locked out.
    if has_package openssh-server || systemctl is-active --quiet ssh 2>/dev/null; then
        ufw allow OpenSSH || true
    fi

    # Ports for the critical services the README lists (toolkit).
    mapfile -t ports < <(critical_ports | awk 'NF && !seen[$0]++')
    for p in "${ports[@]}"; do
        run_fix "Allowed port $p (needed by a critical service)" ufw allow "$p" || true
    done

    if grep -q '^DEFAULT_INPUT_POLICY="DROP"' /etc/default/ufw 2>/dev/null; then
        ok "Incoming connections are blocked by default."
    else
        run_fix "Blocked incoming connections by default" ufw default deny incoming || true
    fi
    if grep -q '^DEFAULT_OUTPUT_POLICY="ACCEPT"' /etc/default/ufw 2>/dev/null; then
        ok "Outgoing connections are allowed (needed for updates)."
    else
        run_fix "Allowed outgoing connections by default" ufw default allow outgoing || true
    fi
    CONF_CHANGED=0
    set_conf_line /etc/default/ufw "ipv6[ \\t]*=" "IPV6=yes"
    if ((CONF_CHANGED)); then ok "UFW now also protects IPv6."; fi

    if ufw status | grep -q '^Status: active'; then
        ok "UFW is already active."
    elif confirm "Enable UFW now? (OpenSSH will be allowed first if available)"; then
        ufw --force enable
        ok "UFW enabled."
    else
        warn "Skipped enabling UFW."
    fi
    run_fix "Firewall logging is on" ufw logging on || true
}

# --------------------------------- file permissions ---------------------------------

fix_shadow_permissions() {
    if [[ -e /etc/shadow ]]; then
        chmod 640 /etc/shadow
        if getent group shadow >/dev/null; then chown root:shadow /etc/shadow; else chown root:root /etc/shadow; fi
        ok "Set /etc/shadow permissions to 640."
    fi
}

set_perm() { # set_perm PATH MODE OWNER GROUP : check and fix ownership and mode
    local path="$1" mode="$2" owner="$3" group="$4" cur
    if [[ ! -e "$path" ]]; then return 0; fi
    cur="$(stat -c '%a %U %G' "$path")"
    if [[ "$cur" == "$mode $owner $group" ]]; then
        ok "$path is $mode $owner:$group"
        return 0
    fi
    if chown "$owner:$group" "$path" && chmod "$mode" "$path"; then
        ok "$path: set to $mode $owner:$group (was $cur)"
    else
        err "Could not fix permissions on $path"
    fi
}

fix_system_file_permissions() {
    local f shadow_grp="shadow"
    if ! getent group shadow >/dev/null; then shadow_grp="root"; fi
    say "Checking permissions on important system files."
    set_perm /etc/passwd 644 root root
    set_perm /etc/group 644 root root
    set_perm /etc/gshadow 640 root "$shadow_grp"
    set_perm /etc/shadow- 640 root "$shadow_grp"
    set_perm /etc/gshadow- 640 root "$shadow_grp"
    set_perm /etc/sudoers 440 root root
    set_perm /etc/sudoers.d 750 root root
    for f in /etc/sudoers.d/*; do
        if [[ -f "$f" ]]; then set_perm "$f" 440 root root; fi
    done
    set_perm /etc/ssh/sshd_config 600 root root
    for f in /etc/ssh/ssh_host_*_key; do
        if [[ -f "$f" ]]; then set_perm "$f" 600 root root; fi
    done
    for f in /etc/ssh/ssh_host_*_key.pub; do
        if [[ -f "$f" ]]; then set_perm "$f" 644 root root; fi
    done
    set_perm /etc/crontab 600 root root
    for f in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        set_perm "$f" 700 root root
    done
    set_perm /etc/hosts 644 root root
    set_perm /etc/fstab 644 root root
    set_perm /etc/login.defs 644 root root
    set_perm /etc/security/opasswd 600 root root
    set_perm /etc/pam.d 755 root root
    set_perm /root 700 root root
    set_perm /tmp 1777 root root
    set_perm /var/tmp 1777 root root
    set_perm /usr/bin/sudo 4755 root root
}

review_home_permissions() {
    local u home mode owner
    local -a human=()
    say "Checking home folder permissions (other users should not be able to look inside)."
    mapfile -t human < <(list_human_users)
    for u in "${human[@]}"; do
        home="$(getent passwd "$u" | cut -d: -f6)"
        if [[ ! -d "$home" || "$home" != /home/* ]]; then continue; fi
        mode="$(stat -c '%a' "$home")"; owner="$(stat -c '%U' "$home")"
        if [[ "$owner" != "$u" ]]; then
            warn "$home is owned by '$owner', not '$u'."
            if confirm "Give $home back to $u?"; then run_fix "chown $u $home" chown "$u:" "$home" || true; fi
        fi
        if (( 8#$mode & 8#007 )); then
            run_fix "$home: removed access for other users (was $mode)" chmod o-rwx "$home" || true
        else
            ok "$home is private ($mode)"
        fi
    done
}

review_world_writable_and_suid() {
    local f c path
    local -a roots=() ww=() wwd=() suid=() danger=() caps=()
    local -a prune=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /tmp -o -path /var/tmp -o -path /var/crash -o -path /dev/shm -o -ipath '*cyberpatriot*' )
    mapfile -t roots < <(scan_roots)

    say "Looking for world-writable files (anyone can change them)."
    mapfile -t ww < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f -perm -0002 -print 2>/dev/null || true)
    if ((${#ww[@]} == 0)); then
        ok "No world-writable files."
    else
        warn "${#ww[@]} file(s) can be changed by ANY user."
        show_list 15 "${ww[@]}"
        if confirm "Remove 'everyone can write' from these files?"; then
            run_fix "Removed world-write from ${#ww[@]} files" chmod o-w -- "${ww[@]}" || true
        fi
    fi
    mapfile -t wwd < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type d -perm -0002 ! -perm -1000 -print 2>/dev/null || true)
    if ((${#wwd[@]} == 0)); then
        ok "All world-writable folders have the sticky bit."
    else
        warn "${#wwd[@]} folder(s) are writable by anyone without the sticky bit (users can delete each other's files)."
        show_list 10 "${wwd[@]}"
        if confirm "Add the sticky bit to these folders?"; then
            run_fix "Added sticky bit to ${#wwd[@]} folders" chmod +t -- "${wwd[@]}" || true
        fi
    fi

    say "Looking for dangerous SUID/SGID programs (find, vim, bash, python ... must never be SUID)."
    mapfile -t suid < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null || true)
    for f in "${suid[@]}"; do
        if [[ "$f" =~ $DANGER_SUID_RE ]]; then danger+=("$f"); fi
    done
    if ((${#danger[@]} == 0)); then ok "No dangerous SUID/SGID programs."; fi
    for f in "${danger[@]}"; do
        warn "DANGEROUS: $f has SUID/SGID set (lets any user become root)."
        if confirm "Remove SUID/SGID from $f?"; then
            run_fix "Removed SUID/SGID from $f" chmod u-s,g-s "$f" || true
        fi
    done

    if have getcap; then
        say "Looking for programs with dangerous file capabilities (a hidden form of SUID)."
        mapfile -t caps < <(getcap -r / 2>/dev/null | grep -Ev '/(ping|mtr-packet|gst-ptp-helper|arping|clockdiff|rlogin|dumpcap|fping|traceroute6\.iputils) |^/snap/|^/proc/' || true)
        for c in "${caps[@]}"; do
            path="${c%% *}"
            if [[ "$c" =~ cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|chown|fowner) ]]; then
                warn "Dangerous capability: $c"
                if confirm "Remove the capabilities from $path?"; then
                    run_fix "Removed capabilities from $path" setcap -r "$path" || true
                fi
            fi
        done
    fi
}

# ------------------------------------- SSH -------------------------------------

sshd_test() { install -d -m 0755 -o root -g root /run/sshd && sshd -t; }

configure_ssh_root_login() {
    if ! command -v sshd >/dev/null 2>&1; then
        warn "sshd was not found; skipped SSH configuration."
        return
    fi

    local dir="/etc/ssh/sshd_config.d"
    local file="$dir/00-cyberpatriot-hardening.conf"
    local conf="/etc/ssh/sshd_config"
    local s key f pw pattern=""
    local -a settings=(
        "PermitRootLogin no"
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
    local -a touched=()
    read -r -p "SSH PasswordAuthentication: [k]eep as it is, [y]es, [n]o (default keep): " pw
    case "${pw,,}" in
        y|yes) settings+=("PasswordAuthentication yes") ;;
        n|no)
            warn "Only choose 'no' if every authorized user already has an SSH key (the README requires remote login)."
            if confirm "Really disable SSH password logins?"; then settings+=("PasswordAuthentication no"); fi ;;
    esac

    mkdir -p "$dir"
    backup_file "$file"
    printf '%s\n' "${settings[@]}" > "$file"
    chmod 644 "$file"

    # Same settings in the main file (a first match there would win over the drop-in).
    if [[ -f "$conf" ]]; then
        CONF_CHANGED=0
        for s in "${settings[@]}"; do
            key="${s%% *}"
            set_conf_line "$conf" "${key,,}[ \\t]" "$s" "^[ \\t]*match[ \\t]"
        done
        if ((CONF_CHANGED)); then touched+=("$conf"); fi
    fi

    # Other drop-in files are read FIRST and the first value wins, so a planted
    # file there can override everything above. Comment out those settings.
    for s in "${settings[@]}"; do pattern="$pattern|${s%% *}"; done
    pattern="${pattern#|}"
    for f in "$dir"/*.conf; do
        if [[ ! -f "$f" || "$f" == "$file" ]]; then continue; fi
        if grep -Eiq "^[[:space:]]*($pattern)[[:space:]]" "$f"; then
            backup_file "$f"
            sed -i -E "s/^([[:space:]]*($pattern)[[:space:]].*)/# \1   # overridden by cyberpatriot hardening/I" "$f"
            touched+=("$f")
        fi
    done

    # Login warning banner shown before login (toolkit).
    if ! grep -qi 'authorized' /etc/issue.net 2>/dev/null; then
        backup_file /etc/issue.net
        cat > /etc/issue.net <<'EOF'
*******************************************************************
*  WARNING: Authorized users only. All activity may be monitored   *
*  and reported. Disconnect now if you are not authorized.         *
*******************************************************************
EOF
        ok "Set the login warning banner (/etc/issue.net)."
    fi

    if sshd_test; then
        if systemctl is-active --quiet ssh; then
            systemctl reload ssh
        elif systemctl is-active --quiet sshd; then
            systemctl reload sshd
        elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
            say "SSH starts on demand (ssh.socket): the next login uses the new settings."
        fi
        ok "Set PermitRootLogin no and the other SSH settings; SSH service was not stopped or disabled."
        if unit_active ssh.socket && grep -Eiqs '^[[:space:]]*(Port|ListenAddress)[[:space:]]' "$conf" "$dir"/*.conf; then
            warn "ssh.socket decides which port SSH listens on: after changing Port/ListenAddress run: sudo systemctl daemon-reload && sudo systemctl restart ssh.socket"
        fi
    else
        err "SSH configuration validation failed. Restoring previous drop-in."
        if [[ -e "$BACKUP_DIR$file" ]]; then
            cp -a "$BACKUP_DIR$file" "$file"
        else
            rm -f "$file"
        fi
        for f in "${touched[@]}"; do restore_file "$f"; done
        return 1
    fi
}


# ------------------------------- updates and services -------------------------------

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

# Toolkit additions: automatic security updates and related APT settings.
configure_automatic_updates() {
    local f="/etc/apt/apt.conf.d/20auto-upgrades"
    CONF_CHANGED=0
    if ! ensure_pkg unattended-upgrades "automatic security updates"; then return 0; fi
    set_conf_line "$f" "apt::periodic::unattended-upgrade[ \\t]" 'APT::Periodic::Unattended-Upgrade "1";' "" "/"
    set_conf_line "$f" "apt::periodic::download-upgradeable-packages[ \\t]" 'APT::Periodic::Download-Upgradeable-Packages "1";' "" "/"
    set_conf_line "$f" "apt::periodic::autocleaninterval[ \\t]" 'APT::Periodic::AutocleanInterval "7";' "" "/"
    if [[ -f /etc/apt/apt.conf.d/10periodic ]]; then
        set_conf_line /etc/apt/apt.conf.d/10periodic "apt::periodic::update-package-lists[ \\t]" 'APT::Periodic::Update-Package-Lists "1";' "" "/"
        set_conf_line /etc/apt/apt.conf.d/10periodic "apt::periodic::download-upgradeable-packages[ \\t]" 'APT::Periodic::Download-Upgradeable-Packages "1";' "" "/"
    fi
    if [[ -f /etc/apt/apt.conf.d/50unattended-upgrades ]] && \
       grep -Eq '^[[:space:]]*Unattended-Upgrade::Automatic-Reboot[[:space:]]+"true"' /etc/apt/apt.conf.d/50unattended-upgrades; then
        set_conf_line /etc/apt/apt.conf.d/50unattended-upgrades "unattended-upgrade::automatic-reboot[ \\t]" 'Unattended-Upgrade::Automatic-Reboot "false";' "" "/"
    fi
    if ((CONF_CHANGED)); then ok "Daily update checks and automatic security updates configured (no automatic reboots)."; else ok "Automatic update settings are already correct."; fi
    if ((IS_MINT)) && have mintupdate-automation; then
        if systemctl is-enabled --quiet mintupdate-automation-upgrade.timer 2>/dev/null; then
            ok "Mint automatic updates are on."
        else
            run_fix "Turned on Mint's automatic updates" mintupdate-automation upgrade enable || true
        fi
    fi
}

disable_unneeded_services() {
    local entry kw pk un po kind pkgs name u service
    local -a kwa pka una pkgs_arr units
    if ((HAS_SYSTEMD == 0)); then warn "systemd is not running here - can only remove packages, not stop services."; fi

    for entry in "${SERVICE_CATALOG[@]}"; do
        IFS='|' read -r kw pk un po kind <<<"$entry"
        IFS=' ' read -r -a kwa <<<"$kw"
        IFS=' ' read -r -a pka <<<"$pk"
        IFS=' ' read -r -a una <<<"$un"
        pkgs_arr=(); units=()
        for u in "${pka[@]}"; do if has_package "$u"; then pkgs_arr+=("$u"); fi; done
        for u in "${una[@]}"; do if unit_exists "$u"; then units+=("$u"); fi; done
        if ((${#pkgs_arr[@]} == 0 && ${#units[@]} == 0)); then continue; fi
        name="${kwa[0]}"
        pkgs="$(joined "${pkgs_arr[@]}")"

        if is_critical "${kwa[@]}"; then
            for u in "${units[@]}"; do
                if [[ "$u" == *.socket || "$u" == *.path ]]; then continue; fi
                if unit_active "$u"; then
                    ok "Critical service '$u' is running (keeping it)."
                elif unit_active "${u%.service}.socket"; then
                    ok "Critical service '$u' starts on demand (keeping it)."
                elif confirm "Start critical service '$u'? (the README says it must run)"; then
                    run_fix "Started critical service $u" systemctl enable --now "$u" || true
                fi
            done
            if ((${#units[@]} == 0)); then ok "Critical service '$name' is installed (keeping it)."; fi
            continue
        fi

        case "$kind" in
            bad)
                warn "'$name' is installed ($pkgs) - it is insecure and the README does not list it."
                if ((${#pkgs_arr[@]} > 0)) && confirm "Remove $name completely ($pkgs)?"; then
                    run_fix "Removed $name" env DEBIAN_FRONTEND=noninteractive apt-get purge -y "${pkgs_arr[@]}" || true
                fi ;;
            careful)
                # SSH is never stopped by this script (the README requires remote login).
                say "'$name' is installed and is left running." ;;
            situational)
                warn "'$name' is installed ($pkgs) but the README does not list it as critical."
                if confirm "Disable and stop $name? (Only do this if it is not required by the README)"; then
                    for u in "${units[@]}"; do
                        run_fix "Disabled $u." systemctl disable --now "$u" || true
                    done
                    if ((${#pkgs_arr[@]} > 0)) && confirm "Also uninstall $name ($pkgs)?"; then
                        run_fix "Removed $name" env DEBIAN_FRONTEND=noninteractive apt-get purge -y "${pkgs_arr[@]}" || true
                    fi
                else
                    warn "Left $name unchanged."
                fi ;;
        esac
    done

    for service in apache2 vsftpd; do
        if ! is_service_present "$service"; then say "$service is not installed as a service."; fi
    done
}

# remove_packages LABEL PKG... : simulate first and never remove core desktop/system packages
remove_packages() {
    local category="$1" p removed
    shift
    local -a safe=() blocked=()
    for p in "$@"; do
        removed="$(apt-get -s purge "$p" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}' || true)"
        if grep -Eq "$PROTECTED_RE" <<<"$removed"; then blocked+=("$p"); else safe+=("$p"); fi
    done
    for p in "${blocked[@]}"; do
        warn "Not removing '$p' automatically: it would also remove core system packages. Remove it by hand if needed."
    done
    if ((${#safe[@]} == 0)); then return 0; fi
    apt-get purge -y "${safe[@]}"
    ok "Purged $category: $(joined "${safe[@]}")"
}

purge_package_group() { # purge_package_group LABEL REGEX
    local label="$1" re="$2" p
    local -a found=() keep=() remove=()
    mapfile -t found < <(printf '%s\n' "${INSTALLED_PKGS[@]}" | grep -E "$re" || true)
    if ((${#found[@]} == 0)); then say "No $label found."; return 0; fi
    warn "Found $label: $(joined "${found[@]}")"
    for p in "${found[@]}"; do
        if is_critical "$p"; then keep+=("$p"); else remove+=("$p"); fi
    done
    if ((${#keep[@]} > 0)); then ok "Keeping $(joined "${keep[@]}") (listed in the README)."; fi
    if ((${#remove[@]} == 0)); then return 0; fi
    if confirm "Purge these $label? ($(joined "${remove[@]}"))"; then
        remove_packages "$label" "${remove[@]}"
    else
        warn "Skipped $label removal."
    fi
}

purge_prohibited_packages() {
    local candidates=()
    local pkg s f
    for pkg in wireshark wireshark-common wireshark-qt aisleriot; do
        if has_package "$pkg"; then candidates+=("$pkg"); fi
    done

    if ((${#candidates[@]} == 0)); then
        say "No matching Wireshark/AisleRiot packages detected."
    else
        warn "The Debian answer key identifies Wireshark and AisleRiot as prohibited in its training image."
        printf 'Installed matching packages: %s\n' "${candidates[*]}"
        if confirm "Purge these matching packages?"; then
            apt-get purge -y "${candidates[@]}"
            ok "Purged selected packages."
        else
            warn "Skipped package removal."
        fi
    fi

    # Wider lists from the toolkit: hacking tools, games, file sharing, remote access.
    say "Looking for other hacking tools, games, file-sharing and remote-access programs."
    mapfile -t INSTALLED_PKGS < <(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | awk '$NF=="installed"{print $1}')
    purge_package_group "hacking tools" "$RE_HACKING"
    purge_package_group "games" "$RE_GAMES"
    purge_package_group "file-sharing (P2P/torrent) programs" "$RE_P2P"
    purge_package_group "remote-access programs" "$RE_REMOTE"
    local -a review=()
    mapfile -t review < <(printf '%s\n' "${INSTALLED_PKGS[@]}" | grep -E "$RE_REVIEW" || true)
    if ((${#review[@]} > 0)); then
        warn "Programs that are sometimes prohibited (check the README): $(joined "${review[@]}")"
        say "Remove one with: sudo apt purge <name>"
    fi

    if have snap; then
        local -a snaps=()
        mapfile -t snaps < <(snap list 2>/dev/null | awk 'NR>1{print $1}')
        for s in "${snaps[@]}"; do
            if grep -Eq "$RE_HACKING|$RE_GAMES|$RE_P2P|$RE_REMOTE" <<<"$s"; then
                warn "Prohibited snap package: $s"
                if confirm "Remove snap '$s'?"; then run_fix "Removed snap $s" snap remove --purge "$s" || true; fi
            fi
        done
    fi
    if have flatpak; then
        local -a apps=()
        mapfile -t apps < <(flatpak list --app --columns=application 2>/dev/null)
        for f in "${apps[@]}"; do
            if grep -Eiq 'transmission|qbittorrent|deluge|nicotine|steam|minetest|supertux|wireshark|teamviewer|anydesk|rustdesk|lutris' <<<"$f"; then
                warn "Prohibited flatpak app: $f"
                if confirm "Remove flatpak '$f'?"; then
                    run_fix "Removed flatpak $f" flatpak uninstall -y --noninteractive "$f" || true
                fi
            fi
        done
    fi

    say "Looking for hacking tools that were copied in by hand (not installed with apt)."
    local -a loose=()
    mapfile -t loose < <(find /usr/local/bin /usr/local/sbin /opt /root /home /tmp /var/tmp /srv -xdev -maxdepth 4 -type f \
        \( -iname 'nc' -o -iname 'ncat' -o -iname 'netcat' -o -iname 'nmap' -o -iname 'john' -o -iname 'hydra' -o -iname 'hashcat*' \
           -o -iname 'msfconsole' -o -iname 'msfvenom' -o -iname '*keylog*' -o -iname '*backdoor*' -o -iname '*rootkit*' \
           -o -iname '*reverse*shell*' -o -iname 'linpeas*' -o -iname 'pspy*' -o -iname 'chisel' -o -iname 'mimikatz*' \
           -o -iname '*.exe' -o -iname 'xmrig*' -o -iname '*miner*' \) 2>/dev/null | grep -Ev "$CP_PROTECT_RE" || true)
    if ((${#loose[@]} == 0)); then
        ok "No hand-copied hacking tools found."
    else
        warn "${#loose[@]} suspicious program file(s) found outside the package system."
        show_list 15 "${loose[@]}"
        if confirm "Delete these ${#loose[@]} file(s)?"; then
            run_fix "Deleted ${#loose[@]} suspicious program files" rm -f -- "${loose[@]}" || true
        fi
    fi
}

# --------------------------------- accounts and files ---------------------------------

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
    say "Searching for MP3 and other media files. The README prohibits non-work-related media, not necessarily every file with these extensions."
    local -a roots=()
    local -a prune=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /usr/share -o -path /usr/lib \
                     -o -path /usr/lib32 -o -path /usr/lib64 -o -path /usr/libx32 -o -path /lib -o -path /lib32 -o -path /lib64 \
                     -o -path /var/lib -o -path /boot -o -path /var/cache -o -path /usr/src -o -path /usr/include -o -path /var/log \
                     -o -path /var/backups -o -path /etc -o -path /usr/bin -o -path /usr/sbin -o -path /bin -o -path /sbin -o -ipath '*cyberpatriot*' )
    mapfile -t roots < <(scan_roots)
    mapfile -d '' files < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f \( \
        -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.m4v' -o -iname '*.wav' -o -iname '*.wma' -o -iname '*.wmv' \
        -o -iname '*.flac' -o -iname '*.aac' -o -iname '*.ogg' -o -iname '*.oga' -o -iname '*.ogv' -o -iname '*.opus' -o -iname '*.avi' \
        -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.flv' -o -iname '*.mpg' -o -iname '*.mpeg' -o -iname '*.webm' -o -iname '*.3gp' \
        -o -iname '*.aiff' -o -iname '*.mid' -o -iname '*.midi' -o -iname '*.torrent' \) -print0 2>/dev/null || true)
    if ((${#files[@]} == 0)); then
        say "No media files found."
        return
    fi
    printf '%s\n' "${files[@]}"
    warn "Review the files and confirm they are prohibited before deleting anything."
    if confirm "Delete ALL listed media files?"; then
        for f in "${files[@]}"; do
            if confirm "Delete: $f ?"; then
                rm -i -- "$f"
            fi
        done
        ok "Finished the media review."
    else
        warn "No media files were deleted."
    fi
}

review_other_prohibited_files() {
    local -a other=()
    say "Looking for packet captures, password lists and other files that may hold stolen data."
    mapfile -t other < <(find /home /root /srv /opt /tmp /var/tmp /var/www -xdev -type f \( \
        -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.cap' -o -iname '*password*' -o -iname '*passwd*' -o -iname '*creditcard*' \
        -o -iname '*credit_card*' -o -iname '*ssn*' -o -iname '*.kdbx' -o -iname 'rockyou*' -o -iname '*wordlist*' -o -iname '*hashes*' \) \
        -not -path '*/.mozilla/*' -not -path '*/.cache/*' -not -path '*/.config/*' -not -ipath '*cyberpatriot*' -print 2>/dev/null | sort || true)
    if ((${#other[@]} == 0)); then
        ok "No password lists, packet captures or similar files found."
        return
    fi
    warn "Found ${#other[@]} file(s) that may hold stolen data or passwords - open and check each one."
    show_list 20 "${other[@]}"
    if confirm "Delete these ${#other[@]} files? (only if you have checked them)"; then
        run_fix "Deleted ${#other[@]} suspicious data files" rm -f -- "${other[@]}" || true
    fi
}

# --------------------------------------- sudo ---------------------------------------

review_sudoers() {
    local f line u esc tmp
    local -a files=() rules=() problems=()
    say "Checking sudo rules (/etc/sudoers and /etc/sudoers.d) for NOPASSWD and rules for non-admins."
    if ! have visudo; then
        warn "sudo is not installed - admins must use 'su'."
        if ! ensure_pkg sudo "lets admins run commands as root without sharing the root password"; then return 0; fi
    fi
    files=(/etc/sudoers)
    for f in /etc/sudoers.d/*; do
        if [[ -f "$f" && "$(basename "$f")" != *.* && "$(basename "$f")" != *~ && "$(basename "$f")" != README ]]; then files+=("$f"); fi
    done

    for f in "${files[@]}"; do
        problems=()
        tmp="$(mktemp)"
        cat "$f" > "$tmp"
        if grep -Eq '^[^#]*NOPASSWD' "$tmp"; then
            problems+=("NOPASSWD")
            sed -i -E 's/^([^#]*)NOPASSWD:[[:space:]]*/\1/' "$tmp"
        fi
        if grep -Eq '^[^#]*!authenticate' "$tmp"; then
            problems+=("!authenticate")
            sed -i -E 's/^([^#]*!authenticate.*)$/# \1   # disabled by cyberpatriot hardening/' "$tmp"
        fi
        if grep -Eq '^[[:space:]]*Defaults.*(LD_PRELOAD|LD_LIBRARY_PATH|!env_reset)' "$tmp"; then
            problems+=("dangerous Defaults")
            sed -i -E 's/^([[:space:]]*Defaults.*(LD_PRELOAD|LD_LIBRARY_PATH|!env_reset).*)$/# \1   # disabled by cyberpatriot hardening/' "$tmp"
        fi
        # Rules for users that are not the normal admin groups (read from the edited copy).
        mapfile -t rules < <(grep -Ev '^[[:space:]]*(#|$)' "$tmp" | grep -E '^[[:space:]]*[%A-Za-z0-9_.-]+[[:space:]]+[^=]*=' || true)
        for line in "${rules[@]}"; do
            u="$(awk '{print $1}' <<<"$line")"
            case "$u" in
                root|%sudo|%admin|%wheel|Defaults*|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|@include*|\#include*) continue ;;
            esac
            if [[ "$u" != %* ]] && in_list "$u" "${AUTHORIZED_ADMINS[@]}"; then continue; fi
            problems+=("rule for $u")
            warn "$f gives '$u' sudo rights: $line"
            if ((${#AUTHORIZED_ADMINS[@]} > 0)) && confirm "Disable this sudo rule?"; then
                esc="$(printf '%s' "$line" | sed 's/[][\.*^$/()+?{}|]/\\&/g')"
                sed -i -E "s/^${esc}\$/# & # disabled by cyberpatriot hardening/" "$tmp"
            fi
        done
        if ((${#problems[@]} == 0)); then
            rm -f "$tmp"
            ok "$f looks normal."
            continue
        fi
        if cmp -s "$tmp" "$f"; then
            rm -f "$tmp"
            continue
        fi
        if visudo -cf "$tmp" >>"$LOG" 2>&1; then
            backup_file "$f"
            cat "$tmp" > "$f"
            ok "Fixed sudo rules in $f ($(joined "${problems[@]}"))"
        else
            err "The edited copy of $f failed visudo validation - $f was left unchanged."
        fi
        rm -f "$tmp"
    done
}

# ------------------------------ persistence / backdoors ------------------------------

check_ld_preload() {
    say "Checking /etc/ld.so.preload (rootkits use it to load themselves into every program)."
    if [[ -s /etc/ld.so.preload ]]; then
        warn "/etc/ld.so.preload is in use: $(tr '\n' ' ' </etc/ld.so.preload)"
        if confirm "Disable /etc/ld.so.preload (rename it)?"; then
            backup_file /etc/ld.so.preload
            mv /etc/ld.so.preload /etc/ld.so.preload.disabled-by-cyberpatriot
            ok "Disabled /etc/ld.so.preload."
        fi
    else
        ok "/etc/ld.so.preload is not used."
    fi
}

check_pam_backdoors() {
    local line f
    local -a pamhits=()
    say "Checking the login system (PAM) for backdoor lines such as 'auth sufficient pam_permit.so'."
    mapfile -t pamhits < <(grep -HnE '^[[:space:]]*auth[[:space:]]+(sufficient|\[success=done[^]]*\])[[:space:]]+pam_permit\.so|^[^#]*pam_exec\.so' /etc/pam.d/* 2>/dev/null || true)
    if ((${#pamhits[@]} == 0)); then ok "No PAM backdoor lines found."; fi
    for line in "${pamhits[@]}"; do
        f="${line%%:*}"
        warn "Suspicious PAM line: $line"
        if [[ "$line" == *pam_permit* ]] && confirm "Disable this line in $f?"; then
            backup_file "$f"
            sed -i -E 's/^([[:space:]]*auth[[:space:]]+(sufficient|\[success=done[^]]*\])[[:space:]]+pam_permit\.so.*)/# \1   # backdoor disabled by cyberpatriot hardening/' "$f"
            ok "Disabled the pam_permit backdoor line in $f."
        fi
    done
}

review_cron_persistence() {
    local f u c tmp
    local -a crons=() susp=() syscron=()
    say "Checking per-user and system cron jobs for backdoors (the root crontab is shown separately above)."
    for f in /var/spool/cron/crontabs/*; do
        if [[ ! -f "$f" ]]; then continue; fi
        u="$(basename "$f")"
        mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$)' "$f" || true)
        if ! id "$u" >/dev/null 2>&1 || { [[ "$u" != "root" ]] && ! is_protected_user "$u"; }; then
            warn "Crontab for unauthorized or deleted user '$u'."
            show_list 5 "${crons[@]}"
            if confirm "Delete $u's crontab?"; then
                backup_file "$f"
                run_fix "Deleted crontab of $u" rm -f "$f" || true
            fi
            continue
        fi
        if ((${#crons[@]} == 0)); then continue; fi
        mapfile -t susp < <(printf '%s\n' "${crons[@]}" | grep -E "$SUSPICIOUS_RE" || true)
        if ((${#susp[@]} > 0)); then
            warn "SUSPICIOUS cron job(s) for $u."
            show_list 5 "${susp[@]}"
            if confirm "Remove these suspicious lines from $u's crontab?"; then
                backup_file "$f"
                tmp="$(mktemp)"
                grep -Ev "$SUSPICIOUS_RE" "$f" > "$tmp" || true
                cat "$tmp" > "$f"
                rm -f "$tmp"
                ok "Removed ${#susp[@]} suspicious line(s) from $u's crontab."
            fi
        fi
    done
    mapfile -t syscron < <(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -maxdepth 1 -type f ! -name '.placeholder' 2>/dev/null | not_owned)
    for f in "${syscron[@]}"; do
        warn "System cron file not installed by any package: $f"
        mapfile -t crons < <(grep -Ev '^[[:space:]]*(#|$)' "$f" | head -n 5 || true)
        show_list 5 "${crons[@]}"
        if grep -Eq "$SUSPICIOUS_RE" "$f" && confirm "It looks malicious. Delete $f?"; then
            backup_file "$f"
            run_fix "Deleted $f" rm -f "$f" || true
        fi
    done
    if ((${#syscron[@]} == 0)); then ok "System cron folders contain only package files."; fi
}

check_systemd_persistence() {
    local f name exec
    local -a units=()
    say "Looking for systemd services and timers that did not come from a package."
    mapfile -t units < <(find /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd/system \
        -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) 2>/dev/null | not_owned | sort -u)
    if ((${#units[@]} == 0)); then ok "All systemd services came from packages."; fi
    for f in "${units[@]}"; do
        name="$(basename "$f")"
        exec="$(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost)=' "$f" | head -n 2 | tr '\n' ' ' || true)"
        if grep -Eq "$SUSPICIOUS_RE" <<<"$exec"; then
            warn "SUSPICIOUS service $name: $exec"
            if ((HAS_SYSTEMD)) && confirm "Stop and disable $name?"; then
                run_fix "Stopped and disabled $name" systemctl disable --now "$name" || true
            fi
        fi
    done
}

check_shell_startup_files() {
    local f home line n
    local -a rcfiles=(/etc/profile /etc/bash.bashrc /etc/environment /root/.bashrc /root/.profile /root/.bash_aliases) rchits=() homes=() lines=()
    local -A byfile=()
    say "Checking shell start-up files for hidden commands and fake aliases (e.g. making 'sudo' save your password)."
    for f in /etc/profile.d/*.sh; do rcfiles+=("$f"); done
    mapfile -t homes < <(human_homes)
    for home in "${homes[@]}"; do
        rcfiles+=("$home/.bashrc" "$home/.profile" "$home/.bash_profile" "$home/.bash_login" "$home/.bash_logout" "$home/.bash_aliases" "$home/.zshrc")
    done
    mapfile -t rchits < <(grep -HnE "$SUSPICIOUS_RE|^[[:space:]]*alias[[:space:]]+(sudo|su|ls|cd|ps|ss|netstat|cat|apt|apt-get|passwd|rm|grep|find|top|kill|systemctl|ufw|history|clear|ssh|id|whoami|crontab)=|LD_PRELOAD|PROMPT_COMMAND" \
        "${rcfiles[@]}" 2>/dev/null | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*#' \
        | grep -Ev "alias (ls|grep|fgrep|egrep|dir|vdir)='(ls|grep|fgrep|egrep|dir|vdir) --color=auto'|/etc/profile\.d/(vte|bash_completion|apps-bin-path)" || true)
    if ((${#rchits[@]} == 0)); then ok "No suspicious lines in shell start-up files."; fi
    for line in "${rchits[@]}"; do
        warn "Suspicious shell start-up line: $line"
        f="${line%%:*}"; n="${line#*:}"; n="${n%%:*}"
        byfile[$f]="${byfile[$f]:-} $n"
    done
    for f in "${!byfile[@]}"; do
        if confirm "Comment out the suspicious line(s) in $f?"; then
            backup_file "$f"
            IFS=' ' read -r -a lines <<<"${byfile[$f]}"
            for n in "${lines[@]}"; do
                sed -i -E "${n}s/^/# disabled by cyberpatriot hardening: /" "$f"
            done
            ok "Commented out suspicious line(s) in $f."
        fi
    done
}

check_authorized_keys() {
    local home f n owner found=0
    local -a homes=()
    say "Checking SSH authorized_keys files (anyone with a matching private key can log in without a password)."
    mapfile -t homes < <(human_homes)
    for home in /root "${homes[@]}"; do
        for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
            if [[ ! -s "$f" ]]; then continue; fi
            found=1
            n="$(grep -cEv '^[[:space:]]*(#|$)' "$f" || true)"
            owner="$(stat -c %U "$f")"
            warn "$f has $n key(s): $(awk '!/^[[:space:]]*(#|$)/{print $NF}' "$f" | tr '\n' ' ')"
            if confirm "Remove $f (no more key logins as $owner)?"; then
                backup_file "$f"
                run_fix "Removed $f" rm -f "$f" || true
            fi
        done
    done
    if ((found == 0)); then ok "No authorized_keys files."; fi
}

check_listening_backdoors() {
    local line proc pid addr exe
    local -a listeners=()
    say "Checking for programs listening for network connections (a backdoor is often just netcat waiting for a connection)."
    if ! have ss; then warn "ss command unavailable."; return 0; fi
    mapfile -t listeners < <(ss -tulpnH 2>/dev/null || true)
    for line in "${listeners[@]}"; do
        proc="$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | head -n 1 | cut -d'"' -f2 || true)"
        pid="$(grep -oE 'pid=[0-9]+' <<<"$line" | head -n 1 | cut -d= -f2 || true)"
        addr="$(awk '{print $1" "$5}' <<<"$line")"
        if [[ "$proc" =~ ^(nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|python[0-9.]*|perl|ruby|php[0-9.]*|bash|sh|dash|zsh|node|lua)$ ]]; then
            exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
            warn "POSSIBLE BACKDOOR: '$proc' (PID $pid, $exe) is listening on $addr"
            if [[ -n "$pid" ]] && confirm "Kill process $pid now? (also find what starts it - cron, services, rc.local)"; then
                run_fix "Killed process $pid ($proc)" kill -9 "$pid" || true
            fi
        fi
    done
}

check_etc_hosts() {
    local hn hf line name bad n=0
    local -a badhosts=() badnums=()
    say "Checking /etc/hosts for fake website addresses."
    hn="$(hostname 2>/dev/null || true)"; hf="$(hostname -f 2>/dev/null || true)"
    while IFS= read -r line; do
        n=$((n + 1))
        if [[ "$line" =~ ^[[:space:]]*(#|$) ]]; then continue; fi
        bad=0
        for name in $(awk '{for(i=2;i<=NF;i++){ if ($i ~ /^#/) break; print $i }}' <<<"$line"); do
            case "$name" in
                localhost|localhost.localdomain|ip6-localhost|ip6-loopback|ip6-localnet|ip6-mcastprefix|ip6-allnodes|ip6-allrouters|ip6-allhosts) ;;
                "$hn"|"$hf") ;;
                *) bad=1 ;;
            esac
        done
        if ((bad == 1)); then badhosts+=("line $n: $line"); badnums+=("$n"); fi
    done < /etc/hosts
    if ((${#badhosts[@]} == 0)); then
        ok "/etc/hosts only has the normal entries."
        return 0
    fi
    warn "${#badhosts[@]} unusual line(s) in /etc/hosts."
    show_list 10 "${badhosts[@]}"
    if confirm "Comment out these line(s) in /etc/hosts?"; then
        backup_file /etc/hosts
        for n in "${badnums[@]}"; do
            sed -i -E "${n}s/^/# disabled by cyberpatriot hardening: /" /etc/hosts
        done
        ok "Commented out the unusual /etc/hosts line(s)."
    fi
}

check_web_shells() {
    local -a shells=()
    if [[ ! -d /var/www ]]; then return 0; fi
    say "Looking for web shells (hacker control panels hidden in the website)."
    mapfile -t shells < <(grep -rlE --include='*.php*' '(eval|assert)[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|str_rot13|\$_(GET|POST|REQUEST|COOKIE))|(shell_exec|passthru|system|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)' /var/www 2>/dev/null || true)
    if ((${#shells[@]} == 0)); then
        ok "No obvious web shells in /var/www."
        return 0
    fi
    warn "Possible web shell file(s) in /var/www."
    show_list 10 "${shells[@]}"
    if confirm "Delete these files? (check them first if the website is a critical service)"; then
        run_fix "Deleted ${#shells[@]} web shell file(s)" rm -f -- "${shells[@]}" || true
    fi
}

check_modified_system_files() {
    local f pkgs
    local -a modified=()
    say "Checking system programs for tampering (dpkg --verify). This takes about a minute."
    mapfile -t modified < <(dpkg --verify 2>/dev/null | awk 'NF==2 && $1 ~ /^..5/ {print $2}' | grep -E '^/(usr/)?(s?bin|lib|lib64|libexec)/' || true)
    if ((${#modified[@]} == 0)); then
        ok "System programs match their packages."
        return 0
    fi
    warn "${#modified[@]} system file(s) were changed after installation."
    show_list 10 "${modified[@]}"
    pkgs="$(for f in "${modified[@]}"; do dpkg -S "$f" 2>/dev/null | cut -d: -f1; done | tr ',' '\n' | awk 'NF && !s[$1]++{print $1}' | tr '\n' ' ' || true)"
    if [[ -n "${pkgs// /}" ]] && confirm "Reinstall the package(s) to restore the original files? ($pkgs)"; then
        local -a pkg_arr=()
        IFS=' ' read -r -a pkg_arr <<<"$pkgs"
        apt_update_once
        run_fix "Reinstalled $pkgs" env DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall "${pkg_arr[@]}" || true
    fi
}

review_persistence_and_backdoors() {
    build_owned_db
    check_ld_preload
    check_pam_backdoors
    review_cron_persistence
    check_systemd_persistence
    check_shell_startup_files
    check_authorized_keys
    check_listening_backdoors
    check_etc_hosts
    check_web_shells
    check_modified_system_files
}


# keep_if_valid FILE DESCRIPTION VALIDATOR... : run the validator after an edit; roll FILE back if it fails
keep_if_valid() {
    local file="$1" desc="$2"
    shift 2
    if "$@" >>"$LOG" 2>&1; then
        ok "$desc"
        return 0
    fi
    if [[ -e "$BACKUP_DIR$file" ]]; then restore_file "$file"; else rm -f "$file"; fi
    err "$desc failed validation - the change to $file was rolled back (see $LOG)."
    return 1
}

# ------------------------------- logging and auditing -------------------------------

review_logging_and_auditing() {
    local p rules
    local -a wwlogs=()
    say "Checking system logs (rsyslog) - /var/log/auth.log records every login and sudo command."
    if ! has_package rsyslog; then ensure_pkg rsyslog "writes /var/log/auth.log and other log files" || true; fi
    if has_package rsyslog && ((HAS_SYSTEMD)); then
        if unit_active rsyslog && unit_enabled rsyslog; then
            ok "rsyslog is running."
        else
            run_fix "Started rsyslog" systemctl enable --now rsyslog || true
        fi
    fi

    say "Checking security auditing (auditd)."
    if ! has_package auditd; then ensure_pkg auditd "security event auditing" || true; fi
    if has_package auditd; then
        if ((HAS_SYSTEMD)); then
            if unit_active auditd && unit_enabled auditd; then
                ok "auditd is running."
            else
                run_fix "Started auditd" systemctl enable --now auditd || true
            fi
        fi
        rules="## Added by the CyberPatriot hardening helper"
        for p in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/security/opasswd; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k identity"; fi
        done
        for p in /etc/sudoers /etc/sudoers.d; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k sudoers"; fi
        done
        for p in /etc/ssh/sshd_config /etc/pam.d; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k auth_config"; fi
        done
        for p in /etc/crontab /etc/cron.d /var/spool/cron; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k cron"; fi
        done
        for p in /etc/hosts /etc/hostname; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k network"; fi
        done
        for p in /var/log/lastlog /var/log/faillog /var/log/wtmp /var/log/btmp; do
            if [[ -e "$p" ]]; then rules+=$'\n'"-w $p -p wa -k logins"; fi
        done
        for p in sudo su passwd useradd usermod; do
            if p="$(command -v "$p" 2>/dev/null)" && p="$(readlink -f "$p")"; then rules+=$'\n'"-w $p -p x -k privileged"; fi
        done
        for p in insmod rmmod modprobe; do
            if p="$(command -v "$p" 2>/dev/null)" && p="$(readlink -f "$p")"; then rules+=$'\n'"-w $p -p x -k modules"; fi
        done
        if [[ "$(uname -m)" == "x86_64" || "$(uname -m)" == "aarch64" ]]; then
            rules+=$'\n'"-a always,exit -F arch=b64 -S init_module -S delete_module -k modules"
            rules+=$'\n'"-a always,exit -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time-change"
        fi
        CONF_CHANGED=0
        write_if_changed /etc/audit/rules.d/50-cyberpatriot.rules <<<"$rules"
        if ((CONF_CHANGED)); then
            ok "Wrote audit rules: users, sudo, SSH/PAM config, cron, logins, kernel modules."
            if have augenrules; then run_fix "Loaded the audit rules" augenrules --load || true; fi
        else
            ok "Audit rules are already in place."
        fi
    fi

    say "Checking log file permissions."
    mapfile -t wwlogs < <(find /var/log -xdev -type f -perm -o+w 2>/dev/null || true)
    if ((${#wwlogs[@]} == 0)); then
        ok "No log files can be edited by everyone."
    else
        warn "${#wwlogs[@]} log file(s) can be edited by anyone (an attacker could erase their tracks)."
        show_list 10 "${wwlogs[@]}"
        if confirm "Remove 'everyone can write' from these logs?"; then
            run_fix "Fixed ${#wwlogs[@]} log file permissions" chmod o-w -- "${wwlogs[@]}" || true
        fi
    fi
}

# ---------------------------------------- AppArmor ----------------------------------------

review_apparmor() {
    local p
    local -a complain=()
    say "Checking AppArmor (stops a hacked program from touching files it should not)."
    if ! has_package apparmor; then ensure_pkg apparmor "program confinement" || true; fi
    if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == "Y" ]]; then
        ok "AppArmor is enabled in the kernel."
    else
        warn "AppArmor is NOT enabled in the kernel (or this is a container)."
        if [[ -f /etc/default/grub ]] && grep -Eq 'apparmor=0|security=[a-z]+' /etc/default/grub; then
            if confirm "Remove apparmor=0 / security= from the boot options in /etc/default/grub?"; then
                backup_file /etc/default/grub
                sed -i -E 's/[[:space:]]*(apparmor=0|security=[a-z]+)//g' /etc/default/grub
                run_fix "Updated the boot loader (takes effect after a reboot)" update-grub || true
            fi
        fi
    fi
    if unit_exists apparmor; then
        if unit_enabled apparmor; then
            ok "AppArmor service is enabled."
        else
            run_fix "Enabled the AppArmor service" systemctl enable --now apparmor || true
        fi
    fi
    if have aa-status && aa-status >/dev/null 2>&1; then
        mapfile -t complain < <(aa-status 2>/dev/null | awk '/profiles are in complain mode/{f=1; next} /profiles are|processes|^[0-9]+ /{f=0} f{gsub(/^[ \t]+/, ""); print}')
        if ((${#complain[@]} == 0)); then ok "No AppArmor profiles are in 'complain' (log-only) mode."; fi
        for p in "${complain[@]}"; do
            warn "AppArmor profile in complain (log-only) mode: $p"
            if confirm "Switch '$p' to enforce mode?"; then
                if ! have aa-enforce; then ensure_pkg apparmor-utils "the aa-enforce command" || true; fi
                run_fix "AppArmor profile '$p' set to enforce" aa-enforce "$p" || true
            fi
        done
    fi
}

# --------------------------- login screen, screen lock, USB ---------------------------

review_login_screen() {
    local f gdm="" bad="" re kf
    local do_guest=0 do_auto=0
    say "Checking the login screen (guest account, automatic login, user list)."
    if confirm "Disable the guest account and hide the user list on the login screen?"; then do_guest=1; fi
    warn "The README mentions a primary auto-login user. Disabling automatic login is a separate choice."
    if confirm "Also disable automatic login on the login screen?"; then do_auto=1; fi
    if ((do_guest == 0 && do_auto == 0)); then warn "Skipped login screen changes."; return 0; fi
    if ((do_guest)); then bad="allow-guest[[:space:]]*=[[:space:]]*true|autologin-guest[[:space:]]*=[[:space:]]*true"; fi
    if ((do_auto)); then bad="${bad:+$bad|}autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]+"; fi
    re="^([[:space:]]*($bad).*)"

    if [[ -d /etc/lightdm ]]; then
        # LightDM reads several folders and a later value wins; [SeatDefaults] is the old name of [Seat:*].
        if [[ -f /etc/lightdm/lightdm.conf ]] && grep -Eq "$re" /etc/lightdm/lightdm.conf; then
            backup_file /etc/lightdm/lightdm.conf
            sed -i -E "s/$re/#\\1   # disabled by cyberpatriot hardening/" /etc/lightdm/lightdm.conf
        fi
        CONF_CHANGED=0
        if ((do_guest)); then
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" allow-guest false
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" greeter-allow-guest false
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" autologin-guest false
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" greeter-show-manual-login true
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" greeter-hide-users true
        fi
        if ((do_auto)); then
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" autologin-user ""
            set_ini_value /etc/lightdm/lightdm.conf "Seat:*" autologin-user-timeout 0
        fi
        if ((CONF_CHANGED)); then ok "Updated the LightDM login screen settings (/etc/lightdm/lightdm.conf)."; fi
        for f in /etc/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
            if [[ ! -f "$f" ]] || ! grep -Eq "$re" "$f"; then continue; fi
            backup_file "$f"
            sed -i -E "s/$re/#\\1   # disabled by cyberpatriot hardening/" "$f"
            ok "Disabled login screen overrides in $f."
        done
    fi

    if [[ $IS_UBUNTU -eq 1 && -f /etc/gdm3/custom.conf ]]; then gdm="/etc/gdm3/custom.conf"
    elif [[ -f /etc/gdm3/daemon.conf ]]; then gdm="/etc/gdm3/daemon.conf"
    elif [[ -f /etc/gdm3/custom.conf ]]; then gdm="/etc/gdm3/custom.conf"; fi
    if [[ -n "$gdm" ]]; then
        CONF_CHANGED=0
        if ((do_auto)); then
            set_ini_value "$gdm" daemon AutomaticLoginEnable false
            set_ini_value "$gdm" daemon TimedLoginEnable false
        fi
        if ((do_guest)); then
            set_ini_value "$gdm" security DisallowTCP true
            set_ini_value "$gdm" xdmcp Enable false
        fi
        if ((CONF_CHANGED)); then ok "Updated the GDM login screen settings ($gdm)."; fi
    fi
    if ((do_guest)) && [[ -f /etc/gdm3/greeter.dconf-defaults ]]; then
        CONF_CHANGED=0
        set_ini_value /etc/gdm3/greeter.dconf-defaults org/gnome/login-screen disable-user-list true
        if ((CONF_CHANGED)); then
            ok "GDM: no list of users on the login screen."
            if [[ -x /usr/share/gdm/generate-config ]]; then run_fix "Rebuilt GDM's settings" /usr/share/gdm/generate-config || true; fi
        fi
    fi
    if ((do_auto)); then
        for kf in /etc/sddm.conf /etc/sddm.conf.d/*.conf; do
            if [[ ! -f "$kf" ]] || ! grep -Eq '^[[:space:]]*User[[:space:]]*=[[:space:]]*[^[:space:]]+' "$kf"; then continue; fi
            CONF_CHANGED=0
            set_ini_value "$kf" Autologin User ""
            if ((CONF_CHANGED)); then ok "Disabled SDDM auto-login ($kf)."; fi
        done
    fi
    if [[ -z "$gdm" && ! -d /etc/lightdm && ! -f /etc/sddm.conf ]]; then ok "No graphical login screen found."; fi
}

mask_ctrl_alt_del() {
    local f=/etc/systemd/system/ctrl-alt-del.target
    # A planted unit file of the same name would make "systemctl mask" fail.
    if [[ -e "$f" || -L "$f" ]]; then backup_file "$f"; rm -f "$f"; fi
    if have systemctl && systemctl mask ctrl-alt-del.target; then return 0; fi
    mkdir -p /etc/systemd/system && ln -sf /dev/null "$f"
}

disable_ctrl_alt_del() {
    local cad=""
    say "Checking Ctrl+Alt+Delete on a text console (it should not restart the computer without a login)."
    if [[ -e /lib/systemd/system/ctrl-alt-del.target ]]; then cad="/lib/systemd/system/ctrl-alt-del.target"; fi
    if [[ -e /usr/lib/systemd/system/ctrl-alt-del.target ]]; then cad="/usr/lib/systemd/system/ctrl-alt-del.target"; fi
    if [[ "$(readlink /etc/systemd/system/ctrl-alt-del.target 2>/dev/null || true)" == "/dev/null" ]]; then
        ok "ctrl-alt-del.target is already masked."
    elif [[ -n "$cad" ]]; then
        run_fix "Masked ctrl-alt-del.target (Ctrl+Alt+Delete no longer restarts the computer)" mask_ctrl_alt_del || true
    fi
}

# dconf system-wide settings: lets one file configure the screen lock for every user.
dconf_prepare() {
    if ! have dconf && { [[ -n "$DESKTOP" ]] || [[ -d /etc/dconf ]]; }; then
        ensure_pkg dconf-cli "the dconf command, which sets desktop settings for every user" || true
    fi
    if ! have dconf; then
        warn "dconf is not available - set the screen lock and USB automount by hand in the desktop settings."
        return 1
    fi
    mkdir -p /etc/dconf/profile
    if [[ ! -s /etc/dconf/profile/user ]]; then
        write_if_changed /etc/dconf/profile/user <<<$'user-db:user\nsystem-db:local'
    elif ! grep -q '^system-db:local' /etc/dconf/profile/user; then
        backup_file /etc/dconf/profile/user
        printf 'system-db:local\n' >> /etc/dconf/profile/user
        CONF_CHANGED=1
    fi
    return 0
}

# dconf reads the keyfiles in name order and the LAST one wins, so another file in
# local.d (e.g. a planted 99-something) would override the settings. Comment those keys out.
dconf_neutralize_overrides() {
    local kf tmp
    for kf in /etc/dconf/db/local.d/*; do
        if [[ ! -f "$kf" || "$kf" == */00-cyberpatriot-* ]]; then continue; fi
        if ! grep -Eq '^[[:space:]]*(lock-enabled|lock-delay|idle-activation-enabled|idle-delay|automount|automount-open|autorun-never)[[:space:]]*=' "$kf"; then continue; fi
        tmp="$(mktemp)"
        awk '
            /^[ \t]*\[/ { s=$0; gsub(/[][ \t]/, "", s)
                          ours = (s ~ /^org\/(gnome|cinnamon)\/desktop\/(screensaver|session|media-handling)$/ || s ~ /^org\/mate\/(screensaver|desktop\/session|desktop\/media-handling)$/) }
            ours && /^[ \t]*(lock-enabled|lock-delay|idle-activation-enabled|idle-delay|automount|automount-open|autorun-never)[ \t]*=/ { print "# " $0 "   # overridden by cyberpatriot hardening"; next }
            { print }' "$kf" > "$tmp"
        install_if_changed "$tmp" "$kf"
    done
}

dconf_apply() {
    if ((CONF_CHANGED)) || { [[ -f /etc/dconf/db/local ]] && find /etc/dconf/db/local.d -newer /etc/dconf/db/local 2>/dev/null | grep -q .; }; then
        run_fix "Applied the desktop settings (dconf update)" dconf update || true
    fi
}

configure_screen_lock() {
    say "Setting the automatic screen lock (an unattended, unlocked screen lets anyone use the account)."
    CONF_CHANGED=0
    if ! dconf_prepare; then return 0; fi
    mkdir -p /etc/dconf/db/local.d/locks
    write_if_changed /etc/dconf/db/local.d/00-cyberpatriot-screenlock <<'EOF2'
# Added by the CyberPatriot hardening helper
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
    write_if_changed /etc/dconf/db/local.d/locks/00-cyberpatriot-screenlock <<'EOF2'
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/screensaver/lock-delay
/org/cinnamon/desktop/session/idle-delay
/org/mate/screensaver/lock-enabled
/org/mate/desktop/session/idle-delay
EOF2
    dconf_neutralize_overrides
    if [[ -f /etc/dconf/profile/gdm ]]; then
        write_if_changed /etc/dconf/db/gdm.d/00-cyberpatriot-login-screen <<<$'[org/gnome/login-screen]\ndisable-user-list=true'
    fi
    dconf_apply
    ok "Screen locks after 5 idle minutes and users cannot turn the lock off (GNOME, Cinnamon, MATE)."
    if [[ "$DESKTOP" == "xfce" ]]; then warn "Xfce doesn't use dconf: set Settings > Xfce Screensaver > Lock Screen by hand."; fi
}

disable_removable_media_autorun() {
    local sec mh_keys=""
    say "Turning off automatic mounting, opening and autorun of USB drives and CDs."
    CONF_CHANGED=0
    if ! dconf_prepare; then return 0; fi
    mkdir -p /etc/dconf/db/local.d/locks
    for sec in org/gnome/desktop/media-handling org/cinnamon/desktop/media-handling org/mate/desktop/media-handling; do
        mh_keys+="[$sec]"$'\n'"automount=false"$'\n'"automount-open=false"$'\n'"autorun-never=true"$'\n\n'
    done
    write_if_changed /etc/dconf/db/local.d/00-cyberpatriot-media <<<"# Added by the CyberPatriot hardening helper"$'\n'"${mh_keys%$'\n'}"
    mh_keys=""
    for sec in org/gnome/desktop/media-handling org/cinnamon/desktop/media-handling org/mate/desktop/media-handling; do
        mh_keys+="/$sec/automount"$'\n'"/$sec/automount-open"$'\n'"/$sec/autorun-never"$'\n'
    done
    write_if_changed /etc/dconf/db/local.d/locks/00-cyberpatriot-media <<<"${mh_keys%$'\n'}"
    dconf_neutralize_overrides
    dconf_apply
    ok "Removable media no longer mounts, opens or runs automatically, and users cannot turn it back on."
}

# ------------------------ critical service hardening (README only) ------------------------

harden_apache() {
    local f real changed=0 sec=/etc/apache2/conf-available/security.conf
    say "Hardening Apache (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    set_conf_line "$sec" "servertokens[ \\t]" "ServerTokens Prod"
    set_conf_line "$sec" "serversignature[ \\t]" "ServerSignature Off"
    set_conf_line "$sec" "traceenable[ \\t]" "TraceEnable Off"
    if ((CONF_CHANGED)); then
        changed=1
        keep_if_valid "$sec" "Apache: hid the version and disabled TRACE" apache2ctl configtest || true
    fi
    if [[ ! -e /etc/apache2/conf-enabled/security.conf ]]; then run_fix "Enabled Apache security.conf" a2enconf -q security || true; changed=1; fi
    for f in /etc/apache2/apache2.conf /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/*; do
        if [[ ! -f "$f" ]]; then continue; fi
        real="$(readlink -f "$f")"
        if ! grep -Eiq '^[[:space:]]*Options[[:space:]].*[[:space:]]\+?Indexes([[:space:]]|$)' "$real"; then continue; fi
        backup_file "$real"
        sed -i -E '/^[[:space:]]*Options[[:space:]]/I s/([[:space:]])\+?Indexes([[:space:]]|$)/\1\2/Ig' "$real"
        sed -i -E '/^[[:space:]]*Options[[:space:]]*$/I s/Options.*/Options None/I' "$real"
        keep_if_valid "$real" "Apache: no directory listings in $(basename "$real")" apache2ctl configtest || true
        changed=1
    done
    if [[ -e /etc/apache2/mods-enabled/autoindex.load ]]; then
        if run_fix "Apache: disabled the autoindex module (folder listings)" a2dismod -q -f autoindex; then
            if ! apache2ctl configtest >>"$LOG" 2>&1; then
                a2enmod -q autoindex >>"$LOG" 2>&1 || true
                err "Apache config needs autoindex - re-enabled it."
            fi
            changed=1
        fi
    else
        ok "Apache autoindex module is off."
    fi
    if [[ -e /etc/apache2/mods-enabled/userdir.load ]]; then
        run_fix "Apache: disabled user home-page folders (userdir)" a2dismod -q -f userdir || true; changed=1
    fi
    if [[ ! -e /etc/apache2/mods-enabled/headers.load ]]; then run_fix "Apache: enabled the headers module" a2enmod -q headers || true; changed=1; fi
    CONF_CHANGED=0
    write_if_changed /etc/apache2/conf-available/security-headers.conf <<'EOF'
# Added by the CyberPatriot hardening helper
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>
EOF
    if ((CONF_CHANGED)); then ok "Apache: added browser security headers."; changed=1; fi
    if [[ ! -e /etc/apache2/conf-enabled/security-headers.conf ]]; then run_fix "Enabled security-headers.conf" a2enconf -q security-headers || true; changed=1; fi
    if grep -Eq '^[[:space:]]*export[[:space:]]+APACHE_RUN_USER=root' /etc/apache2/envvars 2>/dev/null; then
        warn "Apache is set to run as root!"
        backup_file /etc/apache2/envvars
        sed -i -E 's/^([[:space:]]*export[[:space:]]+APACHE_RUN_USER=)root/\1www-data/' /etc/apache2/envvars
        sed -i -E 's/^([[:space:]]*export[[:space:]]+APACHE_RUN_GROUP=)root/\1www-data/' /etc/apache2/envvars
        ok "Apache now runs as www-data, not root."
        changed=1
    fi
    if ((changed)); then
        if apache2ctl configtest >>"$LOG" 2>&1; then reload_unit apache2; else err "Apache config test failed - check: sudo apache2ctl configtest"; fi
    fi
    local -a wwweb=()
    mapfile -t wwweb < <(find /var/www -xdev \( -user www-data -o -perm -o+w \) -type f 2>/dev/null | head -n 50 || true)
    if ((${#wwweb[@]} > 0)); then
        warn "Website files the web server (or anyone) can modify - a hacked site could rewrite itself."
        show_list 10 "${wwweb[@]}"
    fi
}

harden_nginx() {
    local f real changed=0
    say "Hardening Nginx (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    if grep -Eq '^[[:space:]]*#?[[:space:]]*server_tokens' /etc/nginx/nginx.conf; then
        set_conf_line /etc/nginx/nginx.conf "server_tokens[ \\t]" $'\tserver_tokens off;'
    else
        backup_file /etc/nginx/nginx.conf
        sed -i -E '0,/^[[:space:]]*http[[:space:]]*\{/s//&\n\tserver_tokens off;/' /etc/nginx/nginx.conf
        CONF_CHANGED=1
    fi
    if ((CONF_CHANGED)); then
        changed=1
        keep_if_valid /etc/nginx/nginx.conf "Nginx: hid the version number" nginx -t || true
    fi
    for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
        if [[ ! -f "$f" ]]; then continue; fi
        real="$(readlink -f "$f")"
        if ! grep -Eq '^[^#]*autoindex[[:space:]]+on' "$real"; then continue; fi
        backup_file "$real"
        sed -i -E 's/autoindex[[:space:]]+on/autoindex off/g' "$real"
        keep_if_valid "$real" "Nginx: no folder listings in $(basename "$real")" nginx -t || true
        changed=1
    done
    if ((changed)); then reload_unit nginx; fi
}

harden_php() {
    local ini kv key cur merged u
    local -a svc=()
    CONF_CHANGED=0
    say "Hardening PHP (hide the version, no visible errors, block functions that run system commands)."
    for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
        if [[ ! -f "$ini" ]]; then continue; fi
        for kv in "expose_php = Off" "display_errors = Off" "display_startup_errors = Off" "log_errors = On" \
                  "allow_url_fopen = Off" "allow_url_include = Off" "session.cookie_httponly = 1" \
                  "session.use_strict_mode = 1" "session.use_only_cookies = 1"; do
            key="${kv%% *}"
            set_conf_line "$ini" "${key//./\\.}[ \\t]*=" "$kv" "" ";"
        done
        cur="$(awk -F= '/^[ \t]*disable_functions[ \t]*=/{print $2}' "$ini" | tr -d ' ' | head -n 1 || true)"
        merged="$(printf '%s,%s' "$cur" "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,show_source" | tr ',' '\n' | awk 'NF && !s[$0]++' | paste -sd, -)"
        set_conf_line "$ini" "disable_functions[ \\t]*=" "disable_functions = $merged" "" ";"
    done
    if ((CONF_CHANGED)); then
        ok "PHP settings hardened."
        reload_unit apache2
        mapfile -t svc < <(systemctl list-units --type=service --no-legend --plain 2>/dev/null | awk '/php.*fpm/{print $1}' || true)
        for u in "${svc[@]}"; do reload_unit "$u"; done
    else
        ok "PHP settings are already hardened."
    fi
}

harden_mysql() {
    local cnf="" f unit="" bind a
    local -a anon=() remote=() nopw=() users=()
    say "Hardening the MySQL/MariaDB database (critical service: hardening it, not removing it)."
    for f in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/my.cnf; do
        if [[ -f "$f" ]]; then cnf="$f"; break; fi
    done
    if unit_exists mariadb; then unit="mariadb"; elif unit_exists mysql; then unit="mysql"; fi
    if [[ -n "$cnf" ]]; then
        CONF_CHANGED=0
        set_ini_value "$cnf" mysqld local_infile 0
        bind="$(awk -F= '/^[ \t]*bind-address/{gsub(/[ \t]/, "", $2); print $2}' "$cnf" | tail -n 1 || true)"
        if [[ "$bind" == "0.0.0.0" || "$bind" == "*" || "$bind" == "::" ]]; then
            warn "The database accepts connections from the network (bind-address=$bind)."
            if confirm "Only accept connections from this computer (127.0.0.1)? Say NO if the README says other computers use it"; then
                set_ini_value "$cnf" mysqld bind-address 127.0.0.1
            fi
        fi
        if ((CONF_CHANGED)); then
            ok "Updated the database server settings ($cnf)."
            if [[ -n "$unit" ]]; then restart_or_rollback "$unit" "$cnf"; fi
        fi
    fi
    if ! have mysql; then return 0; fi
    if ! mysql -NBe 'SELECT 1' >/dev/null 2>&1; then
        warn "Could not log into the database as root automatically - check its users by hand: sudo mysql -u root -p"
        return 0
    fi
    mapfile -t anon < <(mysql -NBe "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user=''" 2>/dev/null || true)
    for a in "${anon[@]}"; do
        warn "Anonymous database account: $a"
        if confirm "Delete anonymous account $a?"; then run_fix "Deleted database account $a" mysql -e "DROP USER $a" || true; fi
    done
    mapfile -t remote < <(mysql -NBe "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user='root' AND host NOT IN ('localhost','127.0.0.1','::1')" 2>/dev/null || true)
    for a in "${remote[@]}"; do
        warn "Database root can log in from the network: $a"
        if confirm "Delete $a (root will still work from this computer)?"; then run_fix "Deleted database account $a" mysql -e "DROP USER $a" || true; fi
    done
    if [[ -n "$(mysql -NBe "SHOW DATABASES LIKE 'test'" 2>/dev/null || true)" ]]; then
        warn "The sample 'test' database exists (anyone can usually write to it)."
        if confirm "Delete the 'test' database?"; then run_fix "Deleted the test database" mysql -e "DROP DATABASE test" || true; fi
    fi
    mapfile -t nopw < <(mysql -NBe "SELECT CONCAT(user,'@',host) FROM mysql.user WHERE (authentication_string='' OR authentication_string IS NULL) AND plugin NOT IN ('auth_socket','unix_socket') AND user<>''" 2>/dev/null || true)
    for a in "${nopw[@]}"; do warn "Database account with NO password: $a (set one: ALTER USER ... IDENTIFIED BY '...')"; done
    mapfile -t users < <(mysql -NBe "SELECT CONCAT(user,'@',host) FROM mysql.user" 2>/dev/null || true)
    warn "Database accounts (compare with the README): $(joined "${users[@]}")"
    mysql -e "FLUSH PRIVILEGES" >>"$LOG" 2>&1 || true
}

harden_vsftpd() {
    local c=/etc/vsftpd.conf kv cert key
    say "Hardening vsftpd (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    for kv in anonymous_enable=NO anon_upload_enable=NO anon_mkdir_write_enable=NO anon_other_write_enable=NO \
              chroot_local_user=YES allow_writeable_chroot=YES xferlog_enable=YES hide_ids=YES; do
        set_conf_line "$c" "${kv%%=*}[ \\t]*=" "$kv"
    done
    cert="$(awk -F= '/^[ \t]*rsa_cert_file/{print $2}' "$c" | head -n 1 || true)"
    key="$(awk -F= '/^[ \t]*rsa_private_key_file/{print $2}' "$c" | head -n 1 || true)"
    if ! grep -Eq '^[[:space:]]*ssl_enable[[:space:]]*=[[:space:]]*YES' "$c" && [[ -f "$cert" && -f "${key:-$cert}" ]]; then
        warn "FTP traffic (including passwords) is not encrypted (ssl_enable=NO)."
        if confirm "Turn on FTPS encryption? Users then need an FTP client that supports TLS"; then
            set_conf_line "$c" "ssl_enable[ \\t]*=" "ssl_enable=YES"
        fi
    fi
    if ((CONF_CHANGED)); then ok "Updated vsftpd settings."; restart_or_rollback vsftpd "$c"; else ok "vsftpd settings are already hardened."; fi
}

harden_proftpd() {
    local c=/etc/proftpd/proftpd.conf
    say "Hardening ProFTPD (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    set_conf_line "$c" "serverident[ \\t]" 'ServerIdent on "FTP server ready"'
    set_conf_line "$c" "rootlogin[ \\t]" "RootLogin off"
    set_conf_line "$c" "defaultroot[ \\t]" "DefaultRoot ~"
    if grep -Eiq '^[[:space:]]*<Anonymous' "$c"; then
        warn "ProFTPD allows anonymous logins (<Anonymous> block)."
        if confirm "Disable the anonymous FTP block?"; then
            backup_file "$c"
            sed -i -E '/^[[:space:]]*<Anonymous/I,/^[[:space:]]*<\/Anonymous>/I s/^/# /' "$c"
            CONF_CHANGED=1
        fi
    fi
    if ((CONF_CHANGED)); then
        if keep_if_valid "$c" "ProFTPD settings hardened" proftpd -t; then reload_unit proftpd; fi
    else
        ok "ProFTPD settings are already hardened."
    fi
}

harden_pureftpd() {
    say "Hardening Pure-FTPd (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    write_if_changed /etc/pure-ftpd/conf/NoAnonymous <<<"yes"
    write_if_changed /etc/pure-ftpd/conf/ChrootEveryone <<<"yes"
    if ((CONF_CHANGED)); then
        ok "Pure-FTPd: no anonymous logins, users locked in their home folders."
        restart_or_rollback pure-ftpd /etc/pure-ftpd/conf/NoAnonymous /etc/pure-ftpd/conf/ChrootEveryone
    else
        ok "Pure-FTPd settings are already hardened."
    fi
}

harden_samba() {
    local c=/etc/samba/smb.conf u shares
    local -a sambausers=()
    say "Hardening Samba (critical service: hardening it, not removing it)."
    CONF_CHANGED=0
    set_ini_value "$c" global "restrict anonymous" 2
    set_ini_value "$c" global "map to guest" never
    set_ini_value "$c" global "usershare allow guests" no
    set_ini_value "$c" global "server min protocol" SMB2
    if grep -Eiq '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*yes' "$c"; then
        backup_file "$c"
        sed -i -E 's/^([[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*)yes/\1no/I' "$c"
        CONF_CHANGED=1
    fi
    if ((CONF_CHANGED)); then
        if keep_if_valid "$c" "Samba settings hardened (no guests, no SMB1)" testparm -s; then reload_unit smbd; fi
    else
        ok "Samba settings are already hardened."
    fi
    if have pdbedit; then
        mapfile -t sambausers < <(pdbedit -L 2>/dev/null | cut -d: -f1 || true)
        for u in "${sambausers[@]}"; do
            if is_protected_user "$u"; then continue; fi
            warn "Samba user '$u' is not an authorized user."
            if confirm "Remove '$u' from Samba?"; then run_fix "Removed Samba user $u" smbpasswd -x "$u" || true; fi
        done
    fi
    shares="$(testparm -s 2>/dev/null | grep -E '^\[' | tr -d '[]' | tr '\n' ' ' || true)"
    if [[ -n "$shares" ]]; then warn "Samba shares: ${shares}- make sure each one is needed and has the right permissions."; fi
}

harden_bind() {
    local f=/etc/bind/named.conf.options
    say "Hardening BIND DNS (critical service: hardening it, not removing it)."
    if [[ ! -f "$f" ]]; then warn "$f not found."; return 0; fi
    CONF_CHANGED=0
    set_conf_line "$f" "version[ \\t]" $'\tversion "none";' "^};" "#/"
    set_conf_line "$f" "allow-transfer[ \\t]" $'\tallow-transfer { none; };' "^};" "#/"
    if ((CONF_CHANGED)); then
        if keep_if_valid "$f" "BIND: hid the version and blocked zone transfers" named-checkconf; then
            if unit_exists named; then reload_unit named; else reload_unit bind9; fi
        fi
    else
        ok "BIND settings are already hardened."
    fi
    if grep -Rqs 'allow-transfer[[:space:]]*{[[:space:]]*any' /etc/bind/; then
        warn "A zone allows transfers to ANY computer (allow-transfer { any; }) - check /etc/bind/named.conf.local"
    fi
}

harden_postfix() {
    local kv k v cur changed=0
    say "Hardening Postfix (critical service: hardening it, not removing it)."
    for kv in "disable_vrfy_command=yes" "smtpd_helo_required=yes" 'smtpd_banner=$myhostname ESMTP'; do
        k="${kv%%=*}"; v="${kv#*=}"
        cur="$(postconf -h "$k" 2>/dev/null || true)"
        if [[ "$cur" == "$v" ]]; then
            ok "Postfix $k = $v"
        else
            run_fix "Postfix: $k = $v (was '$cur')" postconf -e "$k=$v" || true
            changed=1
        fi
    done
    if postconf -h mynetworks 2>/dev/null | grep -q '0\.0\.0\.0/0'; then
        warn "Postfix mynetworks includes 0.0.0.0/0 - it is an OPEN RELAY (anyone can send spam through it)."
    fi
    if ((changed)); then reload_unit postfix; fi
}

harden_critical_services() {
    local did=0
    if is_critical apache apache2 httpd web webserver http https && has_package apache2; then harden_apache; did=1; fi
    if is_critical nginx web webserver http https && [[ -f /etc/nginx/nginx.conf ]]; then harden_nginx; did=1; fi
    if compgen -G "/etc/php/*/*/php.ini" >/dev/null && is_critical php apache apache2 nginx web webserver http https; then harden_php; did=1; fi
    if is_critical mysql mariadb database sql db && { has_package mysql-server || has_package mariadb-server || have mysqld || have mariadbd; }; then harden_mysql; did=1; fi
    if is_critical ftp vsftpd && has_package vsftpd; then harden_vsftpd; did=1; fi
    if is_critical ftp proftpd && [[ -f /etc/proftpd/proftpd.conf ]]; then harden_proftpd; did=1; fi
    if is_critical ftp pure-ftpd pureftpd && [[ -d /etc/pure-ftpd/conf ]]; then harden_pureftpd; did=1; fi
    if is_critical samba smb smbd cifs fileshare && has_package samba; then harden_samba; did=1; fi
    if is_critical dns bind bind9 named && has_package bind9; then harden_bind; did=1; fi
    if is_critical mail smtp postfix && has_package postfix; then harden_postfix; did=1; fi
    if ((did == 0)); then say "No critical web, database, FTP, Samba, DNS or mail service is listed (or installed)."; fi
}

# ------------------------------ software sources / browser ------------------------------

review_apt_settings() {
    local line f held
    local -a aptconf=()
    say "Checking APT for settings that allow unsigned packages, and for held-back packages."
    mapfile -t aptconf < <(grep -RHiE '^[^/#]*(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories)[[:space:]]+"?(true|1)' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null || true)
    if ((${#aptconf[@]} == 0)); then ok "APT does not allow unsigned packages."; fi
    for line in "${aptconf[@]}"; do
        f="${line%%:*}"
        warn "APT is allowed to install unsigned packages: $line"
        if confirm "Turn that setting off in $f?"; then
            backup_file "$f"
            sed -i -E 's/^([^/#]*(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories).*)$/\/\/ \1   \/\/ disabled by cyberpatriot hardening/I' "$f"
            ok "Disabled the unsigned-package setting in $f."
        fi
    done
    held="$(apt-mark showhold 2>/dev/null | tr '\n' ' ' || true)"
    if [[ -z "${held// /}" ]]; then
        ok "No packages are held back from updating."
    else
        warn "Packages are 'held' and will never update: $held"
        if confirm "Release the hold so they can update?"; then
            local -a held_arr=()
            IFS=' ' read -r -a held_arr <<<"$held"
            run_fix "Released held packages: $held" apt-mark unhold "${held_arr[@]}" || true
        fi
    fi
}

# Settings an image maker switches OFF to plant a problem; Firefox's own defaults are safe.
review_firefox_settings() {
    local home f pdir owner key re="" running
    local -a files=() found=() hits=() homes=() pol=()
    local bad=0
    say "Checking Firefox security settings (pop-ups, add-on installs, dangerous sites)."
    for key in "${FIREFOX_BAD_PREFS[@]}"; do
        key="${key%%#*}"; key="${key//[[:space:]]/}"; key="${key//\"/}"
        re+="|${key//./\\.}"
    done
    re="^[[:space:]]*(user_pref|pref|lockPref|defaultPref|sticky_pref)\\([[:space:]]*[\"'](${re#|})[\"'][[:space:]]*,[[:space:]]*false[[:space:]]*\\)"
    mapfile -t homes < <(human_homes)
    for home in /root "${homes[@]}"; do
        for pdir in "$home"/.mozilla/firefox/*/ "$home"/snap/firefox/common/.mozilla/firefox/*/; do
            if [[ ! -d "$pdir" ]]; then continue; fi
            found+=("$pdir")
            for f in "${pdir}prefs.js" "${pdir}user.js"; do
                if [[ -f "$f" ]]; then files+=("$f"); fi
            done
        done
    done
    for f in /etc/firefox/syspref.js /etc/firefox/pref/*.js /etc/firefox-esr/*.js /usr/lib/firefox*/defaults/pref/*.js \
             /usr/lib/firefox*/browser/defaults/preferences/*.js /usr/lib/firefox*/*.cfg; do
        if [[ -f "$f" ]]; then files+=("$f"); fi
    done
    if ((${#found[@]} == 0)); then ok "No Firefox profiles found (Firefox was never opened, or is not installed)."; fi
    for f in "${files[@]}"; do
        mapfile -t hits < <(grep -E "$re" "$f" || true)
        if ((${#hits[@]} == 0)); then continue; fi
        bad=1
        warn "$f switches off Firefox protection(s)."
        show_list 7 "${hits[@]}"
        if [[ "$(basename "$f")" == "prefs.js" ]]; then
            owner="$(stat -c %U "$f")"
            running="$(pgrep -u "$owner" -x 'firefox|firefox-bin|firefox-esr' 2>/dev/null | head -n 1 || true)"
            if [[ -n "$running" ]]; then
                warn "Firefox is open for $owner: it would write the old settings back when it closes. Close it, then run this step again."
                continue
            fi
        fi
        if confirm "Switch these Firefox protections back on (disable the lines in $f)?"; then
            backup_file "$f"
            sed -i -E "s/($re.*)$/\/\/ \1   \/\/ disabled by cyberpatriot hardening/" "$f"
            ok "Disabled the lines that switch off Firefox protections in $f."
        fi
    done
    if ((bad == 0 && ${#found[@]} > 0)); then ok "No Firefox settings files switch off pop-up blocking, add-on warnings or dangerous-site blocking."; fi
    for f in /etc/firefox/policies/policies.json /etc/firefox-esr/policies/policies.json /usr/lib/firefox*/distribution/policies.json; do
        if [[ -f "$f" ]]; then pol+=("$f"); fi
    done
    if ((${#pol[@]} > 0)); then
        warn "Firefox policy file(s) found - open about:policies in Firefox and check nothing there turns protections off."
        show_list 5 "${pol[@]}"
    fi
    if ((${#found[@]} > 0)); then warn "Also check by hand in each user's Firefox: HTTPS-Only Mode, saved passwords, and unknown extensions."; fi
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
        if have snap && [[ -n "$(snap list 2>/dev/null || true)" ]]; then
            snap refresh || warn "snap refresh reported a problem."
        fi
        ok "APT upgrade command completed."
    else
        warn "Skipped package upgrades."
    fi
    if [[ -f /var/run/reboot-required ]]; then
        warn "Some updates need a reboot (e.g. a new kernel). Reboot ONCE near the end, after saving your work."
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

# Report-only checks merged from the toolkit (they flag items for review; nothing is changed).

audit_firewall_rules() {
    report_line ""
    report_line "===== FIREWALL RULE AUDIT ====="
    if ! have ufw; then report_line "ufw is not installed."; return 0; fi
    local line rule keep p
    local -a others=() ports=()
    mapfile -t ports < <(critical_ports | awk 'NF && !seen[$0]++')
    while IFS= read -r line; do
        [[ "$line" == "ufw allow"* || "$line" == "ufw route allow"* ]] || continue
        rule="${line#ufw allow }"
        keep=0
        if [[ "$rule" == "OpenSSH" || "$rule" == "22" || "$rule" == "22/tcp" ]]; then keep=1; fi
        for p in "${ports[@]}"; do
            if [[ "$rule" == "$p" || "$rule" == "${p%/*}" ]]; then keep=1; fi
        done
        if ((keep == 0)); then others+=("$line"); fi
    done < <(ufw show added 2>/dev/null || true)
    if ((${#others[@]} > 0)); then
        flag_issue "${#others[@]} firewall 'allow' rule(s) are not for SSH or a critical service - delete them if the README does not need them."
        printf '%s\n' "${others[@]}" | tee -a "$REPORT" "$LOG"
        report_line "To delete one: sudo ufw status numbered   then   sudo ufw delete <number>"
    else
        report_line "[PASS] No firewall allow rules beyond SSH and the critical services."
    fi
}

audit_filesystem_extras() {
    report_line ""
    report_line "===== FILE SYSTEM EXTRAS AUDIT ====="
    local f c
    local -a roots=() suid=() unknown=() noown=() caps=()
    local -a prune=( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /tmp -o -path /var/tmp -o -path /var/crash -o -path /dev/shm -o -ipath '*cyberpatriot*' )
    mapfile -t roots < <(scan_roots)
    mapfile -t suid < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null || true)
    for f in "${suid[@]}"; do
        if [[ ! "$f" =~ $DANGER_SUID_RE && ! "$f" =~ $SAFE_SUID_RE ]]; then unknown+=("$f"); fi
    done
    if ((${#unknown[@]} > 0)); then
        flag_issue "${#unknown[@]} SUID/SGID program(s) are not on the normal list - look each one up."
        printf '%s\n' "${unknown[@]}" | head -n 30 | tee -a "$REPORT" "$LOG"
        report_line "Remove with: sudo chmod u-s,g-s <path>   (only if you are sure it should not be SUID)"
    else
        report_line "[PASS] No unusual SUID/SGID programs."
    fi
    mapfile -t noown < <(find "${roots[@]}" -xdev \( "${prune[@]}" \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null | head -n 200 || true)
    if ((${#noown[@]} > 0)); then
        flag_issue "${#noown[@]} file(s) belong to users that no longer exist - check them for prohibited content."
        printf '%s\n' "${noown[@]}" | head -n 20 | tee -a "$REPORT" "$LOG"
    else
        report_line "[PASS] No orphaned files."
    fi
    if have getcap; then
        mapfile -t caps < <(getcap -r / 2>/dev/null | grep -Ev '/(ping|mtr-packet|gst-ptp-helper|arping|clockdiff|rlogin|dumpcap|fping|traceroute6\.iputils) |^/snap/|^/proc/' || true)
        for c in "${caps[@]}"; do
            if [[ ! "$c" =~ cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|chown|fowner) ]]; then
                flag_issue "Unusual capability: $c"
            fi
        done
    fi
}

audit_persistence_extras() {
    report_line ""
    report_line "===== PERSISTENCE AND BACKDOOR EXTRAS AUDIT ====="
    build_owned_db
    local f name shadow d home exec
    local -a items=() homes=() procs=() autos=()

    mapfile -t items < <(find /lib /usr/lib -path '*/security/*.so' -type f 2>/dev/null | not_owned)
    if ((${#items[@]} > 0)); then
        flag_issue "PAM module file(s) that no package installed (possible password stealer):"
        printf '%s\n' "${items[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi

    mapfile -t items < <(grep -Ev '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null | grep -E "$SUSPICIOUS_RE" || true)
    if ((${#items[@]} > 0)); then
        flag_issue "SUSPICIOUS line(s) in /etc/crontab (edit with: sudo nano /etc/crontab):"
        printf '%s\n' "${items[@]}" | tee -a "$REPORT" "$LOG"
    fi
    if compgen -G "/var/spool/cron/atjobs/*" >/dev/null; then
        flag_issue "There are 'at' jobs waiting to run (see: sudo atq   remove: sudo atrm <number>)."
    fi

    mapfile -t items < <(find /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd/system \
        -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) 2>/dev/null | not_owned | sort -u)
    for f in "${items[@]}"; do
        exec="$(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost)=' "$f" | head -n 2 | tr '\n' ' ' || true)"
        flag_issue "Service not from any package (check it): $f  $exec"
    done
    mapfile -t homes < <(human_homes)
    for home in /root "${homes[@]}"; do
        for f in "$home"/.config/systemd/user/*.service; do
            if [[ -f "$f" ]]; then
                flag_issue "Per-user service (starts when that user logs in): $f  $(grep -E '^[[:space:]]*ExecStart=' "$f" | head -n 1 || true)"
            fi
        done
    done
    if [[ -f /etc/rc.local ]] && grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local | grep -q .; then
        flag_issue "/etc/rc.local runs commands at boot - check them."
        grep -Ev '^[[:space:]]*(#|$|exit 0)' /etc/rc.local | head -n 5 | tee -a "$REPORT" "$LOG"
    fi
    mapfile -t items < <(find /etc/init.d -maxdepth 1 -type f 2>/dev/null | not_owned)
    if ((${#items[@]} > 0)); then
        flag_issue "Start-up scripts in /etc/init.d not from any package:"
        printf '%s\n' "${items[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi
    mapfile -t items < <(find /etc/profile.d -maxdepth 1 -type f ! -name 'debuginfod.*' ! -name '01-locale-fix.sh' 2>/dev/null | not_owned)
    if ((${#items[@]} > 0)); then
        flag_issue "Files in /etc/profile.d not from any package:"
        printf '%s\n' "${items[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi

    # Wider suspicious-process check (complements the name check in the process audit).
    mapfile -t procs < <(ps -eo pid=,user=,args= 2>/dev/null | grep -E "$SUSPICIOUS_RE" | grep -Ev 'grep|cyberpatriot' || true)
    if ((${#procs[@]} > 0)); then
        flag_issue "Suspicious running process(es) (stop with: sudo kill -9 <PID>):"
        printf '%s\n' "${procs[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi

    # Fake system commands in /usr/local that take priority over the real ones.
    mapfile -t items < <(find /usr/local/bin /usr/local/sbin -maxdepth 1 -type f 2>/dev/null | not_owned)
    for f in "${items[@]}"; do
        name="$(basename "$f")"
        for d in /usr/bin /bin /usr/sbin /sbin; do
            if [[ -e "$d/$name" ]]; then
                flag_issue "Command in /usr/local takes priority over the real system command: $f (hides $d/$name)"
                break
            fi
        done
    done

    mapfile -t autos < <(find /etc/xdg/autostart -maxdepth 1 -name '*.desktop' -type f 2>/dev/null | not_owned)
    for home in /root "${homes[@]}"; do
        for f in "$home"/.config/autostart/*.desktop; do
            if [[ -f "$f" ]]; then autos+=("$f"); fi
        done
    done
    for f in "${autos[@]}"; do
        flag_issue "Autostart entry: $f -> $(grep -m1 '^Exec=' "$f" || true)"
    done
}

audit_update_sources() {
    report_line ""
    report_line "===== SOFTWARE SOURCE AUDIT ====="
    local f line uri has_security=0
    local official='^(cdrom:|https?://([a-z0-9-]+\.)*(archive\.ubuntu\.com|security\.ubuntu\.com|ports\.ubuntu\.com|deb\.debian\.org|security\.debian\.org|debian\.org|packages\.linuxmint\.com|linuxmint\.com|archive\.canonical\.com|esm\.ubuntu\.com)(/|$)|https?://mirrors?\.)'
    local -a srcfiles=() unofficial=() insecure=() uris=()
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        if [[ -f "$f" ]]; then srcfiles+=("$f"); fi
    done
    for f in "${srcfiles[@]}"; do
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
            if [[ "$line" =~ (-security|security\.debian\.org|security\.ubuntu\.com|debian-security) ]]; then has_security=1; fi
            if [[ "$line" =~ (trusted=yes|allow-insecure=yes|Trusted:[[:space:]]*yes) ]]; then insecure+=("$f: $line"); fi
            mapfile -t uris < <(grep -oE '(https?|ftp|cdrom)://[^ ]+|cdrom:\[[^]]*\]/' <<<"$line" || true)
            for uri in "${uris[@]}"; do
                if [[ ! "$uri" =~ $official ]]; then unofficial+=("$f: $uri"); fi
            done
        done < "$f"
    done
    if ((${#unofficial[@]} == 0)); then
        report_line "[PASS] All software sources are official."
    else
        flag_issue "Unofficial software source(s) - remove any the README does not need (sudo nano <file>):"
        printf '%s\n' "${unofficial[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi
    if ((${#insecure[@]} > 0)); then
        flag_issue "Software source(s) with signature checking turned OFF - anyone could feed you fake packages:"
        printf '%s\n' "${insecure[@]}" | head -n 10 | tee -a "$REPORT" "$LOG"
    fi
    if ((has_security == 1)); then
        report_line "[PASS] A security update source is configured."
    else
        flag_issue "No security update source found! Add it in Software Sources."
    fi
}

run_read_only_audits() {
    : > "$REPORT"
    chmod 600 "$REPORT"
    report_line "CyberPatriot Debian 12 Version 3 audit"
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
    audit_firewall_rules
    audit_filesystem_extras
    audit_persistence_extras
    audit_update_sources
    final_verification
}


main() {
    require_root
    detect_os
    say "Starting CyberPatriot Debian 12 hardening helper - Version 3 (merged)."
    say "Log: $LOG"
    say "Backups: $BACKUP_DIR"
    say "System: $OS_NAME   Desktop: ${DESKTOP:-none}"
    if ((IS_MINT == 0 && IS_DEBIAN == 0 && IS_UBUNTU == 0)); then
        warn "This script is made for Debian, Ubuntu and Linux Mint (apt/dpkg). '$OS_NAME' may not work."
        if ! confirm "Continue anyway?"; then exit 1; fi
    fi

    warn "README reminders:"
    warn "1) Read all desktop forensics questions before changing the image."
    warn "2) Do not stop/disable the CCS Client."
    warn "3) Do not change timezone/date/time."
    warn "4) Keep LightDM and Chromium."
    warn "5) Keep SSH enabled; authorized users must be able to log in remotely."
    warn "6) Do not change the primary auto-login user's password."
    warn "7) Take a snapshot of the VM first if you can (deleting users or files cannot be undone)."

    if ! confirm "Continue with the hardening steps?"; then
        say "Cancelled without making changes."
        exit 0
    fi

    prompt_readme_extras
    build_owned_db

    review_accounts
    if confirm "Review users and groups against the README (extra root accounts, unauthorized/hidden users, admin groups, empty passwords, root lock)?"; then
        review_users_and_groups
    fi
    if confirm "Apply password policy settings (minimum age 7 days and minimum length 12)?"; then
        set_login_defs_min_age
        set_login_defs_aging
        apply_password_aging_to_users
        configure_pwquality
    fi
    if confirm "Set strong passwords for the authorized users (you will be asked which users to skip)?"; then
        set_user_passwords
    fi

    if confirm "Remove nullok from PAM common-auth?"; then remove_nullok; fi
    configure_faillock
    if confirm "Apply kernel and network sysctl hardening (SYN cookies on, forwarding off, redirects/source routing off, ASLR, core dumps off)?"; then configure_sysctl; fi
    configure_ufw
    if confirm "Correct /etc/shadow permissions to 640?"; then fix_shadow_permissions; fi
    if confirm "Correct permissions on other important system files and on home folders?"; then
        fix_system_file_permissions
        review_home_permissions
    fi
    if confirm "Review world-writable files, SUID/SGID programs and file capabilities?"; then
        review_world_writable_and_suid
    fi
    if confirm "Harden SSH (disable root login and apply the other sshd settings) while keeping SSH running?"; then configure_ssh_root_login; fi
    if confirm "Enable daily APT package-list refresh?"; then enable_daily_update_checks; fi
    if confirm "Enable automatic security updates and the related APT settings?"; then configure_automatic_updates; fi
    if confirm "Review APT for unsigned-package settings and held-back packages?"; then review_apt_settings; fi
    if confirm "Review sudo rules (NOPASSWD, !authenticate, rules for non-admins)?"; then review_sudoers; fi
    if confirm "Check rsyslog, auditd and log file permissions?"; then review_logging_and_auditing; fi
    if confirm "Check AppArmor?"; then review_apparmor; fi
    if confirm "Review the login screen (guest account, automatic login, user list)?"; then review_login_screen; fi
    if confirm "Block Ctrl+Alt+Delete from restarting the computer?"; then disable_ctrl_alt_del; fi
    if confirm "Set the automatic screen lock for all users?"; then configure_screen_lock; fi
    if confirm "Turn off automatic mounting/opening/autorun of USB drives and CDs?"; then disable_removable_media_autorun; fi
    if confirm "Harden the critical services listed in the README (web, database, FTP, Samba, DNS, mail)?"; then
        harden_critical_services
    fi

    disable_unneeded_services
    purge_prohibited_packages
    review_mp3_files
    review_other_prohibited_files
    review_crontabs
    if confirm "Review persistence and backdoor locations (ld.so.preload, PAM, cron, systemd, shell start-up files, SSH keys, listeners, /etc/hosts, web shells, modified system files)?"; then
        review_persistence_and_backdoors
    fi
    if confirm "Check Firefox for switched-off security settings?"; then review_firefox_settings; fi
    update_packages

    run_read_only_audits

    if [[ -n "$OWNED_DB" ]]; then rm -f "$OWNED_DB"; fi
    say "Finished. Review the log and backup directory:"
    say "$LOG"
    say "$BACKUP_DIR"
    warn "Manually verify the CyberPatriot Scoring Report and every README requirement."
}

main "$@"
