#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C LANG=C LANGUAGE=C
umask 077
job=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(dirname -- "$job")
phase=$1
operation=$2
port=$3
execution=${4:-background}
debug_trace=${5:-0}
[[ "$phase" = prepare || "$phase" = apply ]] || exit 64
[[ "$operation" = ssh || "$operation" = rdp ]] || exit 64
[[ "$port" =~ ^[0-9]+$ ]] && (( port > 0 && port < 65536 )) || exit 64
[[ "$(id -u)" = 0 ]] || exit 77
exec >>"$job/log.txt" 2>&1
debug() {
    if [[ "$debug_trace" = 1 ]]; then printf '[DEBUG %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; fi
}
rdp_debug_snapshot() {
    if [[ "$debug_trace" = 1 ]]; then
        debug 'RDP service snapshot'
        systemctl show -p Id -p LoadState -p ActiveState -p SubState -p MainPID -p Result -p ExecMainStatus \
            -p ExecMainStartTimestamp -p FragmentPath xrdp.service xrdp-sesman.service gnome-remote-desktop.service || true
        if command -v ss >/dev/null; then ss -ltn "( sport = :$port )" || true; fi
    fi
}
debug "worker phase=$phase operation=$operation execution=$execution pid=$$"
state() {
    debug "state=$1"
    printf '%s\n' "$1" >"$job/status.next"
    chmod 644 "$job/status.next"
    mv -f -- "$job/status.next" "$job/status.txt"
}
failure() {
    code=$?
    failed_line=${BASH_LINENO[0]:-0}
    trap - ERR
    set +e
    echo "FAILED: exit $code; line=$failed_line; phase=$phase; operation=$operation"
    if [[ "$operation" = rdp ]]; then
        rdp_debug_snapshot
        systemctl show -p Id -p ActiveState -p SubState -p Result -p ExecMainStatus \
            xrdp.service xrdp-sesman.service gnome-remote-desktop.service
    fi
    if [[ -f "$job/changed" && "$operation" = ssh ]]; then
        restore_ssh
        echo 'Package versions are not automatically rolled back. Backup: '"$job"
    fi
    if [[ -f "$job/rdp-masks" ]]; then
        systemctl disable --now xrdp.service xrdp-sesman.service
        while read -r unit; do systemctl unmask --runtime "$unit"; done <"$job/rdp-masks"
        rm -f -- "$job/rdp-masks"
    fi
    if [[ "$operation" = rdp ]] && declare -F restore_rdp_config >/dev/null; then restore_rdp_config; fi
    state failed
    exit "$code"
}
trap failure ERR
exec 9>"$root/maintenance.lock"
flock -n 9 || { echo 'Another maintenance operation is running.'; state failed; exit 75; }
state running
[[ "$(uname -s)" = Linux ]] || { echo 'Linux required.'; false; }
[[ -f /etc/os-release ]] || { echo 'Missing os-release.'; false; }
# Read values as data, never execute os-release as a shell script.
os_value() { sed -n "s/^$1=//p" /etc/os-release | head -n 1 | sed "s/^['\"]//;s/['\"]$//"; }
os_id=$(os_value ID)
os_version=$(os_value VERSION_ID)
case "$os_id" in
    alt|altlinux) backend=rpm; cfgdir=/etc/openssh ;;
    debian|ubuntu|kali|linuxmint|pop) backend=dpkg; cfgdir=/etc/ssh ;;
    *) echo "Unsupported distribution: $os_id"; false ;;
esac
identity="$os_id|$os_version|$backend|$(uname -m)"
debug "OS=$identity kernel=$(uname -r)"
if [[ "$operation" = rdp ]]; then rdp_debug_snapshot; fi
command -v systemctl >/dev/null
[[ -d /run/systemd/system ]]
command -v apt-get >/dev/null
if [[ "$phase" = apply ]]; then
    [[ "$(cat "$job/identity")" = "$identity" ]] || { echo 'OS changed after confirmation.'; false; }
else
    printf '%s\n' "$identity" >"$job/identity"
fi
installed() {
    if [[ "$backend" = rpm ]]; then rpm -q -- "$1" >/dev/null 2>&1
    else [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)" = 'install ok installed' ]]; fi
}
# Record all installed packages as data; only additions attributable to this
# confirmed transaction can later be offered for desktop removal.
installed_snapshot() {
    if [[ "$backend" = rpm ]]; then
        rpm -qa --qf '%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | LC_ALL=C sort >"$1"
    else
        dpkg-query -W -f='${binary:Package}|${Version}|${Status}\n' |
            awk -F'|' '$3 ~ / ok installed$/ {print $1 "|" $2}' | LC_ALL=C sort >"$1"
    fi
}
gnome_system_rdp_available() {
    command -v grdctl >/dev/null 2>&1 &&
        [[ "$(systemctl show -p LoadState --value gnome-remote-desktop.service 2>/dev/null || true)" = loaded ]]
}
rdp_state() {
    rdp_backend=none; rdp_active=no
    # Prefer the active backend.  When both are inactive, keep GNOME Remote
    # Login on systems that provide its system service; the client synchronizes
    # its separate gateway credentials during an explicit privileged check.
    if systemctl is-active --quiet gnome-remote-desktop.service; then
        systemctl is-active --quiet xrdp.service && { echo 'Two active RDP backends.'; return 1; }
        rdp_backend=gnome; rdp_active=yes
    elif systemctl is-active --quiet xrdp.service; then
        rdp_backend=xrdp; rdp_active=yes
    elif gnome_system_rdp_available; then
        rdp_backend=gnome
    elif installed xrdp; then
        rdp_backend=xrdp
    fi
    printf '%s|%s\n' "$rdp_backend" "$rdp_active"
}
apt_args=(install -y --no-remove)
if [[ "$backend" = dpkg ]]; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    apt_args+=(-o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=120)
    if [[ "$operation" = rdp ]]; then apt_args+=(--no-install-recommends); fi
fi
safe_plan() {
    apt-get --simulate "${apt_args[@]}" "${packages[@]}" >"$1"
    if grep -Eq '^(Remv |The following packages will be DOWNGRADED)' "$1"; then
        echo 'Package removal or downgrade is not allowed.'; return 1
    fi
    if [[ "$operation" = rdp ]] && grep -Eq '^Inst (openssh[^ ]*|lightdm|gdm3?|sddm|xdm)(:|[[:space:]])' "$1"; then
        echo 'This RDP plan changes SSH or a display manager; manual review is required.'; return 1
    fi
}
selection() { awk '/^(Inst |Remv )/ {print}' "$1"; }
ssh_packages() {
    if [[ "$backend" = rpm ]]; then
        rpm -qa --qf '%{NAME}\n' | sort -u | awk '/^openssh($|-)/'
    else
        dpkg-query -W -f='${binary:Package} ${Status}\n' 'openssh*' 2>/dev/null |
            awk '$2=="install" && $3=="ok" && $4=="installed" {print $1}' | sort -u
    fi
}
index_stage() {
    printf '%s\n' "$1" >"$job/package-index-stage.next"
    chmod 644 "$job/package-index-stage.next"
    mv -f -- "$job/package-index-stage.next" "$job/package-index-stage"
    debug "package-index stage=$1"
}
index_error() {
    printf '%s\n' "$1" >"$job/package-index-error-code.next"
    printf '%s\n' "${2:-}" >"$job/package-index-error-detail.next"
    chmod 644 "$job/package-index-error-code.next" "$job/package-index-error-detail.next"
    mv -f -- "$job/package-index-error-code.next" "$job/package-index-error-code"
    mv -f -- "$job/package-index-error-detail.next" "$job/package-index-error-detail"
    echo "Package index update failed: $1"
    if [[ -n "${2:-}" ]]; then printf 'Repository: %s\n' "$2"; fi
    return 1
}
bounded_index_command() {
    local deadline=$1
    shift
    local remaining=$((deadline - SECONDS))
    (( remaining > 0 )) || return 124
    # Limit only this command group, never another administrator's APT job.
    timeout --kill-after=5s "${remaining}s" "$@"
}
refresh_package_indexes() {
    rm -f -- "$job/package-index-error-code" "$job/package-index-error-detail"
    local index_log="$job/repository-check.log"
    local deadline=$((SECONDS + 60))
    local rc uri authority repository probe_file fallback number=0
    local uri_list="$job/repository-uris"
    local probe_log="$job/repository-probe.log"
    local -a repositories=()
    local -a options=(-o Acquire::Retries=0 -o Acquire::http::Timeout=10 -o Acquire::https::Timeout=10 -o Acquire::ftp::Timeout=10)
    index_stage repositories
    if ! command -v timeout >/dev/null 2>&1; then
        index_error missing-timeout
        return 1
    fi
    if [[ "$backend" = dpkg ]]; then
        options+=(-o APT::Update::Error-Mode=any)
        if [[ ! -x /usr/lib/apt/apt-helper ]]; then
            index_error missing-apt-helper
            return 1
        fi
        # Print APT's configured targets without refreshing the system indexes.
        if bounded_index_command "$deadline" apt-get "${options[@]}" --print-uris update >"$uri_list" 2>"$probe_log"; then
            :
        else
            rc=$?
            cat "$probe_log"
            if [[ "$rc" = 124 || "$rc" = 137 ]]; then index_error timeout
            else index_error repository-list; fi
            return 1
        fi
        mapfile -t repositories < <(awk -F"'" '$1 == "" && $2 ~ /\/(InRelease|Release)(\?.*)?$/ {print $2}' "$uri_list" | sort -u)
        if (( ${#repositories[@]} == 0 )); then
            index_error no-repositories
            return 1
        fi
        echo 'Checking repository availability from this server.'
        for uri in "${repositories[@]}"; do
            number=$((number + 1))
            authority="${uri#*://}"
            repository="${authority%%/*}"
            repository="${repository##*@}"
            [[ -n "$repository" ]] || repository=local-repository
            # Debian 11 security packages moved to the archive after LTS ended.
            # Valid Release metadata on the old endpoint does not prove .deb availability.
            if [[ "$os_id" = debian && "$os_version" = 11 &&
                  "$uri" =~ ^https?://(security\.debian\.org|deb\.debian\.org)/debian-security/dists/bullseye-security/(InRelease|Release)$ &&
                  "$(date -u +%Y%m%d)" > 20261003 ]]; then
                index_error archived-security "$repository"
                return 1
            fi
            probe_file="$job/repository-release-$number"
            debug "repository check number=$number host=$repository"
            # Use APT's own acquire transport, proxy and authentication settings.
            # Reachability does not replace apt-get update's signature validation.
            if bounded_index_command "$deadline" /usr/lib/apt/apt-helper "${options[@]}" download-file "$uri" "$probe_file" >"$probe_log" 2>&1; then
                :
            else
                rc=$?
                if [[ "$rc" = 124 || "$rc" = 137 ]]; then
                    cat "$probe_log"
                    index_error timeout "$repository"
                    return 1
                fi
                # A repository can legitimately provide Release instead of InRelease.
                if [[ "$uri" = */InRelease ]] && grep -Eq '404([[:space:]]|$)' "$probe_log"; then
                    fallback="${uri%InRelease}Release"
                    debug "repository host=$repository checking Release fallback"
                    if bounded_index_command "$deadline" /usr/lib/apt/apt-helper "${options[@]}" download-file "$fallback" "$probe_file" >"$probe_log" 2>&1; then
                        :
                    else
                        rc=$?
                        cat "$probe_log"
                        if [[ "$rc" = 124 || "$rc" = 137 ]]; then index_error timeout "$repository"
                        elif grep -Eq '404([[:space:]]|$)' "$probe_log"; then
                            index_error missing-release "${fallback%%://*}://$repository/${fallback#*://*/}"
                        else index_error repository-unavailable "$repository"; fi
                        return 1
                    fi
                else
                    cat "$probe_log"
                    if [[ "$uri" = */Release ]] && grep -Eq '404([[:space:]]|$)' "$probe_log"; then
                        index_error missing-release "${uri%%://*}://$repository/${uri#*://*/}"
                    else index_error repository-unavailable "$repository"; fi
                    return 1
                fi
            fi
            if [[ ! -s "$probe_file" ]]; then
                index_error repository-unavailable "$repository"
                return 1
            fi
            debug "repository available number=$number host=$repository"
        done
    else
        # ALT's APT-RPM has no apt-helper acquire API. Its bounded update below
        # checks repository access and retains the legacy incomplete-metadata guard.
        debug 'APT-RPM checks repository availability during the index refresh'
    fi
    index_stage indexes
    echo 'Refreshing package indexes. Repository checks and refresh share a 60-second limit.'
    if bounded_index_command "$deadline" apt-get "${options[@]}" update >"$index_log" 2>&1; then
        :
    else
        rc=$?
        cat "$index_log"
        if [[ "$rc" = 124 || "$rc" = 137 ]]; then index_error timeout
        else index_error refresh-failed; fi
        return 1
    fi
    cat "$index_log"
    # Strict APT status includes final errors on dpkg systems. A PDiff can fail
    # and recover through a complete index; do not reject a successful recovery.
    if [[ "$backend" != dpkg ]] && grep -Eq '^(Err:|Err |E:|W: Failed to fetch|W: Some index files failed)' "$index_log"; then
        index_error refresh-failed
        return 1
    fi
    index_stage ready
}

download_packages() {
    local download_log="$job/package-download.log" rc code repository="" uri authority
    rm -f -- "$job/package-download-error-code" "$job/package-download-error-detail"
    echo 'Checking package downloads before installation (300-second limit).'
    if timeout --kill-after=5s 300s apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=10 \
        -o Acquire::https::Timeout=10 --download-only "${apt_args[@]}" "${packages[@]}" >"$download_log" 2>&1; then
        cat "$download_log"
        return 0
    else
        rc=$?
    fi
    cat "$download_log"
    code=download-failed
    if [[ "$rc" = 124 || "$rc" = 137 ]]; then code=download-timeout
    elif grep -Eq '404[[:space:]]+Not Found' "$download_log"; then code=missing-package; fi
    uri=$(awk '$1=="E:" && $2=="Failed" && $3=="to" && $4=="fetch" {print $5; exit}' "$download_log")
    if [[ "$uri" = http://* || "$uri" = https://* ]]; then
        authority="${uri#*://}"; repository="${authority%%/*}"; repository="${repository##*@}"
    fi
    printf '%s\n' "$code" >"$job/package-download-error-code.next"
    printf '%s\n' "$repository" >"$job/package-download-error-detail.next"
    chmod 644 "$job/package-download-error-code.next" "$job/package-download-error-detail.next"
    mv -f -- "$job/package-download-error-code.next" "$job/package-download-error-code"
    mv -f -- "$job/package-download-error-detail.next" "$job/package-download-error-detail"
    echo "Package download failed: $code. Installation was not started."
    return "$rc"
}

candidate() {
    local package="$1" policy rc
    # Read apt-cache to completion before parsing. An early awk exit can close
    # its pipe and become a false package error under set -o pipefail.
    if policy=$(apt-cache policy "$package" 2>&1); then
        printf '%s\n' "$policy" |
            awk '$1=="Candidate:" && !seen {value=$2;seen=1} END {if(seen)print value}'
    else
        rc=$?
        printf 'Package candidate lookup failed: %s (apt-cache exit %s)\n' "$package" "$rc" >&2
        printf '%s\n' "$policy" >&2
        return "$rc"
    fi
}
available_packages() {
    local package version
    for package in "$@"; do
        version=$(candidate "$package")
        [[ -n "$version" && "$version" != '(none)' ]] || return 1
    done
}
desktop_row() {
    local name=$1 command=$2 reason=missing-packages version='' available=no present=no
    shift 2
    local -a wanted=("$@")
    command -v "$command" >/dev/null 2>&1 && present=yes
    if available_packages "${wanted[@]}"; then available=yes; reason=ready; version=$(candidate "${wanted[0]}"); fi
    if [[ "$name" = existing ]]; then
        present=no
        if compgen -G '/usr/share/xsessions/*.desktop' >/dev/null; then present=yes
        else available=no; reason=no-x11-session; fi
    elif [[ "$name" = plasma && "$backend" = dpkg && "$available" = yes ]]; then
        local workspace major minor
        workspace=$(candidate plasma-workspace); workspace="${workspace#*:}"
        major="${workspace%%.*}"; minor="${workspace#*.}"; minor="${minor%%.*}"
        if [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] && (( major > 6 || (major == 6 && minor >= 8) )); then
            available=no; reason=wayland-only
        elif [[ "$major" = 6 && "$minor" =~ ^[0-9]+$ ]] && (( minor >= 4 )); then
            if available_packages plasma-workspace-x11; then wanted+=(plasma-workspace-x11)
            elif ! command -v startplasma-x11 >/dev/null 2>&1; then available=no; reason=missing-x11-session; fi
        fi
    fi
    printf '%s|%s|%s|%s|%s|%s\n' "$name" "$available" "$present" "$version" "${wanted[*]}" "$reason" >>"$job/desktop-options"
}
desktop_catalog() {
    : >"$job/desktop-options"
    local -a common
    if [[ "$backend" = dpkg ]]; then common=(xrdp xorgxrdp xserver-xorg-core xauth dbus-x11)
    else common=(xrdp xorg-server dbus); fi
    desktop_row existing true "${common[@]}"
    desktop_row xfce startxfce4 xfce4 python3 xfce4-terminal mousepad xdg-utils "${common[@]}"
    if [[ "$backend" = dpkg ]]; then
        desktop_row mate mate-session mate-desktop-environment-core "${common[@]}"
        desktop_row plasma startplasma-x11 plasma-desktop plasma-workspace kwin-x11 "${common[@]}"
    else
        desktop_row mate mate-session mate-default "${common[@]}"
        desktop_row plasma startplasma-x11 kde5-mini plasma5-workspace "${common[@]}"
    fi
    chmod 644 "$job/desktop-options"
}
prepare_desktop() {
    refresh_package_indexes
    desktop_catalog
    if [[ ! -f "$job/desktop-choice" ]]; then
        printf 'rdp-catalog\n' >"$job/mode"; chmod 644 "$job/mode"
        state desktop-choice
        exit 0
    fi
    local choice row available packages_text
    choice=$(cat "$job/desktop-choice")
    case "$choice" in existing|xfce|mate|plasma) ;; *) echo 'Invalid desktop selection.'; false ;; esac
    row=$(awk -F'|' -v id="$choice" '$1==id {print;exit}' "$job/desktop-options")
    IFS='|' read -r _ available _ _ packages_text _ <<<"$row"
    [[ "$available" = yes && -n "$packages_text" ]] || { echo 'The selected X11 desktop is unavailable in these repositories.'; false; }
    printf '%s\n' $packages_text >"$job/packages"
    printf 'Desktop: %s (X11). Package compatibility only; graphical sign-in has not been tested.\n' "$choice" >>"$job/plan.txt"
    printf 'Existing local desktop, display manager, boot target and per-user session overrides are preserved.\n' >>"$job/plan.txt"
    if [[ "$choice" = xfce ]]; then
        printf 'Xfce uses a private per-display xrdp profile. Local display layouts and session caches are not imported; stale MATE autostart entries are filtered only for this RDP profile.\n' >>"$job/plan.txt"
        printf 'Xfce includes a terminal, a text editor and desktop URI helpers. A web browser is not selected automatically.\n' >>"$job/plan.txt"
    fi
    printf 'SSH keys do not authenticate RDP. Use an existing system account and its password for xrdp.\n' >>"$job/plan.txt"
}
restore_rdp_config() {
    local file
    for file in xrdp.ini sesman.ini fsrdp-startwm.sh; do
        if [[ -f "$job/$file.backup" && ! -L "/etc/xrdp/$file" ]]; then
            cp -p -- "$job/$file.backup" "/etc/xrdp/$file" || return 1
        fi
    done
    if [[ -f "$job/new-desktop-wrapper" && ! -L /etc/xrdp/fsrdp-startwm.sh ]]; then
        rm -f -- /etc/xrdp/fsrdp-startwm.sh
    fi
}
configure_desktop() {
    [[ -f "$job/desktop-choice" ]] || return 0
    local choice command desktop config=/etc/xrdp/sesman.ini wrapper=/etc/xrdp/fsrdp-startwm.sh
    choice=$(cat "$job/desktop-choice")
    case "$choice" in
        existing) return 0 ;;
        xfce) command=$(command -v xfce4-session); desktop=XFCE ;;
        mate) command=$(command -v mate-session); desktop=MATE ;;
        plasma) command=$(command -v startplasma-x11); desktop=KDE ;;
        *) echo 'Invalid desktop choice.'; return 1 ;;
    esac
    [[ -x "$command" ]] && command -v dbus-run-session >/dev/null
    compgen -G '/usr/share/xsessions/*.desktop' >/dev/null
    [[ -f "$config" && ! -L "$config" && ! -L /etc/xrdp && ! -L "$wrapper" ]]
    cp -p -- "$config" "$job/sesman.ini.backup"
    if [[ -e "$wrapper" ]]; then
        [[ -f "$wrapper" ]]; cp -p -- "$wrapper" "$job/fsrdp-startwm.sh.backup"
    else : >"$job/new-desktop-wrapper"; fi
    if [[ "$choice" = xfce ]]; then
        local python
        python=$(command -v python3)
        [[ -x "$python" ]] || { echo 'Python 3 is required for the private Xfce xrdp profile.'; return 1; }
        printf '#!/bin/sh\nunset DBUS_SESSION_BUS_ADDRESS SESSION_MANAGER\nexport XDG_SESSION_TYPE=x11\nexport XDG_CURRENT_DESKTOP=XFCE\nexec "%s" - "%s" <<\x27FSRDP_XFCE_SESSION\x27\n' "$python" "$command" >"$job/desktop-wrapper"
        cat >>"$job/desktop-wrapper" <<'FSRDP_XFCE_SOURCE'
import configparser
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zlib

def note(message):
    print("FSRDP Xfce: " + message, file=sys.stderr, flush=True)

def private_dir(path):
    if path.is_symlink():
        raise RuntimeError("Profile directory is a symbolic link: " + str(path))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_uid != os.geteuid():
        raise RuntimeError("Profile directory belongs to another account.")
    return path

def write_private(path, text):
    if path.is_symlink():
        raise RuntimeError("Profile file is a symbolic link: " + str(path))
    fd, temporary = tempfile.mkstemp(prefix=".fsrdp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8") if isinstance(text, str) else text)
            stream.flush()
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def channel(name, copy_existing=True):
    path = channels / (name + ".xml")
    if path.is_symlink():
        raise RuntimeError("Channel file is a symbolic link.")
    if not path.exists() and copy_existing:
        source = original / "xfce4" / "xfconf" / "xfce-perchannel-xml" / path.name
        if source.is_file() and not source.is_symlink():
            shutil.copyfile(source, path)
            os.chmod(path, 0o600)
    if path.exists():
        try:
            root = ET.parse(path).getroot()
            if root.tag == "channel" and root.get("name") == name:
                return path, root
        except ET.ParseError:
            note("Ignoring a malformed private channel: " + name)
    return path, ET.Element("channel", name=name, version="1.0")

def prop(root, name, kind, value):
    parent = root
    parts = name.strip("/").split("/")
    for part in parts:
        node = next((child for child in parent if child.tag == "property" and child.get("name") == part), None)
        if node is None:
            node = ET.SubElement(parent, "property", name=part, type="empty")
        parent = node
    parent.set("type", kind)
    parent.attrib.pop("value", None)
    for child in list(parent):
        parent.remove(child)
    if kind == "array":
        for item in value:
            ET.SubElement(parent, "value", type="string", value=item)
    else:
        parent.set("value", str(value).lower() if isinstance(value, bool) else str(value))

def save(path, root):
    write_private(path, '<?xml version="1.0" encoding="UTF-8"?>\n' +
                  ET.tostring(root, encoding="unicode") + "\n")

def property_node(root, name):
    node = root
    for part in name.strip("/").split("/"):
        node = next((child for child in node
                     if child.tag == "property" and child.get("name") == part), None)
        if node is None:
            break
    return node

def readable_wallpaper(value, raster_only=False):
    if not value:
        return None
    try:
        image = Path(value).expanduser()
        if not image.is_absolute() or not image.is_file():
            return None
        with image.open("rb") as stream:
            header = stream.read(32)
        raster = ((header.startswith(b"\x89PNG\r\n\x1a\n") and
                   len(header) >= 24 and header[12:16] == b"IHDR" and
                   all(struct.unpack(">II", header[16:24]))) or
                  header.startswith(b"\xff\xd8\xff") or
                  header.startswith((b"GIF87a", b"GIF89a")) or
                  header.startswith(b"BM") or
                  header.startswith((b"II\x2a\x00", b"MM\x00\x2a")))
        # Keep readable personal SVG/XPM choices; automatic selection uses raster images.
        personal = bool(header) and image.suffix.lower() in {".svg", ".svgz", ".xpm"}
        return str(image) if raster or (personal and not raster_only) else None
    except (OSError, ValueError, RuntimeError):
        return None

def system_wallpaper():
    directories = [Path("/usr/share/xfce4/backdrops"),
                   Path("/usr/share/backgrounds/xfce"),
                   Path("/usr/share/backgrounds/xfce4"),
                   Path("/usr/share/backgrounds")]
    visited = set()
    for root in directories:
        # Look only in these standard locations and one level below them.
        # A broken/missing wallpaper must not cause an unbounded filesystem scan.
        pending = [(root, 0)]
        while pending:
            directory, depth = pending.pop(0)
            if str(directory) in visited or directory.is_symlink():
                continue
            visited.add(str(directory))
            files = []
            subdirectories = []
            try:
                with os.scandir(directory) as entries:
                    for index, entry in enumerate(entries):
                        if index >= 512:
                            break
                        if entry.is_file():
                            files.append(Path(entry.path))
                        elif depth == 0 and entry.is_dir(follow_symlinks=False) and len(subdirectories) < 32:
                            subdirectories.append(Path(entry.path))
            except OSError:
                continue
            for image in sorted(files, key=lambda item: item.name.lower()):
                if image.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff"}:
                    selected = readable_wallpaper(str(image), raster_only=True)
                    if selected:
                        return selected
            pending.extend((directory, depth + 1) for directory in
                           sorted(subdirectories, key=lambda item: item.name.lower()))
    return None

def standard_wallpaper():
    assets = private_dir(base / "assets")
    image = assets / "fsrdp-standard-v1.png"
    if image.is_symlink():
        raise RuntimeError("The managed wallpaper is a symbolic link.")
    existing = readable_wallpaper(str(image), raster_only=True)
    if existing:
        return existing
    # A small, dependency-free PNG in FSRDP's blue/teal palette.
    # Generation is lazy and happens once, not on every session launch.
    width, height = 960, 540
    raw = bytearray()
    for y in range(height):
        row = bytearray([0])
        progress = y / (height - 1)
        background = tuple(round(top + (bottom - top) * progress)
                           for top, bottom in zip((21, 83, 111), (14, 52, 74)))
        edge = width * 0.70 - y * 0.38
        for x in range(width):
            blend = max(0.0, min(0.42, (x - edge) / width))
            color = tuple(round(component + (accent - component) * blend)
                          for component, accent in zip(background, (25, 127, 148)))
            stripe = x - (width * 0.94 - y * 0.38)
            if 0 <= stripe < width * 0.024:
                color = tuple(round(component * 0.72 + accent * 0.28)
                              for component, accent in zip(color, (18, 145, 102)))
            row.extend(color)
        raw.extend(row)
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xffffffff)
    png = (b"\x89PNG\r\n\x1a\n" +
           chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
           chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b""))
    write_private(image, png)
    return str(image)

def executable_exists(command):
    if "/" in command:
        return Path(command).is_absolute() and os.access(command, os.X_OK) and Path(command).is_file()
    return shutil.which(command) is not None

def prepare_autostart():
    entries = {}
    directories = [original / "autostart"] + [
        Path(directory) / "autostart" for directory in
        os.environ.get("XDG_CONFIG_DIRS", "/etc/xdg").split(":") if directory]
    conflicts = {"mate-session", "mate-settings-daemon", "mate-panel", "marco",
                 "caja", "compiz", "picom", "compton", "xcompmgr"}
    for directory in directories:
        if directory.is_dir():
            for source in sorted(directory.glob("*.desktop")):
                entries.setdefault(source.name, source)
    for name, source in entries.items():
        if not source.is_file():
            continue
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
        try:
            parser.read(source, encoding="utf-8")
            entry = parser["Desktop Entry"]
            if entry.get("Hidden", "").lower() == "true":
                continue
            only = entry.get("OnlyShowIn", "")
            excluded = entry.get("NotShowIn", "")
            if (only and "XFCE" not in only.split(";")) or "XFCE" in excluded.split(";"):
                continue
            words = shlex.split(entry.get("Exec", ""))
            check = entry.get("TryExec", "").strip() or (words[0] if words else "")
            incompatible = bool(words) and Path(words[0]).name in conflicts
            missing = bool(check) and not executable_exists(check)
        except (OSError, UnicodeError, configparser.Error, ValueError, KeyError):
            note("Autostart entry could not be classified; left unchanged: " + name)
            continue
        destination = autostart / name
        if incompatible or missing:
            if destination.exists() and not destination.read_text(encoding="utf-8").startswith("# Managed by FSRDP Xfce profile\n"):
                note("Personal RDP autostart override preserved: " + name)
                continue
            write_private(destination, "# Managed by FSRDP Xfce profile\n[Desktop Entry]\n"
                          "Type=Application\nName=FSRDP session filter\nHidden=true\n")
            note("Disabled only in this RDP profile: " + name +
                 (" (conflicting desktop component)" if incompatible else " (executable missing)"))
        elif not destination.exists():
            # Preserve unrelated user startup applications, including a working PolicyKit agent.
            if source.parent == original / "autostart":
                shutil.copyfile(source, destination)
                os.chmod(destination, 0o600)

try:
    display = os.environ.get("DISPLAY", "")
    if not display:
        raise RuntimeError("The xrdp X11 display is not available.")
    original = Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config"))
    if not original.is_absolute():
        raise RuntimeError("XDG_CONFIG_HOME must be an absolute path.")
    private_dir(original)
    base = original / "fsrdp-xrdp-xfce"
    existed = base.exists()
    private_dir(base)
    marker = base / ".fsrdp-managed"
    tag = "FSRDP private Xfce xrdp profile v1\n"
    if marker.is_symlink() or (existed and (not marker.is_file() or marker.read_text(encoding="utf-8") != tag)):
        raise RuntimeError("An unrelated directory occupies the private RDP profile.")
    if not existed:
        write_private(marker, tag)
    token = hashlib.sha256(display.encode("utf-8")).hexdigest()[:12]
    profile = private_dir(base / ("display-" + token))
    cache = private_dir(base / ("cache-" + token))
    xfce = private_dir(profile / "xfce4")
    channels = private_dir(xfce / "xfconf" / "xfce-perchannel-xml")
    autostart = private_dir(profile / "autostart")
    # Existing applications retain their ordinary config; only the desktop profile is separate.
    for source in original.iterdir():
        if source.name in {"xfce4", "autostart", "fsrdp-xrdp-xfce"}:
            continue
        destination = profile / source.name
        if not destination.exists() and not destination.is_symlink():
            destination.symlink_to(source)
    source_panel = original / "xfce4" / "panel"
    if source_panel.is_dir() and not source_panel.is_symlink() and not (xfce / "panel").exists():
        shutil.copytree(source_panel, xfce / "panel", symlinks=True)
    for name in ("xsettings", "xfce4-panel", "xfce4-keyboard-shortcuts", "keyboards", "pointers"):
        path, tree = channel(name)
        save(path, tree)

    # A fresh displays channel has no Default/output geometry to replay.
    # AutoEnableProfiles alone is insufficient: Xfce otherwise reapplies Default.
    path, tree = channel("displays", copy_existing=False)
    tree = ET.Element("channel", name="displays", version="1.0")
    prop(tree, "/AutoEnableProfiles", "int", 0)
    prop(tree, "/Notify", "int", 0)
    save(path, tree)
    note("Display geometry is owned by xrdp; saved local monitor layouts are not applied.")

    path, tree = channel("xfwm4")
    prop(tree, "/general/use_compositing", "bool", False)
    prop(tree, "/general/vblank_mode", "string", "off")
    save(path, tree)

    path, tree = channel("xfce4-session", copy_existing=False)
    tree = ET.Element("channel", name="xfce4-session", version="1.0")
    prop(tree, "/general/SessionName", "string", "FSRDP")
    prop(tree, "/general/FailsafeSessionName", "string", "FSRDP")
    prop(tree, "/general/SaveOnExit", "bool", False)
    prop(tree, "/sessions/FSRDP/IsFailsafe", "bool", True)
    clients = [(["xfwm4"], 15), (["xfsettingsd"], 20), (["xfce4-panel"], 25),
               (["Thunar", "--daemon"], 30), (["xfdesktop"], 35)]
    prop(tree, "/sessions/FSRDP/Count", "int", len(clients))
    for index, (command, priority) in enumerate(clients):
        prefix = "/sessions/FSRDP/Client" + str(index)
        prop(tree, prefix + "_Command", "array", command)
        prop(tree, prefix + "_Priority", "int", priority)
        prop(tree, prefix + "_PerScreen", "bool", False)
    save(path, tree)

    path, tree = channel("xfce4-desktop")
    monitors = ["rdp0"]
    xrandr = shutil.which("xrandr")
    if xrandr:
        try:
            result = subprocess.run([xrandr, "--query"], capture_output=True, text=True, timeout=5)
            detected = re.findall(r"^([A-Za-z0-9_.-]+) connected\b", result.stdout, re.MULTILINE)
            if detected:
                monitors = detected
        except (OSError, subprocess.TimeoutExpired):
            note("Monitor-name probe unavailable; using the xrdp default.")
    configured_wallpaper = next((image for node in tree.iter("property")
                                 if node.get("name") in {"last-image", "image-path"}
                                 for image in [readable_wallpaper(node.get("value", ""))]
                                 if image), None)
    fallback_wallpaper = None
    fallback_kind = None
    reported = set()
    for monitor in monitors:
        for workspace in range(4):
            prefix = "/backdrop/screen0/monitor" + monitor + "/workspace" + str(workspace)
            node = property_node(tree, prefix + "/last-image")
            image = readable_wallpaper(node.get("value", "") if node is not None else "")
            replacement = image is None
            kind = "existing personal wallpaper"
            if replacement:
                if fallback_wallpaper is None:
                    fallback_wallpaper = configured_wallpaper
                    fallback_kind = "existing personal wallpaper"
                    if fallback_wallpaper is None:
                        fallback_wallpaper = system_wallpaper()
                        fallback_kind = "available system wallpaper"
                    if fallback_wallpaper is None:
                        fallback_wallpaper = standard_wallpaper()
                        fallback_kind = "standard FSRDP background"
                image, kind = fallback_wallpaper, fallback_kind
                prop(tree, prefix + "/last-image", "string", image)
                # Do not let an old cycle switch back to the missing image.
                prop(tree, prefix + "/cycle-enable", "bool", False)
            style = property_node(tree, prefix + "/image-style")
            if replacement or style is None or style.get("value", "") not in {"1", "2", "3", "4", "5", "6"}:
                # Xfdesktop's zoomed image style fills the backdrop without borders.
                prop(tree, prefix + "/image-style", "int", 5)
            if image not in reported:
                note("Wallpaper selected (" + kind + "): " + image)
                reported.add(image)
    save(path, tree)
    prepare_autostart()

    os.environ["XDG_CONFIG_HOME"] = str(profile)
    os.environ["XDG_CACHE_HOME"] = str(cache)
    os.environ["XDG_CURRENT_DESKTOP"] = "XFCE"
    os.environ["XDG_SESSION_DESKTOP"] = "xfce"
    os.environ["DESKTOP_SESSION"] = "xfce"
    os.environ["GDK_BACKEND"] = "x11"
    note("Prepared a private Xfce profile for " + display + "; local desktop configuration was not edited.")
    # Start the private bus only after preparing its activation environment.
    # xfconfd and other D-Bus-activated helpers must inherit this same profile.
    os.execvp("dbus-run-session", ["dbus-run-session", "--", sys.argv[1]])
except Exception as error:
    note("Session preparation failed: " + str(error))
    sys.exit(1)
FSRDP_XFCE_SESSION
FSRDP_XFCE_SOURCE
    else
    printf '#!/bin/sh\nunset DBUS_SESSION_BUS_ADDRESS SESSION_MANAGER\nexport XDG_SESSION_TYPE=x11\nexport XDG_CURRENT_DESKTOP=%s\nexec dbus-run-session -- "%s"\n' "$desktop" "$command" >"$job/desktop-wrapper"
    fi
    install -o root -g root -m 755 "$job/desktop-wrapper" "$wrapper"
    awk -v wrapper="$wrapper" '
    /^\[Globals\]/{section=1; print; print "DefaultWindowManager=" wrapper; seen=1; next}
    /^\[/{section=0}
    section && /^[ \t]*DefaultWindowManager[ \t]*=/{next}
    {print}
    END{if(!seen)exit 1}' "$config" >"$job/sesman.ini"
    cat "$job/sesman.ini" >"$config"
    echo "xrdp default X11 desktop: $choice. Existing per-user window-manager overrides remain unchanged."
}

policy() {
    "$sshd" -t -f "$cfg"
    "$sshd" -T -f "$cfg" | awk '
    $1=="challengeresponseauthentication" {$1="kbdinteractiveauthentication"}
    $1 ~ /^(port|listenaddress|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitrootlogin|authenticationmethods|authorizedkeysfile|authorizedkeyscommand|allowusers|denyusers|allowgroups|denygroups|usepam)$/ {print}' | sort
}
detect_ssh() {
    sshd=$(command -v sshd || true)
    [[ -n "$sshd" ]] || sshd=/usr/sbin/sshd
    [[ -x "$sshd" ]]
    cfg="$cfgdir/sshd_config"
    debug "sshd=$sshd configuration=$cfg"
    [[ -f "$cfg" && ! -L "$cfgdir" ]]
    units=()
    for unit in ssh.socket sshd.socket ssh.service sshd.service; do
        [[ "$(systemctl show -p LoadState --value "$unit" 2>/dev/null)" = loaded ]] || continue
        canonical=$(systemctl show -p Id --value "$unit")
        [[ " ${units[*]} " = *" $canonical "* ]] || units+=("$canonical")
    done
    (( ${#units[@]} > 0 ))
    for unit in "${units[@]}"; do
        [[ "$unit" = *.service ]] || continue
        pid=$(systemctl show -p MainPID --value "$unit")
        [[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
        executable=$(readlink -f "/proc/$pid/exe")
        [[ "$executable" = "$(readlink -f "$sshd")" ]] || { echo 'Non-packaged SSH daemon.'; return 1; }
        args=$(tr '\0' '\n' <"/proc/$pid/cmdline")
        if printf '%s\n' "$args" | grep -Eq '^-o'; then echo 'Custom sshd -o arguments require manual maintenance.'; return 1; fi
        explicit=$(printf '%s\n' "$args" | awk '$0=="-f"{getline;print;exit} /^-f./{print substr($0,3);exit}')
        [[ -z "$explicit" || "$explicit" = "$cfg" ]] || { echo 'Custom SSH configuration path.'; return 1; }
    done
}
restore_ssh() {
    [[ -f "$job/ssh-config.tar" ]] || return 1
    [[ ! -L "$cfgdir" ]] || return 1
    if [[ -d "$cfgdir" ]]; then
        chmod 700 "$cfgdir"
        mv -- "$cfgdir" "$job/package-config-$(date +%s)-$RANDOM" || return 1
    fi
    tar --acls --xattrs -xpf "$job/ssh-config.tar" -C /etc || return 1
    while read -r unit; do systemctl unmask --runtime "$unit" || return 1; done <"$job/masks"
    : >"$job/masks"
    systemctl daemon-reload || return 1
    while read -r unit enabled; do
        case "$enabled" in
            enabled) systemctl enable "$unit" || return 1 ;;
            disabled) systemctl disable "$unit" || return 1 ;;
        esac
    done <"$job/unit-states"
    "$sshd" -t -f "$cfg" || return 1
    while read -r unit; do systemctl start "$unit" || return 1; done <"$job/active-units"
}
packages=()
if [[ "$phase" = prepare ]]; then
    : >"$job/plan.txt"; chmod 644 "$job/plan.txt"
    printf 'OS: %s\n\n' "$identity" >>"$job/plan.txt"
    if [[ "$operation" = ssh ]]; then
        installed openssh-server || { echo 'OpenSSH Server is not installed.'; false; }
        ssh_packages >"$job/installed-packages"
        echo 'Refreshing package indexes.'
        debug 'package-index refresh started'
        refresh_package_indexes
        debug 'package-index refresh finished'
        : >"$job/packages"
        while read -r package; do
            information=$(apt-cache policy "$package")
            current=$(printf '%s\n' "$information" | awk '$1=="Installed:"{print $2;exit}')
            candidate=$(printf '%s\n' "$information" | awk '$1=="Candidate:"{print $2;exit}')
            [[ -n "$current" && "$current" != '(none)' && -n "$candidate" && "$candidate" != '(none)' ]] || { echo "Cannot compare installed and repository versions for $package."; false; }
            [[ "$candidate" =~ ^[A-Za-z0-9.+:~_@-]+$ ]]
            printf '%s: installed=%s; repository=%s\n' "$package" "$current" "$candidate" | tee -a "$job/plan.txt"
            debug "package=$package installed=$current candidate=$candidate"
            version="$candidate"
            if [[ "$backend" = rpm ]]; then
                version="${version%@*}"
                if [[ "$version" =~ ^([0-9]+:)?([^:]+)(:.*)?$ ]]; then version="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"; else false; fi
            else
                dpkg --compare-versions "$candidate" ge "$current" || { echo 'Downgrade rejected.'; false; }
            fi
            printf '%s=%s\n' "$package" "$version" >>"$job/packages"
        done <"$job/installed-packages"
        mode=ssh
    else
        current_rdp=$(rdp_state)
        debug "RDP state=$current_rdp"
        printf '%s\n' "$current_rdp" >"$job/rdp-before"
        case "$current_rdp" in
            'gnome|yes')
                mode=rdp-disable
                echo 'GNOME Remote Login is active. Its technical credentials are preserved when the service is disabled.' >>"$job/plan.txt" ;;
            *'|yes') mode=rdp-disable ;;
            'none|no'|'xrdp|no')
                if [[ "$current_rdp" = 'xrdp|no' ]] && compgen -G '/usr/share/xsessions/*.desktop' >/dev/null; then
                    mode=rdp-enable
                else
                    if [[ "$execution" = inline ]]; then state needs-install-plan; exit 0; fi
                    mode=rdp-install
                    prepare_desktop
                fi ;;
            *) mode=rdp-enable ;;
        esac
        printf 'RDP backend/state: %s\nAction: %s\n' "$current_rdp" "$mode" >>"$job/plan.txt"
        printf 'Target: localhost:%s. No users, passwords or firewall rules are changed.\n' "$port" >>"$job/plan.txt"
    fi
    printf '%s\n' "$mode" >"$job/mode"
    chmod 644 "$job/mode"
    if [[ -f "$job/packages" ]]; then
        mapfile -t packages <"$job/packages"
        safe_plan "$job/solver"
        selection "$job/solver" >"$job/selection"
        cat "$job/solver" >>"$job/plan.txt"
        if [[ "$operation" = ssh && ! -s "$job/selection" ]]; then
            echo 'No OpenSSH package updates are available from the configured repositories.' | tee -a "$job/plan.txt"
            state nochange
            exit 0
        fi
    fi
    if [[ "$operation" = ssh ]]; then
        detect_ssh
        policy >"$job/policy-before"
    fi
    state prepared
    exit 0
fi
mode=$(cat "$job/mode")
debug "applying mode=$mode"
if [[ "$execution" = inline && "$mode" != rdp-enable && "$mode" != rdp-disable ]]; then
    echo 'Package operations must run independently of the SSH session.'
    false
fi
if [[ -f "$job/packages" ]]; then
    mapfile -t packages <"$job/packages"
    safe_plan "$job/solver-now"
    selection "$job/solver-now" >"$job/selection-now"
    cmp -s "$job/selection" "$job/selection-now" || { echo 'Package plan changed. Check updates again.'; false; }
    download_packages
    safe_plan "$job/solver-downloaded"
    selection "$job/solver-downloaded" >"$job/selection-downloaded"
    cmp -s "$job/selection" "$job/selection-downloaded" || { echo 'Package plan changed during download. Check updates again.'; false; }
fi
if [[ "$operation" = ssh ]]; then
    detect_ssh
    ssh_packages >"$job/installed-now"
    cmp -s "$job/installed-packages" "$job/installed-now"
    policy >"$job/policy-now"
    cmp -s "$job/policy-before" "$job/policy-now" || { echo 'SSH policy changed after confirmation.'; false; }
    tar --acls --xattrs -cpf "$job/ssh-config.tar" -C /etc "$(basename "$cfgdir")"
    : >"$job/active-units"; : >"$job/masks"; : >"$job/unit-states"
    for unit in "${units[@]}"; do
        printf '%s %s\n' "$unit" "$(systemctl is-enabled "$unit" 2>/dev/null || true)" >>"$job/unit-states"
        if systemctl is-active --quiet "$unit"; then printf '%s\n' "$unit" >>"$job/active-units"; fi
    done
    : >"$job/changed"
    for unit in "${units[@]}"; do
        printf '%s\n' "$unit" >>"$job/masks"
        systemctl mask --runtime "$unit"
    done
    systemctl stop "${units[@]}"
    apt-get "${apt_args[@]}" "${packages[@]}"
    restore_ssh
    policy >"$job/policy-after"
    cmp -s "$job/policy-before" "$job/policy-after" || { echo 'Updated OpenSSH changed effective access policy.'; false; }
    while read -r unit; do systemctl is-active --quiet "$unit"; done <"$job/active-units"
    echo 'OpenSSH packages updated; configuration restored and validated.'
else
    [[ "$(rdp_state)" = "$(cat "$job/rdp-before")" ]] || { echo 'RDP state changed after confirmation.'; false; }
    before=$(cat "$job/rdp-before")
    if [[ "$before" = gnome* ]]; then
        command -v grdctl >/dev/null
        if [[ "$mode" = rdp-disable ]]; then
            grdctl --system rdp disable
            systemctl disable --now gnome-remote-desktop.service
            echo 'GNOME Remote Login disabled. Run RDP management again to restore the same backend and credentials.'
        else
            grdctl --system rdp enable
            systemctl enable gnome-remote-desktop.service
            systemctl restart gnome-remote-desktop.service
            systemctl is-active --quiet gnome-remote-desktop.service
        fi
    elif [[ "$mode" = rdp-disable ]]; then
        systemctl disable --now xrdp.service
        if [[ "$(systemctl show -p LoadState --value xrdp-sesman.service)" = loaded ]]; then systemctl stop xrdp-sesman.service; fi
    else
        if [[ "$mode" = rdp-install ]]; then
            [[ ! -e "$job/packages-before" && ! -e "$job/package-install-complete" ]]
            installed_snapshot "$job/packages-before"
            : >"$job/rdp-masks"
            for unit in xrdp.service xrdp-sesman.service; do
                [[ "$(systemctl show -p LoadState --value "$unit")" != masked ]]
                printf '%s\n' "$unit" >>"$job/rdp-masks"
                systemctl mask --runtime "$unit"
            done
            apt-get "${apt_args[@]}" "${packages[@]}"
            installed_snapshot "$job/packages-after"
            printf 'yes\n' >"$job/package-install-complete"
            debug 'Package ownership snapshots saved for optional component removal.'
        fi
        config=/etc/xrdp/xrdp.ini
        [[ -f "$config" && ! -L "$config" ]]
        cp -p -- "$config" "$job/xrdp.ini.backup"
        awk -v port="$port" '
        /^\[Globals\]/{section=1; print; print "port=tcp://127.0.0.1:" port; seen=1; next}
        /^\[/{section=0}
        section && /^[ \t]*port[ \t]*=/{next}
        {print}
        END{if(!seen)exit 1}' "$config" >"$job/xrdp.ini"
        cat "$job/xrdp.ini" >"$config"
        configure_desktop
        if id xrdp >/dev/null 2>&1 && getent group ssl-cert >/dev/null; then usermod -aG ssl-cert xrdp; fi
        if [[ -f "$job/rdp-masks" ]]; then
            while read -r unit; do systemctl unmask --runtime "$unit"; done <"$job/rdp-masks"
            rm -f -- "$job/rdp-masks"
        fi
        systemctl daemon-reload
        systemctl enable xrdp.service
        if [[ "$(systemctl show -p LoadState --value xrdp-sesman.service)" = loaded ]]; then
            echo 'Starting the xrdp session manager before the RDP listener.'
            systemctl restart xrdp-sesman.service
            systemctl is-active --quiet xrdp-sesman.service
        fi
        systemctl restart xrdp.service
        systemctl is-active --quiet xrdp.service
        echo "xrdp configured for SSH tunnel: 127.0.0.1:$port"
    fi
    echo 'RDP operation finished. A separate protocol check is performed by the client.'
    rdp_debug_snapshot
fi
state complete
