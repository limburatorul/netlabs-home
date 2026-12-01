#!/bin/sh
# Net Labs Home's installer, the one command on the site:
#
#   curl -fsSL https://protagonistlabs.app/netlabs-home/install.sh | sudo sh
#
# It adds Net Labs Home's signed package repository to this system's package manager (apt on Debian, Ubuntu and Mint;
# dnf on Fedora; pacman on Arch and CachyOS), installs the package, and starts the service. Updates come by themselves
# once a day on apt and dnf (netlabs-home-update.timer, only this package), and with pacman -Syu on Arch. If another DNS server (dnsmasq, bind9, Unbound...)
# holds port 53 on this server's addresses, it names it and stops it only if you say yes. systemd-resolved's stub
# (127.0.0.53 and .54) is turned off, as AdGuard Home and Pi-hole ask, and this server's own names go through Net Labs
# Home; removing the package puts both back. The firewall it doesn't touch: it says what to open if one is on.
#
# Undo: sudo apt purge netlabs-home / sudo dnf remove netlabs-home / sudo pacman -Rns netlabs-home, then delete the
# repository file it names at the end.
set -eu

REPO="${NETLABS_HOME_REPO:-https://protagonistlabs.app/netlabs-home}"
PORT=3000

say() { printf '%s\n' "$*"; }
fail() { printf 'Net Labs Home: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run it as root: curl -fsSL $REPO/install.sh | sudo sh"
command -v systemctl >/dev/null || fail "this system has no systemd; use the Docker image instead ($REPO/)"
command -v curl >/dev/null || fail "curl is needed"

case "$(uname -m)" in
    x86_64|amd64) DEB=amd64; RPM=x86_64; ARCH=x86_64 ;;
    aarch64|arm64) DEB=arm64; RPM=aarch64; ARCH=aarch64 ;;
    *) fail "$(uname -m) isn't supported: Net Labs Home runs on 64-bit x86 and ARM (Raspberry Pi 3 and newer, with a 64-bit system)" ;;
esac

[ -r /etc/os-release ] || fail "can't tell which Linux this is (no /etc/os-release)"
. /etc/os-release
FAMILY=""
for id in ${ID:-} ${ID_LIKE:-}; do
    case "$id" in
        debian|ubuntu) FAMILY=deb; break ;;
        fedora|rhel|centos) FAMILY=rpm; break ;;
        arch) FAMILY=arch; break ;;
    esac
done
[ -n "$FAMILY" ] || fail "${PRETTY_NAME:-this Linux} isn't one of the supported families (Debian/Ubuntu, Fedora, Arch); use the Docker image instead ($REPO/)"

# Port 53. Net Labs Home listens on this server's own addresses; another DNS server on them would leave the devices
# unable to reach it. systemd-resolved is dealt with after the install (below), and servers on other addresses stay
# (libvirt's on its bridge, NetworkManager's on 127.0.1.1). A system service is stopped and disabled only on your yes;
# anything else (a container publishing port 53, a program started by hand) is named, for you to stop.
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
if command -v ss >/dev/null; then
    for pid in $(ss -Hlnptu 'sport = :53' 2>/dev/null \
                 | awk -v ip="$IP" '{ a = $5; sub(/:53$/, "", a); sub(/%.*/, "", a)
                                      if (a == "0.0.0.0" || a == "*" || a == "[::]" || a == "127.0.0.1" || a == "[::1]" || a == ip) print }' \
                 | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
        name=$(cat "/proc/$pid/comm" 2>/dev/null || echo "?")
        case "$name" in netlabs-home|systemd-resolve) continue ;; esac
        unit=$(sed -n 's|.*/\([^/]*\.service\)$|\1|p' "/proc/$pid/cgroup" 2>/dev/null | head -n 1)
        case "$name" in docker-proxy|rootlessport|conmon|slirp4netns|pasta) unit="" ;; esac   # the container's, not the runtime's own
        [ -n "$unit" ] || fail "port 53 is used by $name (process $pid), which isn't a system service: a container publishing port 53, or a program started by hand. Stop it, then run this again."
        say "Port 53 is used by $name (the service $unit). Net Labs Home needs it."
        [ -r /dev/tty ] || fail "stop it first (sudo systemctl disable --now $unit), then run this again"
        printf 'Stop and disable %s? [y/N] ' "$unit"
        read -r answer < /dev/tty || answer=""
        case "$answer" in
            y|Y|yes|Yes) systemctl disable --now "$unit" >/dev/null 2>&1 || fail "couldn't stop $unit: sudo systemctl disable --now $unit"
                         say "Stopped and disabled $unit. To bring it back later: sudo systemctl enable --now $unit" ;;
            *) fail "left $unit as it is; stop it (sudo systemctl disable --now $unit), then run this again" ;;
        esac
    done
fi

say "Installing Net Labs Home on ${PRETTY_NAME:-Linux} ($ARCH)..."
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$REPO/key.asc" -o "$TMP/key.asc" || fail "couldn't download the signing key from $REPO/key.asc"

case "$FAMILY" in
deb)
    command -v gpg >/dev/null || { apt-get update -qq && apt-get install -y -qq gnupg >/dev/null; }
    install -d -m 755 /etc/apt/keyrings
    gpg --dearmor < "$TMP/key.asc" > /etc/apt/keyrings/netlabs-home.gpg
    chmod 644 /etc/apt/keyrings/netlabs-home.gpg
    LIST=/etc/apt/sources.list.d/netlabs-home.sources
    cat > "$LIST" <<EOF
Types: deb
URIs: $REPO/apt
Suites: stable
Components: main
Architectures: $DEB
Signed-By: /etc/apt/keyrings/netlabs-home.gpg
EOF
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq netlabs-home >/dev/null
    ;;
rpm)
    LIST=/etc/yum.repos.d/netlabs-home.repo
    cp "$TMP/key.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-netlabs-home
    cat > "$LIST" <<EOF
[netlabs-home]
name=Net Labs Home
baseurl=$REPO/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-netlabs-home
EOF
    dnf install -y -q netlabs-home
    ;;
arch)
    pacman-key --add "$TMP/key.asc" >/dev/null 2>&1
    FPR=$(gpg --with-colons --show-keys "$TMP/key.asc" 2>/dev/null | awk -F: '/^fpr:/ { print $10; exit }')
    [ -n "$FPR" ] || fail "couldn't read the signing key"
    pacman-key --lsign-key "$FPR" >/dev/null 2>&1
    LIST=/etc/pacman.conf
    if ! grep -q '^\[netlabs-home\]' "$LIST"; then
        printf '\n[netlabs-home]\nSigLevel = Required DatabaseRequired\nServer = %s/arch/$arch\n' "$REPO" >> "$LIST"
    fi
    pacman -Sy --noconfirm --needed netlabs-home >/dev/null
    ;;
esac

systemctl enable --now netlabs-home >/dev/null 2>&1 || fail "installed, but the service didn't start: journalctl -u netlabs-home"
# Its own update once a day (deb and rpm), offered once: turned off later, a reinstall leaves it off.
if [ "$FAMILY" != arch ] && [ ! -e /var/lib/netlabs-home-update ] && systemctl cat netlabs-home-update.timer >/dev/null 2>&1; then
    systemctl enable --now netlabs-home-update.timer >/dev/null 2>&1 && touch /var/lib/netlabs-home-update
fi

# Where to open it, and whether it waits for its password (a first install) or has one (an install over an earlier one).
STATE=""
i=0
while [ $i -lt 60 ] && [ -z "$STATE" ]; do   # up to half a minute: the very first start is the slowest (15 s seen)
    STATE=$(curl -fsS -m 2 "http://127.0.0.1:$PORT/api/v1/setup" 2>/dev/null || true)
    [ -n "$STATE" ] || { sleep 0.5; i=$((i + 1)); }
done

# systemd-resolved: its stub off, so port 53 is all Net Labs Home's, and this server asks Net Labs Home (127.0.0.1)
# alone, the resolver's own lookups too. What /etc/resolv.conf was (usually a link to resolved's stub file) is kept as
# /etc/resolv.conf.netlabs-home, and removing the package puts it back. If names stop resolving, all is put back here.
RESOLVED=/etc/systemd/resolved.conf.d/netlabs-home.conf
if [ -n "$STATE" ] && systemctl is-active --quiet systemd-resolved && [ ! -e "$RESOLVED" ]; then
    install -d /etc/systemd/resolved.conf.d
    printf '# Net Labs Home: port 53 is its own, and this server asks it. Removing netlabs-home deletes this file.\n[Resolve]\nDNS=127.0.0.1\nDomains=~.\nDNSStubListener=no\n' > "$RESOLVED"
    [ -e /etc/resolv.conf.netlabs-home ] || [ -L /etc/resolv.conf.netlabs-home ] || mv /etc/resolv.conf /etc/resolv.conf.netlabs-home
    rm -f /etc/resolv.conf
    printf '# Net Labs Home: this server asks its own filter. Removing netlabs-home puts the earlier file back.\nnameserver 127.0.0.1\n' > /etc/resolv.conf
    systemctl restart systemd-resolved
    # just installed or updated, the service opens port 53 a few seconds after its page: up to half a minute
    i=0
    until getent hosts protagonistlabs.app >/dev/null 2>&1 || [ $i -ge 30 ]; do sleep 1; i=$((i + 1)); done
    if getent hosts protagonistlabs.app >/dev/null 2>&1; then
        say "systemd-resolved's stub is off; this server's names go through Net Labs Home."
    else
        rm -f "$RESOLVED" /etc/resolv.conf; mv /etc/resolv.conf.netlabs-home /etc/resolv.conf; systemctl restart systemd-resolved
        say "Names didn't resolve through Net Labs Home: systemd-resolved is as it was. Devices can still use it."
    fi
fi

say ""
say "Net Labs Home is running."
say "  Open:        http://${IP:-<the address of this server>}:$PORT/"
case "$STATE" in
    *'"needsSetup":false'*) say "  Set up already: sign in with its password." ;;
    *) say "  Open it now and set its password: until then, anyone on your network can." ;;
esac
say "  Repository:  $LIST"
if systemctl is-enabled --quiet netlabs-home-update.timer 2>/dev/null; then
    say "  Updates:     by itself, once a day (to stop: sudo systemctl disable --now netlabs-home-update.timer)"
    say "               or now, any time: sudo netlabs-home up"
else
    say "  Updates:     with the system's own ($([ "$FAMILY" = arch ] && echo 'pacman -Syu' || echo 'apt upgrade / dnf upgrade'))"
fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    say ""
    say "firewalld is on. To let the other devices reach it:"
    say "  sudo firewall-cmd --permanent --add-service=dns --add-port=$PORT/tcp && sudo firewall-cmd --reload"
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    say ""
    say "ufw is on. To let the other devices reach it:"
    say "  sudo ufw allow 53 && sudo ufw allow $PORT/tcp"
fi
