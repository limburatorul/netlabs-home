#!/bin/sh
# Net Labs Home's installer, the one command on the site:
#
#   curl -fsSL https://protagonistlabs.app/netlabs-home/install.sh | sudo sh
#
# It adds Net Labs Home's signed package repository to this system's package manager (apt on Debian, Ubuntu and Mint;
# dnf on Fedora; pacman on Arch and CachyOS), installs the package, and starts the service. Updates then come with the
# system's own updates (apt upgrade, dnf upgrade, pacman -Syu). It changes nothing else: not the system's own DNS, not
# the firewall; it says what to open if a firewall is on.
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

# Where to open it, and the setup code from the service's log (only someone with root can read it, as here).
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
CODE=""
STATE=""
i=0
while [ $i -lt 120 ] && [ -z "$CODE" ]; do   # up to a minute: the very first start is the slowest (15 s seen)
    # Asked of the running service: set up already (an install over an earlier one), or waiting for its code.
    STATE=$(curl -fsS -m 2 "http://127.0.0.1:$PORT/api/v1/setup" 2>/dev/null || true)
    case "$STATE" in *'"needsSetup":false'*) break ;; esac
    # Only this start's log: the journal keeps the codes of earlier installs, which no longer work.
    RUN=$(systemctl show -p InvocationID --value netlabs-home 2>/dev/null)
    [ -n "$RUN" ] && CODE=$(journalctl _SYSTEMD_INVOCATION_ID="$RUN" --no-pager -o cat 2>/dev/null | sed -n 's/.*setup code \([A-Z0-9-]*\)\..*/\1/p' | tail -n 1)
    [ -n "$CODE" ] || { sleep 0.5; i=$((i + 1)); }
done

say ""
say "Net Labs Home is running."
say "  Open:        http://${IP:-<the address of this server>}:$PORT/"
case "$STATE" in
    *'"needsSetup":false'*) say "  Set up already: sign in with its password." ;;
    *) if [ -n "$CODE" ]; then say "  Setup code:  $CODE"
       else say "  Setup code:  in the log, once it has started: sudo journalctl -u netlabs-home | grep 'setup code'"; fi ;;
esac
say "  Repository:  $LIST"
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    say ""
    say "firewalld is on. To let the other devices reach it:"
    say "  sudo firewall-cmd --permanent --add-service=dns --add-port=$PORT/tcp && sudo firewall-cmd --reload"
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    say ""
    say "ufw is on. To let the other devices reach it:"
    say "  sudo ufw allow 53 && sudo ufw allow $PORT/tcp"
fi
