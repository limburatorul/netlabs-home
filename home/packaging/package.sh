#!/usr/bin/env bash
# Packs the Linux builds from build.ps1 (dist/netlabs-home-<v>-linux-<x64|arm64>.tar.gz) for the three big families,
# each with its own tool, so run it where that tool is (File Labs' package.sh does the same): dpkg-deb makes the .deb
# (Debian, Ubuntu, Mint), rpmbuild the .rpm (Fedora), makepkg the Arch package (Arch, CachyOS). A family whose tool is
# missing is skipped and said so. Output: dist/.
#
# Every package installs the same tree: the build in /opt/netlabs-home, /usr/bin/netlabs-home, and the systemd unit.
# Installing a package doesn't start the service: a DNS server shouldn't appear on the network unasked. install.sh,
# the one-line installer, starts it, because there the user asked for it. Updates restart it if it runs; removing it
# stops it; the data (/var/lib/netlabs-home) goes only with apt purge.
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(grep -oP '(?<=<Version>)[^<]+' NetLabsHome.csproj)
SUMMARY="A DNS filter for every device on the home network"
URL=https://protagonistlabs.app/netlabs-home/
MAINT="Protagonist Labs <hello@protagonistlabs.app>"
DESC="Net Labs Home answers the DNS questions of every phone, PC, TV and console on
the home network and blocks ads, trackers and malware sites with AdGuard and
HaGeZi filter lists, from a page in the browser. Free, by Protagonist Labs."
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
found=0

# the tree every package installs, under $1, from tarball $2
lay_out() {
    install -d "$1/opt/netlabs-home" "$1/usr/bin" "$1/usr/lib/systemd/system"
    tar -xzf "$2" -C "$1/opt/netlabs-home"
    chmod 755 "$1/opt/netlabs-home/netlabs-home"   # a tarball made on Windows has no executable bit
    find "$1/opt/netlabs-home" -type f ! -name netlabs-home -exec chmod 644 {} +
    mv "$1/opt/netlabs-home/netlabs-home.service" "$1/usr/lib/systemd/system/netlabs-home.service"
    ln -s /opt/netlabs-home/netlabs-home "$1/usr/bin/netlabs-home"
    # Its own update, once a day (deb and rpm; on Arch a partial pacman -Sy isn't safe, so it comes with pacman -Syu):
    # only this package, only from its own signed repository, whatever the rest of the system's updates are set to.
    install -d "$1/usr/lib/netlabs-home"
    cat > "$1/usr/lib/netlabs-home/update" <<'UPDATE'
#!/bin/sh
# Net Labs Home's update, run by netlabs-home-update.timer once a day: the newest netlabs-home from its own repository,
# nothing else. Turn it off with: sudo systemctl disable --now netlabs-home-update.timer
set -eu
# Quiet for the timer; in a terminal (sudo netlabs-home up) what apt or dnf is doing is shown: on a slow disk an
# update takes minutes, and with nothing said it looks stuck.
if [ -t 1 ]; then apt_quiet=-q dnf_quiet=; else apt_quiet=-qq dnf_quiet=-q; fi
if command -v apt-get >/dev/null && [ -f /etc/apt/sources.list.d/netlabs-home.sources ]; then
    apt-get update -qq -o Dir::Etc::SourceList=/etc/apt/sources.list.d/netlabs-home.sources -o Dir::Etc::SourceParts=- -o APT::Get::List-Cleanup=0
    DEBIAN_FRONTEND=noninteractive apt-get install -y $apt_quiet --only-upgrade netlabs-home
elif command -v dnf >/dev/null && [ -f /etc/yum.repos.d/netlabs-home.repo ]; then
    dnf upgrade -y $dnf_quiet --refresh --disablerepo='*' --enablerepo=netlabs-home netlabs-home
else
    echo "Net Labs Home: no repository of its own on this system (installed by hand?); nothing to update from"
fi
UPDATE
    chmod 755 "$1/usr/lib/netlabs-home/update"
    cat > "$1/usr/lib/systemd/system/netlabs-home-update.service" <<'UNIT'
[Unit]
Description=Net Labs Home: update to its newest version
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/lib/netlabs-home/update
UNIT
    cat > "$1/usr/lib/systemd/system/netlabs-home-update.timer" <<'UNIT'
[Unit]
Description=Net Labs Home: look for a newer version once a day

[Timer]
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
}

for TAR in dist/netlabs-home-$V-linux-x64.tar.gz dist/netlabs-home-$V-linux-arm64.tar.gz; do
    [ -f "$TAR" ] || continue
    found=1
    case "$TAR" in *-x64.tar.gz) DEB=amd64; RPM=x86_64; ARCH=x86_64 ;; *) DEB=arm64; RPM=aarch64; ARCH=aarch64 ;; esac

    if command -v dpkg-deb >/dev/null; then
        R=$WORK/deb-$DEB; lay_out "$R" "$TAR"; install -d "$R/DEBIAN"
        cat > "$R/DEBIAN/control" <<EOF
Package: netlabs-home
Version: $V
Architecture: $DEB
Maintainer: $MAINT
Installed-Size: $(du -sk "$R" | cut -f1)
Depends: libc6, libgcc-s1, libstdc++6, libssl3t64 | libssl3, systemd
Section: net
Priority: optional
Homepage: $URL
Description: $SUMMARY
$(echo "$DESC" | sed 's/^/ /')
EOF
        cat > "$R/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # An update restarts the service when it is enabled, running or not: one that fell over while its files were being replaced comes back.
    if [ -n "$2" ]; then
        if systemctl is-enabled --quiet netlabs-home.service 2>/dev/null; then systemctl restart netlabs-home.service >/dev/null 2>&1 || true
        else systemctl try-restart netlabs-home.service >/dev/null 2>&1 || true; fi
    else echo "Net Labs Home is installed. Start it with: sudo systemctl enable --now netlabs-home"; fi
    # The daily update (/usr/lib/netlabs-home/update) is turned on by itself once, where Net Labs Home runs: install.sh
    # does it for a new install. Turned off afterwards, it stays off: the marker says it was offered.
    if [ ! -e /var/lib/netlabs-home-update ] && systemctl is-enabled --quiet netlabs-home.service 2>/dev/null; then
        systemctl enable --now netlabs-home-update.timer >/dev/null 2>&1 && touch /var/lib/netlabs-home-update || true
    fi
fi
EOF
        cat > "$R/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
    systemctl disable --now netlabs-home.service netlabs-home-update.timer >/dev/null 2>&1 || true
    if [ -e /etc/systemd/resolved.conf.d/netlabs-home.conf ]; then   # what install.sh changed in systemd-resolved, put back
        rm -f /etc/systemd/resolved.conf.d/netlabs-home.conf
        if [ -e /etc/resolv.conf.netlabs-home ] || [ -L /etc/resolv.conf.netlabs-home ]; then rm -f /etc/resolv.conf; mv /etc/resolv.conf.netlabs-home /etc/resolv.conf; fi
        systemctl try-restart systemd-resolved >/dev/null 2>&1 || true
    fi
fi
EOF
        cat > "$R/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then rm -rf /var/lib/private/netlabs-home /var/lib/netlabs-home /var/lib/netlabs-home-update; fi
EOF
        chmod 755 "$R/DEBIAN/postinst" "$R/DEBIAN/prerm" "$R/DEBIAN/postrm"
        dpkg-deb --root-owner-group -Zxz --build "$R" "dist/netlabs-home_${V}_$DEB.deb" >/dev/null && echo "dist/netlabs-home_${V}_$DEB.deb"
    else echo "skipped .deb ($DEB): no dpkg-deb here"; fi

    if command -v rpmbuild >/dev/null; then
        R=$WORK/rpmroot-$RPM; lay_out "$R" "$TAR"
        cat > "$WORK/netlabs-home-$RPM.spec" <<EOF
Name:           netlabs-home
Version:        $V
Release:        1
Summary:        $SUMMARY
License:        GPL-3.0-only
URL:            $URL
AutoReqProv:    no
Requires:       glibc, libstdc++, openssl-libs, systemd
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
$DESC

%install
cp -a $R/. %{buildroot}/

%post
systemctl daemon-reload >/dev/null 2>&1 || :
if [ \$1 -eq 1 ]; then echo "Net Labs Home is installed. Start it with: sudo systemctl enable --now netlabs-home"; fi
    # The daily update (/usr/lib/netlabs-home/update) is turned on by itself once, where Net Labs Home runs: install.sh
    # does it for a new install. Turned off afterwards, it stays off: the marker says it was offered.
    if [ ! -e /var/lib/netlabs-home-update ] && systemctl is-enabled --quiet netlabs-home.service 2>/dev/null; then
        systemctl enable --now netlabs-home-update.timer >/dev/null 2>&1 && touch /var/lib/netlabs-home-update || true
    fi

%preun
if [ \$1 -eq 0 ]; then
    systemctl disable --now netlabs-home.service netlabs-home-update.timer >/dev/null 2>&1 || :
    rm -f /var/lib/netlabs-home-update
    if [ -e /etc/systemd/resolved.conf.d/netlabs-home.conf ]; then   # what install.sh changed in systemd-resolved, put back
        rm -f /etc/systemd/resolved.conf.d/netlabs-home.conf
        if [ -e /etc/resolv.conf.netlabs-home ] || [ -L /etc/resolv.conf.netlabs-home ]; then rm -f /etc/resolv.conf; mv /etc/resolv.conf.netlabs-home /etc/resolv.conf; fi
        systemctl try-restart systemd-resolved >/dev/null 2>&1 || true
    fi
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
if [ \$1 -ge 1 ]; then
    if systemctl is-enabled --quiet netlabs-home.service 2>/dev/null; then systemctl restart netlabs-home.service >/dev/null 2>&1 || :
    else systemctl try-restart netlabs-home.service >/dev/null 2>&1 || :; fi
fi

%files
/opt/netlabs-home
/usr/bin/netlabs-home
/usr/lib/systemd/system/netlabs-home.service
/usr/lib/systemd/system/netlabs-home-update.service
/usr/lib/systemd/system/netlabs-home-update.timer
/usr/lib/netlabs-home
EOF
        rpmbuild -bb --quiet --target "$RPM" --define "_topdir $WORK/rpmbuild" "$WORK/netlabs-home-$RPM.spec"
        cp "$WORK"/rpmbuild/RPMS/$RPM/netlabs-home-$V-1.$RPM.rpm dist/ && echo "dist/netlabs-home-$V-1.$RPM.rpm"
    else echo "skipped .rpm ($RPM): no rpmbuild here"; fi

    if command -v makepkg >/dev/null; then
        R=$WORK/arch-$ARCH; install -d "$R"
        cp "$TAR" "$R/"
        cat > "$R/netlabs-home.install" <<'EOF'
post_install() { echo "Net Labs Home is installed. Start it with: sudo systemctl enable --now netlabs-home"; }
post_upgrade() {
    systemctl daemon-reload
    if systemctl is-enabled --quiet netlabs-home.service 2>/dev/null; then systemctl restart netlabs-home.service || true
    else systemctl try-restart netlabs-home.service || true; fi
}
pre_remove() {
    systemctl disable --now netlabs-home.service || true
    if [ -e /etc/systemd/resolved.conf.d/netlabs-home.conf ]; then   # what install.sh changed in systemd-resolved, put back
        rm -f /etc/systemd/resolved.conf.d/netlabs-home.conf
        if [ -e /etc/resolv.conf.netlabs-home ] || [ -L /etc/resolv.conf.netlabs-home ]; then rm -f /etc/resolv.conf; mv /etc/resolv.conf.netlabs-home /etc/resolv.conf; fi
        systemctl try-restart systemd-resolved >/dev/null 2>&1 || true
    fi
}
EOF
        cat > "$R/PKGBUILD" <<EOF
pkgname=netlabs-home
pkgver=$V
pkgrel=1
pkgdesc="$SUMMARY"
arch=('$ARCH')
url="$URL"
license=('GPL-3.0-only')
depends=('glibc' 'gcc-libs' 'openssl' 'systemd')
options=('!strip' '!debug')
install=netlabs-home.install
source=("$(basename "$TAR")")
sha256sums=('$(sha256sum "$TAR" | cut -d' ' -f1)')
noextract=("$(basename "$TAR")")

package() {
    install -d "\$pkgdir/opt/netlabs-home" "\$pkgdir/usr/bin" "\$pkgdir/usr/lib/systemd/system"
    tar -xzf "\$srcdir/$(basename "$TAR")" -C "\$pkgdir/opt/netlabs-home"
    chmod 755 "\$pkgdir/opt/netlabs-home/netlabs-home"
    find "\$pkgdir/opt/netlabs-home" -type f ! -name netlabs-home -exec chmod 644 {} +
    mv "\$pkgdir/opt/netlabs-home/netlabs-home.service" "\$pkgdir/usr/lib/systemd/system/"
    ln -s /opt/netlabs-home/netlabs-home "\$pkgdir/usr/bin/netlabs-home"
}
EOF
        (cd "$R" && CARCH=$ARCH makepkg -f --nodeps --noconfirm --ignorearch >/dev/null 2>&1) \
            && cp "$R"/netlabs-home-$V-1-$ARCH.pkg.tar.zst dist/ && echo "dist/netlabs-home-$V-1-$ARCH.pkg.tar.zst"
    else echo "skipped Arch ($ARCH): no makepkg here"; fi
done
[ "$found" = 1 ] || { echo "no dist/netlabs-home-$V-linux-*.tar.gz: run packaging/build.ps1 first" >&2; exit 1; }
