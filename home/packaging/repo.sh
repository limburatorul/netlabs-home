#!/usr/bin/env bash
# Makes Net Labs Home's package repositories from the packages in dist/ (package.sh), signed with the GPG key whose
# fingerprint is in $NETLABS_HOME_KEY, into dist/repo/, the tree that goes on the site at /netlabs-home/:
#
#   key.asc          the public key install.sh adds
#   install.sh       the one-line installer
#   apt/             dists/stable/{InRelease,Release,Release.gpg}, main/binary-{amd64,arm64}/Packages, pool/
#   rpm/<arch>/      the signed .rpm files, repodata/ and repomd.xml.asc
#   arch/<arch>/     the .pkg.tar.zst files with their .sig, and netlabs-home.db (signed)
#
# Each part needs its family's tools, so run it where they are, as package.sh (apt-ftparchive: Debian/Ubuntu;
# createrepo_c and rpmsign: Fedora; repo-add: Arch). A part whose tools are missing is skipped and said so. Only the
# version in dist/ goes in: a repository holds the latest, and the package managers update to it.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${NETLABS_HOME_KEY:?set NETLABS_HOME_KEY to the fingerprint of the signing key}"
gpg --list-secret-keys "$KEY" >/dev/null 2>&1 || { echo "no secret key $KEY in this gpg" >&2; exit 1; }
OUT=dist/repo
mkdir -p "$OUT"
gpg --armor --export "$KEY" > "$OUT/key.asc"
cp packaging/install.sh "$OUT/install.sh"

shopt -s nullglob
debs=(dist/netlabs-home_*.deb) rpms=(dist/netlabs-home-*.rpm) archs=(dist/netlabs-home-*.pkg.tar.zst)

if [ ${#debs[@]} -gt 0 ] && command -v apt-ftparchive >/dev/null; then
    A=$OUT/apt; rm -rf "$A"; mkdir -p "$A/pool/main"
    cp "${debs[@]}" "$A/pool/main/"
    for arch in amd64 arm64; do
        d=$A/dists/stable/main/binary-$arch; mkdir -p "$d"
        (cd "$A" && apt-ftparchive --arch "$arch" packages pool/main) > "$d/Packages"
        gzip -9kn "$d/Packages"
    done
    (cd "$A/dists/stable" && apt-ftparchive \
        -o APT::FTPArchive::Release::Origin="Protagonist Labs" -o APT::FTPArchive::Release::Label="Net Labs Home" \
        -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
        -o APT::FTPArchive::Release::Architectures="amd64 arm64" -o APT::FTPArchive::Release::Components=main \
        release . > Release)
    gpg --batch --yes -u "$KEY" --digest-algo SHA256 --clearsign -o "$A/dists/stable/InRelease" "$A/dists/stable/Release"
    gpg --batch --yes -u "$KEY" --digest-algo SHA256 -abs -o "$A/dists/stable/Release.gpg" "$A/dists/stable/Release"
    echo "$A"
else echo "skipped apt: no .deb in dist, or no apt-ftparchive here (apt-utils)"; fi

if [ ${#rpms[@]} -gt 0 ] && command -v createrepo_c >/dev/null && command -v rpmsign >/dev/null; then
    R=$OUT/rpm; rm -rf "$R"
    for f in "${rpms[@]}"; do
        arch=$(rpm -qp --qf '%{ARCH}' "$f" 2>/dev/null)
        # signed in dist/, before the copy: signing changes the file, and the release's one must be the one the index names
        rpmsign --define "_gpg_name $KEY" --define "_gpg_digest_algo sha256" --addsign "$f" >/dev/null
        mkdir -p "$R/$arch"; cp "$f" "$R/$arch/"
    done
    for d in "$R"/*/; do
        createrepo_c -q "$d"
        gpg --batch --yes -u "$KEY" --digest-algo SHA256 -abs --armor -o "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
    done
    echo "$R"
else echo "skipped rpm: no .rpm in dist, or no createrepo_c / rpmsign here (createrepo_c, rpm-sign)"; fi

if [ ${#archs[@]} -gt 0 ] && command -v repo-add >/dev/null; then
    P=$OUT/arch; rm -rf "$P"
    for f in "${archs[@]}"; do
        arch=$(basename "$f" .pkg.tar.zst); arch=${arch##*-}
        mkdir -p "$P/$arch"; cp "$f" "$P/$arch/"
        g=$P/$arch/$(basename "$f")
        gpg --batch --yes -u "$KEY" --detach-sign -o "$g.sig" "$g"
        (cd "$P/$arch" && repo-add -q --sign --key "$KEY" netlabs-home.db.tar.gz "$(basename "$g")")
    done
    # repo-add makes netlabs-home.db as a symlink; the site is uploaded by FTP, so real files instead
    for l in "$P"/*/netlabs-home.db "$P"/*/netlabs-home.db.sig "$P"/*/netlabs-home.files "$P"/*/netlabs-home.files.sig; do
        [ -L "$l" ] && cp --remove-destination "$(readlink -f "$l")" "$l"
    done
    echo "$P"
else echo "skipped Arch: no .pkg.tar.zst in dist, or no repo-add here"; fi
