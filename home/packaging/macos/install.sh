#!/bin/sh
# Net Labs Home on macOS: run from the unpacked folder with sudo.
#   sudo sh install.sh           puts it in /usr/local/lib/netlabs-home and starts it at every start of the Mac
#   sudo sh install.sh remove    stops it and takes it away; its settings stay in /Library/Application Support/Net Labs Home
set -eu
LABEL=app.protagonistlabs.netlabs-home
PLIST=/Library/LaunchDaemons/$LABEL.plist
DIR=/usr/local/lib/netlabs-home
[ "$(id -u)" = 0 ] || { echo "Run it with sudo."; exit 1; }

launchctl bootout system "$PLIST" 2>/dev/null || true
if [ "${1:-}" = remove ]; then
    rm -f "$PLIST"; rm -rf "$DIR"
    echo "Net Labs Home is removed. Its settings stay in /Library/Application Support/Net Labs Home."
    exit 0
fi

HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$DIR" "/Library/Application Support/Net Labs Home"
cp "$HERE/netlabs-home" "$DIR/netlabs-home"
chmod 755 "$DIR/netlabs-home"
xattr -d com.apple.quarantine "$DIR/netlabs-home" 2>/dev/null || true   # downloaded in a browser: not notarized by Apple
codesign --force --sign - "$DIR/netlabs-home"                            # Apple silicon runs only signed code: signed here, for this Mac
cp "$HERE/$LABEL.plist" "$PLIST"
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST"
echo "Net Labs Home runs. Open http://$(ipconfig getifaddr en0 2>/dev/null || echo localhost):3000/ and set its password."
