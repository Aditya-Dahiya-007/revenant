#!/bin/bash
# Remove the Revenant auto-collect trigger from this Mac.
set -euo pipefail

DEST="/Library/Application Support/Revenant"
PLIST="/Library/LaunchDaemons/com.revenant.autocollect.plist"

if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

launchctl unload "$PLIST" 2>/dev/null || true
launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "$DEST"
echo "Revenant auto-collect removed."
echo "If you added 'revenant' to Full Disk Access, you can remove it there too:"
echo "  System Settings > Privacy & Security > Full Disk Access"
