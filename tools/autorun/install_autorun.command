#!/bin/bash
# Install the Revenant auto-collect trigger on THIS Mac.
#
# After this runs once (it needs an administrator password), plugging the Revenant USB drive
# into this Mac will automatically collect the browser history onto the drive. Run it only on
# a Mac you are authorised to use for this.
#
# Double-click this file, or run it from Terminal. It re-runs itself with sudo if needed.
set -euo pipefail

DEST="/Library/Application Support/Revenant"
PLIST="/Library/LaunchDaemons/com.revenant.autocollect.plist"
HERE="$(cd "$(dirname "$0")" && pwd)"           # .../<kit>/autorun
KIT="$(cd "$HERE/.." && pwd)"                    # the kit root (holds .revenant_usb)

if [ ! -f "$KIT/.revenant_usb" ] || [ ! -x "$KIT/bin/mac/revenant/revenant" ]; then
    echo "This does not look like a Revenant USB kit: $KIT"
    echo "Run install_autorun.command from inside the kit's 'autorun' folder."
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Administrator rights are needed to install the trigger."
    exec sudo "$0" "$@"
fi

echo "Installing Revenant auto-collect ..."
rm -rf "$DEST"
mkdir -p "$DEST/app" "$DEST/state"
# Copy the app onto this Mac so Full Disk Access can be granted to a fixed path, and so the
# trigger keeps working even if the drive is plugged in at a different mount point.
cp -R "$KIT/bin/mac/revenant/." "$DEST/app/"
cp "$HERE/on_mount.sh" "$DEST/on_mount.sh"
chmod +x "$DEST/on_mount.sh"
chown -R root:wheel "$DEST"

cp "$HERE/com.revenant.autocollect.plist" "$PLIST"
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

# (Re)load the job.
launchctl unload "$PLIST" 2>/dev/null || true
if ! launchctl load -w "$PLIST" 2>/dev/null; then
    launchctl bootstrap system "$PLIST" 2>/dev/null || true
fi

APPBIN="$DEST/app/revenant"
cat <<EOF

Installed.

ONE MANUAL STEP IS REQUIRED - grant Full Disk Access to the collector:
  1. Open System Settings > Privacy & Security > Full Disk Access.
  2. Click +, press Cmd+Shift+G, and paste this path:
        $APPBIN
     Select 'revenant' and turn it on.
  (Without this, macOS blocks reading the browser folders and the reports come back empty.)

Opening that settings pane now ...
EOF
open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" 2>/dev/null || true

echo
echo "Test it: unplug and replug the Revenant drive, wait ~20 seconds, then look in the drive's"
echo "'cases' folder for a new AUTO-... case. Activity is logged at:"
echo "  $DEST/autorun.log"
echo
echo "To remove the trigger later, run uninstall_autorun.command from the kit."
