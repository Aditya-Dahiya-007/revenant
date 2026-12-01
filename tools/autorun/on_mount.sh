#!/bin/bash
# Revenant on-mount trigger.
#
# launchd runs this every time ANY volume is mounted (see the StartOnMount plist). It looks
# at each mounted volume for a Revenant USB kit (marked by a ".revenant_usb" file), and if it
# finds one, runs the collection, writing everything onto that same USB drive.
#
# It deliberately does nothing unless the marker is present, so mounting any other disk is a
# no-op. A short debounce stops it from collecting the same drive twice when several volumes
# mount at once.
#
# Paths can be overridden for testing:
#   REVENANT_VOLUMES  folder that holds the mounted volumes   (default /Volumes)
#   REVENANT_APP      the revenant binary to run              (default the installed copy)
#   REVENANT_STATE    folder for logs and debounce state      (default alongside the app)
set -u

APP="${REVENANT_APP:-/Library/Application Support/Revenant/app/revenant}"
VOLUMES="${REVENANT_VOLUMES:-/Volumes}"
STATE="${REVENANT_STATE:-/Library/Application Support/Revenant/state}"
LOG="${STATE%/state}/autorun.log"
DEBOUNCE=90          # seconds; ignore a drive collected again within this window
MARKER=".revenant_usb"

mkdir -p "$STATE"
log() { printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >>"$LOG" 2>/dev/null; }

if [ ! -x "$APP" ]; then
    log "ERROR: revenant binary not found at $APP"
    exit 0
fi

now=$(date +%s)
found_any=0
# Each volume is a directory directly under $VOLUMES. The kit may be at the volume root or one
# folder down, so look for the marker at depth 1 and 2.
for vol in "$VOLUMES"/*; do
    [ -d "$vol" ] || continue
    marker=""
    if [ -f "$vol/$MARKER" ]; then
        marker="$vol/$MARKER"
    else
        for sub in "$vol"/*/; do
            if [ -f "$sub$MARKER" ]; then marker="$sub$MARKER"; break; fi
        done
    fi
    [ -n "$marker" ] || continue
    found_any=1

    kit="$(cd "$(dirname "$marker")" && pwd)"
    # Debounce using a per-kit stamp keyed by the kit's absolute path.
    key="$(printf '%s' "$kit" | /usr/bin/shasum | cut -c1-16)"
    stamp="$STATE/last_$key"
    if [ -f "$stamp" ]; then
        last=$(cat "$stamp" 2>/dev/null || echo 0)
        if [ $((now - last)) -lt "$DEBOUNCE" ]; then
            log "skip (debounced): $kit"
            continue
        fi
    fi
    echo "$now" >"$stamp"

    if [ ! -w "$kit" ]; then
        log "ERROR: kit is not writable (read-only drive?): $kit"
        continue
    fi
    log "Revenant drive detected: $kit  -> collecting"
    "$APP" collect --usb --out "$kit/cases" \
        --case-id "AUTO-$(date '+%Y%m%d-%H%M%S')" --examiner "USB autorun" \
        >>"$LOG" 2>&1
    log "done: $kit (exit $?)"
done

[ "$found_any" = 0 ] && exit 0
exit 0
