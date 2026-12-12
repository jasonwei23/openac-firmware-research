#!/bin/bash
# Build, install and restart in one step.
#
# Rebuilding alone does not change what the service runs: the unit executes
# /usr/local/bin/openac, so a build that is not installed leaves the previous
# binary in place and every "verification" afterwards tests the old code. The
# copy has to happen while the unit is stopped, or the running file cannot be
# replaced ("Text file busy").
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${DEST:-/usr/local/bin/openac}
UNIT=${UNIT:-openac}

cd "$ROOT"
cargo build --release

if systemctl is-enabled --quiet "$UNIT" 2>/dev/null || systemctl is-active --quiet "$UNIT"; then
    was_running=yes
    systemctl stop "$UNIT"
else
    was_running=no
fi

install -m 755 -o root -g root target/release/openac "$DEST"
echo "== installed $(stat -c '%y' "$DEST") -> $DEST"

if [ "$was_running" = yes ]; then
    systemctl start "$UNIT"
    sleep 3
    systemctl is-active "$UNIT"
fi
