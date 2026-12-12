#!/bin/bash
# Stand in for the vendor AC on the same MAC and address.
#
# The APs keep their DTLS session until it times out, so the vendor AC's port
# has to stay down for longer than that before this controller takes over:
# without the gap the APs keep retransmitting inside a session nobody holds and
# no handshake ever appears.
set -u

AC_MAC=${AC_MAC:-24:5a:5f:46:d4:df}
AC_IP=${AC_IP:-192.168.99.253}
AC_PORT=${AC_PORT:-enp3s0}      # the switch port the vendor AC is plugged into
LAN_BRIDGE=${LAN_BRIDGE:-vmbr0}
MACVLAN=${MACVLAN:-brac0}
GAP=${GAP:-60}                  # orphan window, seconds
BINARY=${BINARY:-/root/ac-rs/target/release/openac}
CONFIG=${CONFIG:-/etc/openac/config.json}
CONSOLE=${CONSOLE:-0.0.0.0:8088}

echo "== cutting the vendor AC on $AC_PORT"
ip link set "$AC_PORT" down
echo "== holding the AC's port down for ${GAP}s (the APs' session has to expire)"
sleep "$GAP"

echo "== standing in as $AC_MAC on $AC_IP over $MACVLAN"
ip link del "$MACVLAN" 2>/dev/null
ip link add "$MACVLAN" link "$LAN_BRIDGE" type macvlan mode bridge
ip link set "$MACVLAN" address "$AC_MAC"
ip link set "$MACVLAN" up
ip addr add "$AC_IP/24" dev "$MACVLAN"

systemctl stop openac 2>/dev/null
systemd-run --unit=openac --collect "$BINARY" --config "$CONFIG" --listen "$CONSOLE"
sleep 3
ss -lunp | grep -E ":5246" || echo "warning: nothing is listening on the CAPWAP port"
echo "== console on http://$AC_IP:${CONSOLE##*:}/"
