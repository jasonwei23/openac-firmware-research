#!/bin/bash
# Put the vendor AC back and stop standing in for it.
#
# The vendor AC has no idea the APs talked to someone else, so it refuses the
# session they still hold. Bringing its port up and waiting is enough for most
# APs; one that stays away has to have its own uplink bounced for 30-50 s.
set -u

AC_IP=${AC_IP:-192.168.99.253}
AC_PORT=${AC_PORT:-enp3s0}
MACVLAN=${MACVLAN:-brac0}

echo "== stopping OpenAC"
systemctl stop openac 2>/dev/null
ip link del "$MACVLAN" 2>/dev/null

echo "== giving $AC_PORT back to the vendor AC"
ip link set "$AC_PORT" up
sleep 5

echo "== waiting for the vendor AC to answer"
for attempt in $(seq 1 30); do
    if ping -c1 -W2 "$AC_IP" >/dev/null 2>&1; then
        echo "vendor AC answers on $AC_IP"
        exit 0
    fi
    sleep 5
done
echo "the vendor AC did not answer; check $AC_PORT and its power"
exit 1
