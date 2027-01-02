#!/bin/sh
# Disposable Linux VM only. Run with unshare -mn as described in docs/wan.md.
set -eu
test -x "$1"
for ns in net mnt; do
    test "$(readlink /proc/1/ns/$ns)" != "$(readlink /proc/self/ns/$ns)" || exit 1
done
mount --make-rprivate /
umask 077
mount -t tmpfs -o mode=755 tmpfs /run
# Hide host network configuration from the test inventory.
for dir in /etc/network /etc/netplan; do
    if test -d "$dir"; then mount -t tmpfs tmpfs "$dir"; fi
done
mkdir /run/isp
cp /etc/ppp/plugins/rp-pppoe.so /run/isp/server.so
mount --bind /run/isp /etc/ppp
touch /etc/ppp/options
printf '%s\n' 'lab * lab-pass-404 *' >/etc/ppp/pap-secrets
printf '%s\n' 'auth require-pap' 'ms-dns 192.0.2.53' noipdefault nodefaultroute noipv6 >/run/isp/server
ip link set lo up
ip link add ethlab type veth peer name isp
ip netns add provider
ip link set isp netns provider
ip netns exec provider ip link set lo up
ip netns exec provider ip link set isp up
ip link set ethlab up
ip link add link ethlab name lab404 type vlan id 404
ip link set lab404 alias firewall404-managed up
ip netns exec provider ip link add link isp name isp404 type vlan id 404
ip netns exec provider ip link set isp404 up
for pair in ethlab:isp lab404:isp404; do
    ip netns exec provider pppoe-server -F -q /usr/sbin/pppd -k -g /run/isp/server.so \
        -I "${pair#*:}" -C labac -S labsvc -L 192.0.2.1 -R 192.0.2.10 -N 1 -O /run/isp/server &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
    sleep 1
    FIREWALL404_PPPOE_LAB=${pair%:*} "$1" -test.v -test.timeout=65s -test.run '^TestPPPoELab$'
    kill "$pid"
    wait "$pid" || true
    trap - EXIT
done
