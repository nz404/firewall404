#!/bin/sh
# Run inside a disposable Linux VM in new mount and network namespaces.
set -eu
test -x "$1"
for ns in net mnt; do
    test "$(readlink /proc/1/ns/$ns)" != "$(readlink /proc/self/ns/$ns)" || exit 1
done
mount --make-rprivate /
umask 077
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs tmpfs /etc/ppp
touch /etc/ppp/options
ip link set lo up
ip netns add provider
ip netns exec provider ip link set lo up
FIREWALL404_MODEM_LAB=yes "$1" -test.v -test.timeout=90s -test.run '^TestModemLab$'
