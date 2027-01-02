#!/bin/sh
# Run on a disposable Linux VM inside private mount and network namespaces.
set -eu
test -x "$1"
for ns in net mnt; do
    test "$(readlink /proc/1/ns/$ns)" != "$(readlink /proc/self/ns/$ns)" || exit 1
done
mount --make-rprivate /
umask 077
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs tmpfs /etc/ppp
ip link set lo up
ip link add ethlab type veth peer name isp
ip netns add provider
ip link set isp netns provider
ip netns exec provider ip link set lo up
ip netns exec provider ip link set isp up
ip netns exec provider ip addr add 198.51.100.1/24 dev isp
ip link set ethlab up
ip addr add 198.51.100.2/24 dev ethlab
printf '%s\n' 'lab * lab-pass-404 192.0.2.10' >/run/lab-secrets
cat > /run/server.conf <<'EOF'
[modules]
log_file
pptp
auth_mschap_v2
chap-secrets
[core]
thread-count=2
log-error=/run/server.err
[ppp]
verbose=1
mtu=1400
mru=1400
mppe=require
ipv4=require
ipv6=deny
[client-ip-range]
198.51.100.0/24
[pptp]
bind=198.51.100.1
[dns]
dns1=192.0.2.53
[chap-secrets]
chap-secrets=/run/lab-secrets
gw-ip-address=192.0.2.1
[log]
log-file=/run/server.log
level=4
EOF
ip netns exec provider /usr/sbin/accel-pppd -c /run/server.conf &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 1
FIREWALL404_PPTP_LAB=yes "$1" -test.v -test.timeout=100s -test.run '^TestPPTPLab$'
if ip route show 198.51.100.1/32 | grep -q 198.51.100.1; then exit 1; fi
if nft list tables | grep -q fw404_l2_; then exit 1; fi
