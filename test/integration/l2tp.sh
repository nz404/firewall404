#!/bin/sh
# Run only inside a disposable VM with unshare -mn.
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
printf '%s\n' 'lab * lab-pass-404 *' >/etc/ppp/pap-secrets
printf '%s\n' 'auth require-pap' 'ms-dns 192.0.2.53' noipdefault nodefaultroute noipv6 >/run/server
cat > /run/lns.conf <<'EOF'
[global]
listen-addr = 198.51.100.1
[lns default]
ip range = 192.0.2.10-192.0.2.10
local ip = 192.0.2.1
require authentication = yes
refuse chap = yes
pppoptfile = /run/server
EOF
ip link set lo up
ip link add ethlab type veth peer name isp
ip netns add provider
ip link set isp netns provider
ip netns exec provider ip link set lo up
ip netns exec provider ip link set isp up
ip netns exec provider ip addr add 198.51.100.1/24 dev isp
ip link set ethlab up
ip addr add 198.51.100.2/24 dev ethlab
if [ "${FIREWALL404_LAB_IKE:-}" = yes ]; then
    export STRONGSWAN_CONF=/run/lab.conf SWANCTL_DIR=/run
    cat > "$STRONGSWAN_CONF" <<'EOF'
charon {
 load = random nonce openssl kdf kernel-netlink socket-default vici
 install_routes = no
 plugins {
  vici {
   socket = unix:///run/isp.vici
  }
 }
}
swanctl {
 load = openssl random
}
EOF
    cat > /run/peer.conf <<'EOF'
connections {
 isp {
  version = 1
  local_addrs = 198.51.100.1
  remote_addrs = 198.51.100.2
  local {
   auth = psk
   id = 198.51.100.1
  }
  remote {
   auth = psk
   id = 198.51.100.2
  }
  children {
   l2tp {
    local_ts = 198.51.100.1[udp/1701]
    remote_ts = 198.51.100.2[udp/41700]
    mode = transport
   }
  }
 }
}
secrets {
 ike-lab {
  id = 198.51.100.2
  secret = sample-lab-secret
 }
}
EOF
    charon=/usr/lib/strongswan/charon
    if [ -x /usr/lib/ipsec/charon ]; then charon=/usr/lib/ipsec/charon; fi
    ip netns exec provider "$charon" &
    ike=$!
    trap 'kill "$ike" 2>/dev/null || true' EXIT
    sleep 2
    for op in --load-creds --load-conns; do
        swanctl "$op" --file /run/peer.conf --uri unix:///run/isp.vici
    done
fi
ip netns exec provider /usr/sbin/xl2tpd -D -c /run/lns.conf -C /run/server-control -p /run/lns.pid &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; if [ -n "${ike:-}" ]; then kill "$ike" 2>/dev/null || true; fi' EXIT
sleep 1
FIREWALL404_L2TP_LAB=yes "$1" -test.v -test.timeout=100s -test.run '^TestL2TPLab$'
if ip route show 198.51.100.1/32 | grep -q 198.51.100.1; then exit 1; fi
if nft list tables | grep -q fw404_l2_; then exit 1; fi
