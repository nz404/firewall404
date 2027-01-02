#!/usr/bin/env bash
# Runs only in a disposable systemd container, never in a target install.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $(< /proc/1/comm) == systemd && -e /run/systemd/container ]]
dir=$(dirname -- "$0")
case "$1" in
    deb)
        apt-get -o APT::Update::Error-Mode=any update
        DEBIAN_FRONTEND=noninteractive apt-get --no-remove install -y "$dir/firewall404.deb" ;;
    rpm)
        dnf -y install "$dir/firewall404.rpm" ;;
    *) exit 2 ;;
esac
test -x /usr/sbin/nft
test -x /usr/sbin/iptables-nft-save
test -x /usr/sbin/ip6tables-nft-save
test -x /usr/sbin/firewall404-uninstall
test -x /usr/lib/firewall404/verify-release
/usr/sbin/firewall404-update --help
test "$(< /usr/lib/firewall404/BUILD-COMMIT)" = "$2"
test ! -e /var/lib/firewall404/firewall404.db
test ! -e /var/lib/firewall404d/rules.json
# Existing user configuration must survive a multi-module installation.
mkdir -p /etc/keepalived
echo '# owned by the operator' > /etc/keepalived/keepalived.conf
checksum=$(sha256sum /etc/keepalived/keepalived.conf)
# Exercise the native package, both upstream formats and an explicit decline.
choice=1
if grep -Eq '^ID="?almalinux"?$' /etc/os-release; then choice=0; fi
printf '1 4 5 6\n%s\n' "$choice" | firewall404-activate --modules | tee /tmp/results
grep -E 'Keepalived.*skipped' /tmp/results
[[ $(sha256sum /etc/keepalived/keepalived.conf) == "$checksum" ]]
test -x /usr/sbin/dnsmasq
test -x /usr/sbin/conntrackd
if [[ $choice == 1 ]]; then
    /usr/lib/frr/zebra --version | grep 'version 10\.'
    [[ $(readlink /etc/systemd/system/frr.service) == /dev/null ]]
else
    grep -F 'repository declined' /tmp/results
    test ! -e /usr/lib/frr/zebra
fi
if [[ $1 == rpm ]]; then
    [[ $(readlink /etc/systemd/system/dnsmasq.service) == /dev/null ]]
fi
for service in frr keepalived conntrackd dnsmasq firewall404d firewall404; do
    if systemctl is-active --quiet "$service.service"; then echo "$service unexpectedly active" >&2; exit 1; fi
done
# A second pass must neither replace the config nor start services.
printf '4 6\n' | firewall404-activate --modules | tee /tmp/repeat
grep -E 'DNS/DHCP.*installed' /tmp/repeat
grep -E 'conntrackd.*installed' /tmp/repeat
test ! -e /var/lib/firewall404/firewall404.db
echo 'Native installation passed'
