#!/usr/bin/env bash
set -euo pipefail
case ${1:-} in
    -h|--help) echo "Usage: sudo bash uninstall.sh"; exit 0 ;;
esac
if (( $# != 0 || EUID != 0 )); then echo "Usage: sudo bash uninstall.sh" >&2; exit 2; fi
if command -v dpkg-query >/dev/null && [[ $(dpkg-query -W -f='${Status}' firewall404 2>/dev/null) == 'install ok installed' ]]; then
    remove=(dpkg --remove firewall404)
elif command -v rpm >/dev/null && rpm -q firewall404 >/dev/null; then
    remove=(rpm -e firewall404)
else
    echo "Firewall 404 is not installed as a package."
    exit 0
fi
if systemctl is-active --quiet firewall404d.service; then
    status=$(runuser -u firewall404 -- /usr/bin/firewall404ctl status)
    if [[ $status == *'"pending":'* ]]; then
        echo "Resolve the pending firewall change before uninstalling." >&2
        exit 1
    fi
fi
# Preserve the local configuration even on RPM removal. Never delete firewall rules.
if [[ -f /etc/firewall404/firewall404.env ]]; then
    saved=$(mktemp /etc/firewall404/firewall404.env.backup.XXXXXXXX)
    install -m 0600 /etc/firewall404/firewall404.env "$saved"
    echo "Configuration backup: $saved"
fi
"${remove[@]}"
echo 'Database, journal, system account and active kernel rules retained.'
