#!/bin/sh
set -eu
case "${1:-}" in configure|1|2) ;; *) exit 0 ;; esac

systemd-sysusers /usr/lib/sysusers.d/firewall404.conf
# Do not hand the database to a pre-existing login account or root alias.
getent passwd firewall404 | awk -F: '
    $3 > 0 && $4 > 0 && ($6 == "/var/lib/firewall404" || $6 == "/home/firewall404") && $7 ~ /\/(nologin|false)$/ { ok=1 }
    END { exit !ok }
' || { echo "Check the existing firewall404 account before continuing" >&2; exit 1; }
test "$(id -gn firewall404)" = firewall404
systemd-tmpfiles --create /usr/lib/tmpfiles.d/firewall404.conf
config=/etc/firewall404/firewall404.env
if [ -f "$config" ] && [ ! -L "$config" ]; then
    chown root:root "$config"
    chmod 0600 "$config"
else
    echo "Missing or unsafe $config" >&2
    exit 1
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
echo 'Firewall 404 installed. Run sudo firewall404-activate for first setup or sudo firewall404-activate --modules to add optional software.'
