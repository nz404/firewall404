#!/bin/sh
set -eu
# dpkg prerm remove / RPM %preun on final removal only.
case "${1:-}" in remove|0) ;; *) exit 0 ;; esac
[ -d /run/systemd/system ] || exit 0
for unit in firewall404.service firewall404d.service; do
    # Leave an older installation with a same-named unit in /etc alone.
    fragment=$(systemctl show "$unit" -p FragmentPath --value)
    case "$fragment" in
        /usr/lib/systemd/system/"$unit"|/lib/systemd/system/"$unit")
            systemctl disable --now "$unit" ;;
    esac
done
