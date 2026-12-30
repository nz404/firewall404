#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || die "Run sudo firewall404-safe from a trusted terminal."
[[ $# == 0 && -t 0 && -t 1 ]] || die "Use an interactive terminal without arguments."
[[ -d /run/systemd/system ]] || die "systemd is required."
exec 8</etc/firewall404/firewall404.env
flock -n 8 || die "Another console or activation is running."

confirm() {
    local answer
    read -r -p "1) Continue    0) Cancel [0] " answer
    [[ $answer == 1 ]] || exit 0
}

restart_web=no
finish() {
    if [[ $restart_web == yes ]]; then
        systemctl start firewall404.service 8<&- || die "Web service failed to restart. Check journalctl -u firewall404."
    fi
}

offline_web() {
    [[ -s /var/lib/firewall404/firewall404.db ]] || die "Missing database. Restore a matching backup."
    if systemctl is-active --quiet firewall404.service; then
        restart_web=yes
        trap finish EXIT
        trap 'exit 1' HUP INT TERM
        systemctl stop firewall404.service
    fi
}

cat <<'MENU'
Firewall 404 safe mode
Keep a second SSH session and console access available.
1) Pause Firewall 404 rules
2) Resume saved rules
3) Restore the previous configuration
4) Reset dashboard access
5) Reset an existing account password
0) Exit
MENU
read -r -p "Choose [0] " choice
case $choice in
    1)
        echo "Pauses managed filtering, NAT, zones, IP blocking, GeoIP, IPS and WAN rules."
        echo "Services may become reachable or lose connectivity. SSH and panel guards remain."
        echo "Rules return in 120 seconds unless confirmed. Restarting the daemon always restores them."
        confirm
        /usr/bin/firewall404ctl safe-pause
        ;;
    2)
        echo "Restore the current saved rules, including scheduled rules active now."
        confirm
        /usr/bin/firewall404ctl safe-resume
        ;;
    3)
        echo "1) Previous firewall policy (rules, aliases, zones and backend)"
        echo "2) Previous history snapshot (also managed networking, allowlist and account policy)"
        read -r -p "Choose or 0 to cancel [0] " kind
        case $kind in
            1) op=recover-policy ;;
            2) op=recover-history ;;
            0|'') exit 0 ;;
            *) die "Invalid choice." ;;
        esac
        echo "The panel will stop during review. Test SSH before confirming. Existing accounts and passwords remain."
        confirm
        offline_web
        runuser -u firewall404 -- /usr/bin/firewall404 "$op" 8<&-
        ;;
    4)
        echo "Run the access wizard. Saving restarts both services and ends a rule pause."
        confirm
        exec 8<&-
        exec /usr/sbin/firewall404-activate --access
        ;;
    5)
        unset password again
        read -r -p "Existing username [admin] " account
        account=${account:-admin}
        [[ $account =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ ]] || die "Invalid account name."
        echo "Revokes this user's sessions. Roles and two-factor authentication remain unchanged."
        confirm
        IFS= read -rs -p "New password (8+ characters, up to 72 bytes): " password
        printf '\n'
        IFS= read -rs -p "Repeat password: " again
        printf '\n'
        [[ $password == "$again" && $password != *$'\r'* ]] || die "Password mismatch or invalid character."
        unset again
        offline_web
        printf '%s\n' "$password" | runuser -u firewall404 -- /usr/bin/firewall404 reset-existing "$account" 8<&-
        unset password
        echo "Password changed."
        ;;
    0|'') exit 0 ;;
    *) die "Invalid choice." ;;
esac
