#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || die "Run as root"
[[ -d /run/systemd/system ]] || die "systemd is required"
port=
resume=no
case ${1:-} in
    --ssh-port)
        if [[ $# != 2 || ! $2 =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 65535 )); then die "Invalid SSH port"; fi
        port=$2 ;;
    --resume) [[ $# == 1 ]] || exit 2; resume=yes ;;
    *) [[ $# == 0 ]] || die "Usage: firewall404-activate [--ssh-port PORT | --resume]" ;;
esac
db=/var/lib/firewall404/firewall404.db
journal=/var/lib/firewall404d/rules.json
config=/etc/firewall404/firewall404.env
[[ -f $config && ! -L $config ]] || die "Check $config"
for unit in firewall404.service firewall404d.service; do
    fragment=$(systemctl show "$unit" -p FragmentPath --value)
    [[ $fragment == "/usr/lib/systemd/system/$unit" || $fragment == "/lib/systemd/system/$unit" ]] ||
        die "Unexpected unit $unit. Check overrides and migration instructions."
done
for path in "$db" "$journal"; do
    [[ ! -L $path && ( ! -e $path || -s $path && -f $path ) ]] || die "Invalid file: $path"
done

if [[ ! -e $db && ! -e $journal ]]; then
    [[ $resume == no ]] || die "No saved installation to resume"
    # Use the migrator as the single source of legacy paths.
    plan=$(/usr/sbin/firewall404-migrate -plan)
    while IFS= read -r old; do
        [[ ! -e $old ]] || die "Previous installation found. Follow deploy.md section 6."
    done < <(printf '%s\n' "$plan" | sed -n 's/^[[:space:]]*"source": "\(\/var\/lib\/[^"]*\)",*$/\1/p')
    [[ -t 0 ]] || die "Run firewall404-activate from a terminal to create the admin"
    if [[ -n $port ]] && grep -Eq '^[[:space:]]*FIREWALL404_PROTECTED_PORTS=' "$config"; then
        die "Edit protected ports in $config and run firewall404-activate without --ssh-port"
    fi
    unset password again
    IFS= read -rs -p 'Password admin (12 characters minimum, 72 bytes maximum): ' password
    printf '\n'
    IFS= read -rs -p 'Confirm password: ' again
    printf '\n'
    [[ $password == "$again" ]] || die "Passwords differ"
    unset again
    (( ${#password} >= 12 && $(printf '%s' "$password" | wc -c) <= 72 )) || die "Invalid password length"
    if [[ -n $port ]]; then printf '\nFIREWALL404_PROTECTED_PORTS=%s\n' "$port" >> "$config"; fi
    /usr/sbin/firewall404d -init
    printf '%s\n' "$password" | runuser -u firewall404 -- /usr/bin/firewall404 passwd admin
    unset password
elif [[ ! -e $db || ! -e $journal ]]; then
    die "Incomplete state. Restore the matching database and journal or follow deploy.md."
else
    [[ -z $port ]] || die "Existing installation. Set protected ports in $config before restarting."
    if systemctl is-active --quiet firewall404d.service; then
        status=$(runuser -u firewall404 -- /usr/bin/firewall404ctl status)
        [[ $status != *'"pending":'* ]] || die "Resolve pending firewall changes first"
    elif [[ $resume != yes ]]; then
        die "Review saved rules and SSH ports, then run firewall404-activate --resume from console"
    fi
fi

systemctl daemon-reload
systemctl restart firewall404d.service
runuser -u firewall404 -- /usr/bin/firewall404ctl status
systemctl restart firewall404.service
systemctl is-active --quiet firewall404.service
systemctl enable firewall404d.service firewall404.service
echo "Firewall 404 active. See $config and /usr/share/doc/firewall404/deploy.md for HTTPS."
