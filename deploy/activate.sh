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
access=no
case ${1:-} in
    --ssh-port)
        if [[ $# != 2 || ! $2 =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 65535 )); then die "Invalid SSH port"; fi
        port=$2 ;;
    --access) [[ $# == 1 ]] || exit 2; access=yes ;;
    --resume) [[ $# == 1 ]] || exit 2; resume=yes ;;
    *) [[ $# == 0 ]] || die "Usage: firewall404-activate [--ssh-port PORT | --access | --resume]" ;;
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

configure_access() {
    local ports="22" unit listen value previous
    if [[ -f /etc/firewall404/access.env && ! -L /etc/firewall404/access.env ]]; then
        previous=$(sed -n 's/^FIREWALL404_SSH_PORTS=//p' /etc/firewall404/access.env)
        if [[ -n $previous ]]; then ports+=",$previous"; fi
    fi
    if [[ -n $port ]]; then ports+=",$port"; fi
    if [[ ${SSH_CONNECTION:-} =~ [[:space:]]([1-9][0-9]{0,4})$ ]]; then ports+=",${BASH_REMATCH[1]}"; fi
    for unit in ssh.socket sshd.socket; do
        if systemctl is-active --quiet "$unit"; then
            listen=$(systemctl show "$unit" -p Listen --value)
            while IFS= read -r value; do
                if [[ $value =~ :([1-9][0-9]{0,4})$ ]]; then ports+=",${BASH_REMATCH[1]}"; fi
            done < <(printf '%s\n' "$listen" | tr ' ' '\n')
        fi
    done
    FIREWALL404_SETUP_SSH="$ports" /usr/sbin/firewall404d -configure
}

if [[ ! -e $db && ! -e $journal ]]; then
    [[ $resume == no ]] || die "No saved installation to resume"
    # Use the migrator as the single source of legacy paths.
    plan=$(/usr/sbin/firewall404-migrate -plan)
    while IFS= read -r old; do
        [[ ! -e $old ]] || die "Previous installation found. Follow deploy.md section 6."
    done < <(printf '%s\n' "$plan" | sed -n 's/^[[:space:]]*"source": "\(\/var\/lib\/[^"]*\)",*$/\1/p')
    [[ -t 0 ]] || die "Run firewall404-activate from a terminal to create the admin"
    [[ $access == no ]] || die "Run firewall404-activate first"
    unset password again
    IFS= read -rs -p 'Password admin (8 characters minimum, 72 bytes maximum): ' password
    printf '\n'
    IFS= read -rs -p 'Confirm password: ' again
    printf '\n'
    [[ $password == "$again" ]] || die "Passwords differ"
    unset again
    (( ${#password} >= 8 && $(printf '%s' "$password" | wc -c) <= 72 )) || die "Invalid password length"
    configure_access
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
    elif [[ $resume != yes && $access != yes ]]; then
        die "Review saved rules and SSH ports, then run firewall404-activate --resume from console"
    fi
    if [[ $access == yes ]]; then configure_access; fi
fi

systemctl daemon-reload
systemctl restart firewall404d.service
runuser -u firewall404 -- /usr/bin/firewall404ctl status
systemctl restart firewall404.service
# Type=exec can briefly report active even if bind or TLS startup failed.
sleep 2
systemctl is-active --quiet firewall404.service || die "Web startup failed. Check journalctl -u firewall404, then rerun firewall404-activate --access."
systemctl enable firewall404d.service firewall404.service
echo "Firewall 404 active. Run firewall404-activate --access to change panel access."
