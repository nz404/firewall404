#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || die "Run as root"
[[ -d /run/systemd/system ]] || die "systemd is required"
unset password again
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
    local pid factors=no
    if [[ -f $db ]] && runuser -u firewall404 -- /usr/bin/firewall404 check-admin-2fa 2>/dev/null; then
        factors=yes
    fi
    pid=$(systemctl show firewall404.service -p MainPID --value)
    FIREWALL404_SETUP_ADMIN_2FA="$factors" FIREWALL404_PANEL_PID="$pid" FIREWALL404_SETUP_SSH="$ports" /usr/sbin/firewall404d -prepare-access
}

dir=/etc/firewall404
active=$dir/access.env
staged=$dir/access.next
first=$dir/.initializing
rollback=$dir/.previous-access
exec 9<"$config"
flock -n 9 || die "Another activation is running"
for path in "$active" "$staged" "$rollback"; do
    [[ ! -L $path && ( ! -e $path || -f $path ) ]] || die "Invalid access file"
done
[[ ! -L $first && ( ! -e $first || -d $first ) ]] || die "Invalid setup marker"

password_prompt() {
    [[ -t 0 ]] || die "Open a terminal to create the admin account"
    unset password again
    while true; do
        IFS= read -rs -p 'Create the admin password (8+ characters, up to 72 bytes, -1 cancels): ' password
        printf '\n'
        [[ $password != -1 ]] || die "Cancelled"
        if (( ${#password} < 8 || $(printf '%s' "$password" | wc -c) > 72 )); then
            echo "Check the password length and try again."
            continue
        fi
        IFS= read -rs -p 'Repeat the password (0 goes back, -1 cancels): ' again
        printf '\n'
        [[ $again != -1 ]] || die "Cancelled"
        if [[ $password == "$again" ]]; then unset again; break; fi
        if [[ $again != 0 ]]; then echo "Passwords differ. Try again."; fi
    done
}

restore_access() {
    if [[ -s $rollback ]]; then
        mv -fT "$rollback" "$active"
    elif [[ -f $rollback ]]; then
        # No access override existed before this trial.
        rm -f "$active" "$rollback"
    fi
}

failed_access() {
    trap - EXIT
    echo "Access setup failed. Restoring previous settings." >&2
    restore_access
    systemctl restart firewall404d.service 9<&- && systemctl restart firewall404.service 9<&- || echo "Check both services from the console." >&2
    exit 1
}

if [[ -e $rollback ]]; then
    [[ $resume == yes ]] || die "Interrupted access change. Run firewall404-activate --resume to restore the previous listener."
    restore_access
fi
if [[ ! -e $db && ! -e $journal && ! -d $first ]]; then
    [[ $resume == no ]] || die "No saved installation. Run firewall404-activate."
    [[ $access == no ]] || die "Run firewall404-activate first"
    plan=$(/usr/sbin/firewall404-migrate -plan)
    while IFS= read -r old; do
        [[ ! -e $old ]] || die "Previous installation found. Follow deploy.md section 6."
    done < <(printf '%s\n' "$plan" | sed -n 's/^[[:space:]]*"source": "\(\/var\/lib\/[^"]*\)",*$/\1/p')
    password_prompt
    configure_access
    mkdir "$first"
fi

if [[ -d $first ]]; then
    # Only a marked fresh install may complete a missing half. Existing
    # databases and journals are never replaced, even after a power loss.
    [[ ! -e $db || -e $journal ]] || die "Missing journal. Restore the matching snapshot."
    if [[ -s $staged ]]; then mv -fT "$staged" "$active"; fi
    [[ -s $active ]] || die "Missing reviewed access settings. Check $dir."
    if [[ ! -e $db && ! -v password ]]; then
        echo "Continuing the reviewed setup. No administrator has been saved yet."
        password_prompt
    fi
    if [[ ! -e $journal ]]; then /usr/sbin/firewall404d -init; fi
    if [[ ! -e $db ]]; then
        printf '%s\n' "$password" | runuser -u firewall404 -- /usr/bin/firewall404 bootstrap
    fi
    unset password
    rmdir "$first"
elif [[ ! -e $db || ! -e $journal ]]; then
    die "Incomplete unmarked state. Restore the matching database and journal or follow deploy.md."
else
    [[ -z $port ]] || die "Existing installation. Set protected ports in $config before restarting."
    if systemctl is-active --quiet firewall404d.service; then
        status=$(runuser -u firewall404 -- /usr/bin/firewall404ctl status)
        [[ $status != *'"pending":'* ]] || die "Resolve pending firewall changes first"
    elif [[ $resume != yes && $access != yes ]]; then
        die "Review saved rules and SSH ports, then run firewall404-activate --resume from console"
    fi
    if [[ $access == yes ]]; then
        configure_access
        if [[ -s $active ]]; then ln "$active" "$rollback"; else : >"$rollback"; fi
        trap failed_access EXIT
        mv -fT "$staged" "$active"
    fi
fi

systemctl daemon-reload
systemctl restart firewall404d.service 9<&-
runuser -u firewall404 -- /usr/bin/firewall404ctl status >/dev/null
systemctl restart firewall404.service 9<&-
sleep 2
systemctl is-active --quiet firewall404.service || die "Web startup failed. Check journalctl -u firewall404 and run firewall404-activate --access."
systemctl enable firewall404d.service firewall404.service
trap - EXIT
if [[ -e $rollback ]]; then rm -f "$rollback"; fi
echo "Firewall 404 active. Keep your SSH session open until a second login works."
if [[ -s $active ]]; then
    # Never source an environment file as shell code.
    mode=$(sed -n 's/^FIREWALL404_SETUP_MODE=//p' "$active")
    url=$(sed -n 's/^FIREWALL404_SETUP_URL=//p' "$active")
    fp=$(sed -n 's/^FIREWALL404_SETUP_FINGERPRINT=//p' "$active")
    if [[ $mode == tunnel ]]; then
        tcp=$(sed -n 's/^FIREWALL404_PORT=//p' "$active")
        echo "ssh -N -L 127.0.0.1:$tcp:127.0.0.1:$tcp user@server"
    fi
    if [[ $mode == proxy ]]; then
        echo "Proxy upstream: $url. Open your proxy's HTTPS URL."
    elif [[ -n $url ]]; then
        echo "Dashboard: $url"
    fi
    if [[ -n $fp ]]; then
        echo "Certificate SHA-256: $fp"
    elif [[ $mode == tunnel ]]; then
        echo "This loopback connection uses the SSH tunnel. No panel certificate."
    elif [[ $mode == proxy ]]; then
        echo "Check the public HTTPS certificate on the reverse proxy."
    fi
fi
echo "Initial username: admin. Existing accounts are unchanged."
echo "Use firewall404-activate --access to run the wizard again."
