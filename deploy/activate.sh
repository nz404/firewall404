#!/usr/bin/env bash
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || die "Run as root"
# shellcheck source=/dev/null
source /usr/lib/firewall404/preflight.sh
missing=()
for tool in /usr/sbin/nft /usr/sbin/iptables-nft-save /usr/sbin/ip6tables-nft-save ss runuser flock timeout; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
(( ${#missing[@]} == 0 )) || die "Unsupported distro: missing core tools: ${missing[*]}"
/usr/sbin/nft -j list ruleset >/dev/null || die "Cannot read nftables. Check kernel nf_tables support and CAP_NET_ADMIN."
# shellcheck source=/dev/null
source /usr/lib/firewall404/modules.sh
modules_only=no
module_failure=0
unset password again
port=
resume=no
access=no
case ${1:-} in
    --ssh-port)
        if [[ $# != 2 || ! $2 =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 65535 )); then die "Invalid SSH port"; fi
        port=$2 ;;
    --modules) [[ $# == 1 ]] || exit 2; modules_only=yes ;;
    --access) [[ $# == 1 ]] || exit 2; access=yes ;;
    --resume) [[ $# == 1 ]] || exit 2; resume=yes ;;
    *) [[ $# == 0 ]] || die "Usage: firewall404-activate [--ssh-port PORT | --access | --resume | --modules]" ;;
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

module_scan
if [[ $modules_only == yes ]]; then
    [[ ! -e $rollback && ! -d $first ]] || die "Finish interrupted setup with --resume first."
    if systemctl is-active --quiet firewall404d.service; then
        status=$(runuser -u firewall404 -- /usr/bin/firewall404ctl status)
        [[ $status != *'"pending":'* ]] || die "Resolve pending firewall changes first"
    fi
    run_modules
    module_report
    exit "$module_failure"
fi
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
    if [[ $resume == no ]]; then run_modules; fi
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

# Require both running processes, the daemon control socket and a listening
# web process. Type=exec alone does not mean the web server is ready yet.
core_ready() {
    local unit pid listeners
    for unit in firewall404d.service firewall404.service; do
        systemctl is-active --quiet "$unit" || return 1
        [[ $(systemctl show "$unit" -p SubState --value) == running ]] || return 1
        pid=$(systemctl show "$unit" -p MainPID --value) || return 1
        [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    done
    listeners=$(ss -H -lntp) || return 1
    [[ $listeners == *"pid=$pid,"* ]] || return 1
    runuser -u firewall404 -- /usr/bin/firewall404ctl status >/dev/null
}

title() {
    local size width
    size=$(stty size 2>/dev/null || :)
    width=${size##* }
    if [[ -t 1 && $width =~ ^[0-9]+$ ]] && (( 10#$width >= 95 )); then
        cat <<'FIREWALL404'
8888888888 d8b                                         888 888     d8888   .d8888b.      d8888
888        Y8P                                         888 888    d8P888  d88P  Y88b    d8P888
888                                                    888 888   d8P 888  888    888   d8P 888
8888888    888 888d888  .d88b.  888  888  888  8888b.  888 888  d8P  888  888    888  d8P  888
888        888 888P"   d8P  Y8b 888  888  888     "88b 888 888 d88   888  888    888 d88   888
888        888 888     88888888 888  888  888 .d888888 888 888 8888888888 888    888 8888888888
888        888 888     Y8b.     Y88b 888 d88P 888  888 888 888       888  Y88b  d88P       888
888        888 888      "Y88888  "Y8888888P"  "Y888888 888 888       888   "Y8888P"        888
FIREWALL404
    else
        echo 'Firewall 404'
    fi
}

# Print only an allowlisted field, never evaluate an environment file.
setting() {
    local field=$1 value=''
    if [[ -s $active ]] && grep -q "^FIREWALL404_$field=" "$active"; then
        value=$(sed -n "s/^FIREWALL404_$field=//p" "$active")
    else
        value=$(sed -n "s/^FIREWALL404_$field=//p" "$config")
    fi
    printf '%s' "$value" | tr -d '[:cntrl:]'
}

report() {
    local mode url fp tcp host scheme version commit
    mode=$(setting SETUP_MODE)
    url=$(setting SETUP_URL)
    tcp=$(setting PORT)
    fp=$(setting SETUP_FINGERPRINT)
    if [[ -z $url ]]; then
        host=$(setting HOST)
        [[ $host != *:* ]] || host="[$host]"
        scheme=http
        if [[ -n $(setting TLS_CERT) ]]; then scheme=https; fi
        url="$scheme://$host:$tcp/"
    fi
    version=$(/usr/bin/firewall404 --version)
    commit=$(< /usr/share/doc/firewall404/BUILD-COMMIT)
    core_ready || die "A core service is not ready. Check journalctl -u firewall404d -u firewall404."
    if (( module_failure == 0 )); then title; fi
    echo "$version | commit $commit"
    if [[ $mode == proxy ]]; then
        echo "Dashboard upstream: $url (open the proxy HTTPS URL)"
    else
        echo "Dashboard: $url"
    fi
    if [[ $mode == tunnel ]]; then echo "ssh -N -L 127.0.0.1:$tcp:127.0.0.1:$tcp user@server"; fi
    echo 'Initial username: admin (existing accounts unchanged)'
    if [[ $fp =~ ^[[:xdigit:]]{64}$ ]]; then
        echo "Certificate SHA-256: $fp"
    elif [[ $mode == tunnel ]]; then
        echo 'Certificate: none, loopback over SSH'
    elif [[ $mode == proxy ]]; then
        echo 'Certificate: check the HTTPS certificate at the reverse proxy'
    else
        echo 'Certificate fingerprint: unavailable for legacy settings'
    fi
    echo 'Services: firewall404d active, firewall404 active'
    echo 'Modules (installation does not turn on a feature):'
    module_report
    echo 'Logs: journalctl -u firewall404d -u firewall404'
    echo 'Safe mode: sudo firewall404-safe'
    echo 'Uninstall: sudo firewall404-uninstall'
    echo 'Keep SSH open until a second login works. Change access with sudo firewall404-activate --access.'
}

systemctl daemon-reload
systemctl restart firewall404d.service 9<&-
runuser -u firewall404 -- /usr/bin/firewall404ctl status >/dev/null
systemctl restart firewall404.service 9<&-
sleep 2
for attempt in {1..10}; do
    if core_ready; then break; fi
    if (( attempt == 10 )); then die "Startup failed. Check journalctl -u firewall404d -u firewall404 and firewall404-activate --access."; fi
    sleep 1
done
systemctl enable firewall404d.service firewall404.service
report
trap - EXIT
if [[ -e $rollback ]]; then rm -f "$rollback"; fi
(( module_failure == 0 )) || die "Core services are running. Retry failed modules with sudo firewall404-activate --modules."
