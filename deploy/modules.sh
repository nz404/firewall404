#!/usr/bin/env bash
# Sourced only by firewall404-activate. Never called from the network daemon.
# shellcheck disable=SC2154
# shellcheck disable=SC2034
module_failure=0
module_ids=(routing inspection vpn services keepalived conntrackd uplink pppoe l2tp ike pptp modem)
declare -A label=([routing]='FRR 10' [inspection]='Suricata 8' [vpn]='WireGuard' [services]='DNS/DHCP' [keepalived]='Keepalived' [conntrackd]='conntrackd')
declare -A pkg=([routing]=frr [inspection]=suricata [vpn]=wireguard-tools [services]=dnsmasq-base [keepalived]=keepalived [conntrackd]=conntrackd)
declare -A binary=([routing]=/usr/lib/frr/zebra [inspection]=/usr/bin/suricata [vpn]=/usr/bin/wg [services]=/usr/sbin/dnsmasq [keepalived]=/usr/sbin/keepalived [conntrackd]=/usr/sbin/conntrackd)
declare -A stock=([routing]=frr [inspection]=suricata [keepalived]=keepalived [conntrackd]=conntrackd)
label[modem]='Serial/USB modem (pppd)'
binary[modem]=/usr/sbin/pppd
pkg[modem]=ppp
label[pptp]='PPTP (insecure, legacy ISP only)'
binary[pptp]=/usr/sbin/pptp
pkg[pptp]=pptp-linux
label[l2tp]='L2TP (xl2tpd)'
binary[l2tp]=/usr/sbin/xl2tpd
pkg[l2tp]=xl2tpd
stock[l2tp]=xl2tpd
label[ike]='L2TP IPsec (strongSwan)'
binary[ike]=/usr/sbin/swanctl
pkg[ike]=strongswan-swanctl
stock[ike]=strongswan
label[pppoe]='PPPoE (pppd)'
pkg[pppoe]=ppp
binary[pppoe]=/usr/sbin/pppd
label[uplink]='WAN (NetworkManager)'
pkg[uplink]=network-manager
binary[uplink]=/usr/bin/nmcli
stock[uplink]=NetworkManager
declare -A module_status=() selected=()
if [[ $format == rpm ]]; then
    pkg[pptp]=pptp
    pkg[ike]=strongswan
    pkg[uplink]=NetworkManager
    pkg[services]=dnsmasq
    pkg[conntrackd]=conntrack-tools
    stock[services]=dnsmasq
fi

module_ready() {
    local id=$1 v
    [[ -x ${binary[$id]} ]] || return 1
    case $id in
        pptp|l2tp)
            [[ -x /usr/sbin/pppd ]] ;;
        ike)
            [[ -x /usr/lib/ipsec/charon || -x /usr/libexec/strongswan/charon || -x /usr/lib/strongswan/charon ]] ;;
        pppoe)
            compgen -G '/usr/lib*/pppd/*/pppoe.so' >/dev/null || compgen -G '/usr/lib*/pppd/*/rp-pppoe.so' >/dev/null || return 1
            ;;
        routing)
            [[ -x /usr/lib/frr/bgpd && -x /usr/lib/frr/ospfd ]] || return 1
            v=$(timeout 5 /usr/lib/frr/zebra --version) || return 1
            [[ $v == 'zebra version 10.'* ]] || return 1
            [[ $v != 'zebra version 10.5.1' && $v != 'zebra version 10.5.1'[[:space:]]* || -x /usr/bin/vtysh ]] ;;
        inspection)
            v=$(timeout 5 /usr/bin/suricata -V 2>&1) || return 1
            [[ $v == *'Suricata version 8.'* ]] ;;
        vpn) wireguard_kernel ;;
    esac
}
wireguard_kernel() {
    [[ -d /sys/module/wireguard ]] || modprobe -n -q wireguard 2>/dev/null ||
        compgen -G "/lib/modules/$(uname -r)/kernel/drivers/net/wireguard/wireguard.ko*" >/dev/null
}

module_scan() {
    local id
    for id in "${module_ids[@]}"; do
        if module_ready "$id"; then module_status[$id]=installed
        else module_status[$id]='not installed or incompatible'; fi
    done
}
module_menu() {
    local n id
    selected=()
    local -a choices
    printf '\nOptional software (installation does not enable gateway features)\n'
    for n in "${!module_ids[@]}"; do
        id=${module_ids[$n]}
        [[ $id == uplink || $id == pppoe || $id == l2tp || $id == ike || $id == pptp || $id == modem ]] && continue
        printf '  %s) %-15s %s\n' "$((n+1))" "${label[$id]}" "${module_status[$id]}"
    done
    echo '  7) Install all gateway modules (1-6)'
    printf '  8) %s %s (separate opt-in, review network ownership first)\n' "${label[uplink]}" "${module_status[uplink]}"
    printf '  9) %s %s (separate opt-in)\n' "${label[pppoe]}" "${module_status[pppoe]}"
    printf ' 10) %s %s\n' "${label[l2tp]}" "${module_status[l2tp]}"
    printf ' 11) %s %s (includes L2TP)\n' "${label[ike]}" "${module_status[ike]}"
    printf ' 12) %s %s\n' "${label[pptp]}" "${module_status[pptp]}"
    printf ' 13) %s %s\n' "${label[modem]}" "${module_status[modem]}"
    echo '  0) Skip installation (default)'
    if [[ $distro == ubuntu ]]; then echo 'New FRR installs can extend unused AppArmor local includes for private runtime paths.'; fi
    echo 'New stock daemon units stay masked. Existing services and configuration are kept.'
    while :; do
        read -r -a choices -p 'Choose numbers separated by spaces, or Enter to skip: ' || return 1
        case "${choices[*]}" in
            ''|0) return 0 ;;
            7) choices=(1 2 3 4 5 6) ;;
        esac
        selected=()
        for n in "${choices[@]}"; do
            if [[ $n == 10 || $n == 11 ]]; then selected[l2tp]=1; if [[ $n == 11 ]]; then selected[ike]=1; fi; continue; fi
            if [[ $n == 13 ]]; then selected[modem]=1; continue; fi
            if [[ $n == 12 ]]; then selected[pptp]=1; continue; fi
            if [[ $n == 9 ]]; then selected[pppoe]=1; continue; fi
            if [[ $n == 8 ]]; then selected[uplink]=1; continue; fi
            [[ $n =~ ^[1-6]$ ]] || break
            selected[${module_ids[$((n-1))]}]=1
        done
        if [[ $n =~ ^([1-6]|8|9|10|11|12|13)$ ]]; then return 0; fi
        echo 'Use 1 to 6, 7 for all gateway modules, 8 for WAN, 9 for PPPoE, 10 for L2TP, 11 for L2TP/IPsec, 12 for legacy PPTP, 13 for serial PPP, or 0 to skip.'
    done
}

# A failed repository query must not look like an empty package list.
apt_opts=()
dnf_opts=(--setopt='*.skip_if_unavailable=False')
refresh_catalog() {
    if [[ $format == deb ]]; then
        apt-get "${apt_opts[@]}" -o APT::Update::Error-Mode=any update
    else
        dnf -q "${dnf_opts[@]}" --refresh makecache
    fi
}
# Return 1 for unavailable software, 2 for a query failure.
candidate() {
    local name=$1 major=$2 rows versions version
    if [[ $format == deb ]]; then
        rows=$(apt-cache "${apt_opts[@]}" madison "$name") || return 2
        versions=$(awk -v p="$name" '$1==p && $2=="|" {print $3}' <<<"$rows") || return 2
    else
        if ! rows=$(dnf -q "${dnf_opts[@]}" --cacheonly --showduplicates list --available "$name.$rpm_arch" 2>&1); then
            case $rows in
                *"No matching"*|*"No matches"*) return 1 ;;
                *) echo "$rows" >&2; return 2 ;;
            esac
        fi
        versions=$(awk -v p="$name.$rpm_arch" '$1==p {print $2}' <<<"$rows" | sort -Vr) || return 2
    fi
    while IFS= read -r version; do
        [[ $version =~ ^[a-zA-Z0-9.+:~_^-]+$ ]] || continue
        [[ -z $major || ${version#*:} == "$major".* ]] || continue
        if [[ $format == deb ]]; then printf '%s=%s' "$name" "$version"
        else printf '%s-%s.%s' "$name" "$version" "$rpm_arch"; fi
        return 0
    done <<<"$versions"
    return 1
}

install_packages() (
    umask 022
    if [[ $format == deb ]]; then
        DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get "${apt_opts[@]}" --no-remove --no-install-recommends \
            -o Dpkg::Options::=--force-confold -y install "$@"
    else
        dnf "${dnf_opts[@]}" --setopt=install_weak_deps=False -y install "$@"
    fi
)
package_exists() {
    if [[ $format == deb ]]; then
        dpkg-query -W "$1" >/dev/null 2>&1
    else
        rpm -q "$1" >/dev/null 2>&1
    fi
}

# Only a known distribution and a numeric opt-in can select the upstream.
# Repositories are scoped to this transaction, including dependency resolution.
frr_source() {
    case "$distro:$release:$arch" in
        debian:11:*|debian:12:*|debian:13:*|ubuntu:22.04:*|ubuntu:24.04:*|ubuntu:26.04:*)
            case "$distro:$codename" in
                debian:bullseye|debian:bookworm|debian:trixie|ubuntu:jammy|ubuntu:noble|ubuntu:resolute)
                    echo "https://deb.frrouting.org/frr $codename frr-10"; return ;;
            esac ;;
        rocky:*:amd64|almalinux:*:amd64|rhel:*:amd64|centos:*:amd64)
            case ${release%%.*} in
                8|9|10) echo "https://rpm.frrouting.org/repo/el${release%%.*}/{frr10,extras}"; return ;;
            esac ;;
    esac
    return 1
}

fetch_https() {
    curl -q --fail --silent --show-error --proto '=https' --connect-timeout 15 \
        --max-time 90 --max-filesize 1048576 --output "$2" "$1"
}

# Pin the signer verified against all six official InRelease files.
# The fingerprint list on the repository landing page is out of sync.
apt_signer=A90FC36D9429409798E9C2D874DEED43AB194DBF
apt_frr() {
    local tmp=$1 source
    local -a gpg_cmd=(gpg --batch --no-options --homedir "$tmp/gnupg" --no-autostart)
    fetch_https https://deb.frrouting.org/frr/keys.gpg "$tmp/keys" || return 1
    # The upstream bundle also contains unrelated keys. Export only the pinned primary.
    "${gpg_cmd[@]}" --import-options import-minimal --import "$tmp/keys" || return 1
    "${gpg_cmd[@]}" --export "$apt_signer" >"$tmp/frr.gpg" || return 1
    [[ -s $tmp/frr.gpg ]] || return 1
    local found
    found=$("${gpg_cmd[@]}" --with-colons --show-keys "$tmp/frr.gpg" |
        awk -F: '$1=="pub"{p=1;next} p && $1=="fpr"{print $10;p=0}') || return 1
    [[ $found == "$apt_signer" ]] || return 1
    mkdir -p "$tmp/parts" "$tmp/lists/partial" || return 1
    for source in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        [[ -f $source ]] || continue
        ln -s "$source" "$tmp/parts/" || return 1
    done
    # Never follow a matching system source link on write.
    (set -C; printf 'deb [arch=%s signed-by=%s/frr.gpg] https://deb.frrouting.org/frr %s frr-10\n' \
        "$arch" "$tmp" "$codename" >"$tmp/parts/firewall404-frr.list") || return 1
    chmod 755 "$tmp" "$tmp/parts" "$tmp/lists" || return 1
    chmod 644 "$tmp/frr.gpg" "$tmp/parts/firewall404-frr.list" || return 1
    apt_opts=(-o "Dir::Etc::sourceparts=$tmp/parts" -o "Dir::State::lists=$tmp/lists"
        -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false)
}

rpm_frr() {
    local tmp=$1 el=${release%%.*} sum base key fp
    case $el in
        8) sum=7735639d9426445117df25f41565a7136bd1eb34c68c659e7ab06885875097ed ;;
        9) sum=37eb58285db804d839073627496c08c449a9619dadbd13dfd354f713f7a26f95 ;;
        10) sum=b94b269c347dbc659c4e8fced2b7e7bff199d97ae15b37dd82762af47749d9ad ;;
        *) return 1 ;;
    esac
    base=https://rpm.frrouting.org/repo
    key=$tmp/vendor.asc
    fetch_https "$base/frr-10-repo.el$el.noarch.rpm" "$tmp/repo.rpm" || return 1
    printf '%s  %s\n' "$sum" "$tmp/repo.rpm" | sha256sum --check --strict - || return 1
    # Only extract the pinned public key. Do not run the repository RPM's scripts.
    rpm2cpio "$tmp/repo.rpm" | cpio --quiet -i --to-stdout './etc/pki/rpm-gpg/RPM-GPG-KEY-FRR' >"$key" || return 1
    fp=$(gpg --batch --no-options --homedir "$tmp/gnupg" --with-colons --show-keys "$key" |
        awk -F: '$1=="pub"{p=1;next} p && $1=="fpr"{print $10;p=0}') || return 1
    [[ $fp == 7AB8AC624CBA356CB6216D48F66B5A9140673A87 ]] || return 1
    # Some RPM versions reject the original armored export. Keep the
    # verified primary key and its valid binding signatures in a clean keyring.
    local -a gpg_cmd=(gpg --batch --no-options --homedir "$tmp/gnupg" --no-autostart)
    "${gpg_cmd[@]}" --import "$key" || return 1
    key=$tmp/frr.asc
    "${gpg_cmd[@]}" --armor --export-options export-minimal --export "$fp" >"$key" || return 1
    [[ -s $key ]] || return 1
    dnf_opts+=("--repofrompath=fw404-frr,$base/el$el/frr10" "--repofrompath=fw404-yang,$base/el$el/extras"
        --setopt=fw404-frr.includepkgs=frr '--setopt=fw404-yang.includepkgs=libyang*,librtr*'
        --setopt=fw404-frr.gpgcheck=1 --setopt=fw404-yang.gpgcheck=1
        "--setopt=fw404-frr.gpgkey=file://$key" "--setopt=fw404-yang.gpgkey=file://$key")
}

upstream_frr() (
    local tmp target
    local -a prerequisites=()
    command -v curl >/dev/null || prerequisites+=(curl)
    if [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then prerequisites+=(ca-certificates); fi
    if [[ $format == deb ]]; then
        command -v gpg >/dev/null || prerequisites+=(gpg)
    else
        command -v gpg >/dev/null || prerequisites+=(gnupg2)
        command -v rpm2cpio >/dev/null || prerequisites+=(rpm)
        command -v cpio >/dev/null || prerequisites+=(cpio)
    fi
    if (( ${#prerequisites[@]} )); then install_packages "${prerequisites[@]}" || return 2; fi
    tmp=$(mktemp -d /var/tmp/firewall404-frr.XXXXXXXX) || return 2
    trap 'rm -rf -- "$tmp"' EXIT
    mkdir -m 700 "$tmp/gnupg" || return 2
    if [[ $format == deb ]]; then apt_frr "$tmp" || return 2
    else rpm_frr "$tmp" || return 2; fi
    refresh_catalog || return 2
    target=$(candidate frr 10) || return $?
    guarded_install routing "$target"
)

has_existing_state() {
    local id=$1 name=${pkg[$1]} service=${stock[$1]-} location file
    package_exists "$name" && return 0
    case $id in
        routing) location=/etc/frr ;;
        inspection) location=/etc/suricata ;;
        vpn) location=/etc/wireguard ;;
        pptp) location=/etc/ppp/options.pptp ;;
        l2tp) location=/etc/xl2tpd ;;
        ike)
            location=/etc/strongswan
            for file in /etc/ipsec.conf /etc/ipsec.secrets /etc/strongswan.conf /etc/swanctl /etc/strongswan.d /usr/lib/ipsec/charon /usr/libexec/strongswan/charon; do
                [[ -e $file || -L $file ]] && return 0
            done
            systemctl is-active --quiet strongswan-starter.service && return 0
            [[ -e /etc/systemd/system/strongswan-starter.service || -L /etc/systemd/system/strongswan-starter.service ]] && return 0
            ;;
        modem|pppoe) location=/etc/ppp ;;
        uplink) location=/etc/NetworkManager ;;
        services) location=/etc/dnsmasq.conf ;;
        keepalived) location=/etc/keepalived ;;
        conntrackd) location=/etc/conntrackd ;;
    esac
    if [[ $id == services && ( -d /etc/dnsmasq.d || -L /etc/dnsmasq.d ) ]]; then return 0; fi
    if [[ -n $service && ( -e /etc/default/$service || -e /etc/sysconfig/$service ) ]]; then return 0; fi
    [[ -e $location || -L $location || -e ${binary[$id]} || -L ${binary[$id]} ]] && return 0
    if [[ -n $service ]]; then
        for location in /etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
            [[ -e $location/$service.service || -L $location/$service.service || -d $location/$service.service.d ]] && return 0
        done
        systemctl is-active --quiet "$service.service" && return 0
        [[ -e /etc/init.d/$service ]] && return 0
    fi
    return 1
}

# Ubuntu may confine FRR to /run/frr. Only extend an unused, vendor-provided
# local include on a NEW install. Never edit a profile or replace site policy.
frr_apparmor() {
    local profile file dir=/etc/apparmor.d/local rules=/usr/lib/firewall404/frr-local
    [[ $distro == ubuntu && -r /sys/module/apparmor/parameters/enabled ]] || return 0
    [[ $(< /sys/module/apparmor/parameters/enabled) == Y ]] || return 0
    local -a profiles=()
    for profile in bgpd ospfd; do
        [[ -f /etc/apparmor.d/$profile ]] || continue
        grep -Fq "<local/$profile>" "/etc/apparmor.d/$profile" || return 1
        file=$dir/$profile
        [[ ! -L $dir && ! -L $file ]] || return 1
        if [[ -e $file ]]; then
            [[ -f $file && -O $file && $(stat -c %h "$file") == 1 ]] || return 1
            if grep -Eq '^[[:space:]]*([^#[:space:]]|#include)' "$file"; then return 1; fi
        fi
        profiles+=("$profile")
    done
    if (( ${#profiles[@]} )); then
        command -v apparmor_parser >/dev/null && [[ -s $rules ]] || return 1
        [[ -d $dir ]] || mkdir -m 755 "$dir" || return 1
        for profile in "${profiles[@]}"; do
            { printf '\n'; cat "$rules"; } >>"$dir/$profile" || return 1
            apparmor_parser -r "/etc/apparmor.d/$profile" || return 1
        done
    fi
    return 0
}

# Only mask a previously absent distribution unit. Leave this guard across
# reboots so presets and package upgrades cannot start a second daemon.
guarded_install() {
    local id=$1 target=$2 service=${stock[$1]-} rc=0 extra
    local -a packages=("$target")
    has_existing_state "$id" && return 3
    if [[ $id == ike && $format == deb ]]; then
        extra=$(candidate strongswan-charon '') || return $?
        packages+=("$extra")
        systemctl mask strongswan-starter.service || return 4
        [[ $(readlink /etc/systemd/system/strongswan-starter.service) == /dev/null ]] || return 4
    elif [[ ( $id == l2tp || $id == pptp ) && ! -x /usr/sbin/pppd ]]; then
        extra=$(candidate ppp '') || return $?
        packages+=("$extra")
    fi
    if [[ -n $service ]]; then
        systemctl mask "$service.service" || return 4
        [[ $(readlink "/etc/systemd/system/$service.service") == /dev/null ]] || return 4
    fi
    install_packages "${packages[@]}" || rc=2
    if [[ $id == ike && $format == deb ]] && systemctl is-active --quiet strongswan-starter.service; then return 4; fi
    if [[ -n $service ]]; then
        if systemctl is-active --quiet "$service.service" || [[ $(readlink "/etc/systemd/system/$service.service") != /dev/null ]]; then
            echo "Unexpected state for $service.service. Inspect the service before continuing." >&2
            return 4
        fi
        if (( rc != 0 )) && ! package_exists "${pkg[$id]}" && [[ ! -e ${binary[$id]} ]]; then
            systemctl unmask "$service.service" || return 4
        fi
    fi
    if (( rc == 0 )) && [[ $id == routing ]]; then frr_apparmor || return 7; fi
    return "$rc"
}

install_module() {
    local id=$1 major='' target url answer rc
    has_existing_state "$id" && return 3
    case $id in
        routing) major=10 ;;
        inspection) major=8 ;;
        vpn) wireguard_kernel || return 1 ;;
    esac
    if target=$(candidate "${pkg[$id]}" "$major"); then
        guarded_install "$id" "$target"
        return $?
    else
        rc=$?
    fi
    (( rc == 1 )) && [[ $id == routing ]] || return "$rc"
    url=$(frr_source) || return 1
    printf 'No native FRR 10 candidate. Add the official FRR repository for this transaction?\n%s\n' "$url"
    if [[ $format == deb ]]; then
        echo "APT signing fingerprint: $apt_signer"
        echo 'This key signs the APT indexes and is in the official bundle, but is missing from the FRR web page key list.'
    else
        echo 'RPM signing fingerprint: 7AB8AC624CBA356CB6216D48F66B5A9140673A87'
    fi
    echo 'Requires a verified signing key and may install verification tools and libraries.'
    if [[ $format == rpm ]]; then echo 'DNF may retain the verified RPM signing key in its key database.'; fi
    read -r -p '1) Accept   0) Decline [0]: ' answer || return 5
    [[ $answer == 1 ]] || return 5
    upstream_frr
}

run_modules() {
    local id rc catalog=new
    local -x LC_ALL=C
    module_menu || die "Module selection cancelled"
    for id in "${module_ids[@]}"; do
        [[ -n ${selected[$id]-} && ${module_status[$id]} != installed ]] || continue
        if has_existing_state "$id"; then
            rc=3
        else
            if [[ $catalog == new ]]; then
                if refresh_catalog; then catalog=ready; else catalog=failed; fi
            fi
            if [[ $catalog == failed ]]; then rc=2
            elif install_module "$id"; then
                if module_ready "$id"; then rc=0; else rc=6; fi
            else rc=$?; fi
        fi
        case $rc in
            0) module_status[$id]=installed ;;
            1) module_status[$id]='unsupported on this distro' ;;
            2) module_status[$id]='installation failed (check network, repository, signatures and package logs)' ;;
            3) module_status[$id]='skipped (existing installation, configuration or service conflict)' ;;
            4) die "Stock service protection failed for ${label[$id]}" ;;
            5) module_status[$id]='repository declined' ;;
            7) module_status[$id]='installed, check AppArmor site policy before use' ;;
            *) module_status[$id]='installation failed (binary, version or kernel check)' ;;
        esac
        if [[ $id == uplink && $rc == 0 ]]; then
            echo 'NetworkManager stays masked. Review device ownership from the console before enabling it. See docs/installation.md.'
        fi
        if (( rc == 2 || rc == 6 || rc == 7 )); then module_failure=1; fi
        printf '%s: %s\n' "${label[$id]}" "${module_status[$id]}"
    done
}
module_report() {
    local id
    for id in "${module_ids[@]}"; do printf '  %-15s %s\n' "${label[$id]}" "${module_status[$id]}"; done
}
