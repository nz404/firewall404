#!/usr/bin/env bash
# Mocks are invoked indirectly by the sourced installer.
# shellcheck disable=SC2329
# Offline tests. No root, network or changes to the host package database.
set -euo pipefail
export LC_ALL=C
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_rc() {
    local want=$1 rc=0
    shift
    "$@" || rc=$?
    [[ $rc == "$want" ]] || fail "expected $want got $rc: $*"
}
format=deb
arch=amd64
rpm_arch=x86_64
distro=debian
release=12
codename=bookworm
# shellcheck source=deploy/modules.sh
source deploy/modules.sh
module_ready() { return 1; }
module_scan
module_menu <<< '' >/dev/null
(( ${#selected[@]} == 0 ))
module_menu <<< $'999\n1 3 3 6' >/dev/null
[[ ${#selected[@]} == 3 && ${selected[routing]} && ${selected[vpn]} && ${selected[conntrackd]} ]]
module_menu <<< 8 >/dev/null
[[ ${#selected[@]} == 1 && ${selected[uplink]} && ${pkg[uplink]} == network-manager ]]
module_menu <<< 13 >/dev/null
[[ ${selected[modem]} == 1 && ${pkg[modem]} == ppp ]]
module_menu <<< 12 >/dev/null
[[ ${#selected[@]} == 1 && ${selected[pptp]} && ${pkg[pptp]} == pptp-linux ]]
module_menu <<< 10 >/dev/null
[[ ${#selected[@]} == 1 && ${selected[l2tp]} && ${pkg[l2tp]} == xl2tpd ]]
module_menu <<< 11 >/dev/null
[[ ${#selected[@]} == 2 && ${selected[l2tp]} && ${selected[ike]} && ${pkg[ike]} == strongswan-swanctl ]]
module_menu <<< 9 >/dev/null
[[ ${#selected[@]} == 1 && ${selected[pppoe]} && ${pkg[pppoe]} == ppp ]]
module_menu <<< 7 >/dev/null
(( ${#selected[@]} == 6 ))
[[ $(frr_source) == *'bookworm frr-10' ]]
distro=ubuntu release=24.04 codename=noble arch=arm64
[[ $(frr_source) == *'noble frr-10' ]]
distro=rocky release=9.6
expect_rc 1 frr_source
arch=amd64
[[ $(frr_source) == *el9/* ]]
distro=fedora
expect_rc 1 frr_source
distro=debian release=12 codename=bookworm

apt-cache() {
    case $2 in
        frr) echo '       frr | 8.4.4-1 | distro' ;;
        suricata) echo 'suricata | 1:8.0.3-1 | distro' ;;
        dnsmasq-base) echo 'dnsmasq-base | 2.91-1 | distro' ;;
        keepalived) return 42 ;;
    esac
}
expect_rc 1 candidate frr 10
expect_rc 2 candidate keepalived ''
[[ $(candidate suricata 8) == 'suricata=1:8.0.3-1' ]]
(
    # Exercise DNF in this subshell and keep APT for the following checks.
    # shellcheck disable=SC2030
    format=rpm
    dnf() {
        case $catalog_state in
            ready) echo 'frr.x86_64 10.3.1-2.el10 appstream' ;;
            missing) echo 'Error: No matching Packages to list'; return 1 ;;
            offline) echo 'Cannot download repomd.xml' >&2; return 1 ;;
        esac
    }
    catalog_state=ready
    [[ $(candidate frr 10) == frr-10.3.1-2.el10.x86_64 ]]
    catalog_state=missing
    expect_rc 1 candidate frr 10
    catalog_state=offline
    expect_rc 2 candidate frr 10 2>/dev/null
)
# Ensure an optional failure cannot be mistaken for a completed install.
has_existing_state() { return 1; }
refresh_catalog() { return 0; }
guarded_install() { echo "$1 $2" >>"$scratch/transactions"; }
upstream_frr() { echo approved >>"$scratch/consent"; }
wireguard_kernel() { return 1; }
module_ready() { [[ $1 == services || $1 == inspection ]]; }
run_modules <<< $'7\n0' >"$scratch/menu"
[[ ! -e $scratch/consent && ${module_status[routing]} == 'repository declined' ]]
[[ ${module_status[vpn]} == 'unsupported on this distro' ]]
[[ ${module_status[keepalived]} == 'installation failed'* && $module_failure == 1 ]]
[[ ${module_status[services]} == installed && ${module_status[inspection]} == installed ]]
grep -qx 'services dnsmasq-base=2.91-1' "$scratch/transactions"
install_module routing <<<1 >/dev/null
grep -qx approved "$scratch/consent"
(
    # shellcheck disable=SC2317
    has_existing_state() { return 0; }
    expect_rc 3 install_module services
)
(
    refresh_catalog() { return 1; }
    run_modules <<<1 >/dev/null
    [[ ${module_status[routing]} == 'installation failed'* ]]
)

# Exercise core diagnostics without running a package manager.
sed -n '/^core_dependencies() {/,/^}/p' install.sh > "$scratch/core"
(
    # shellcheck source=/dev/null
    source "$scratch/core"
    # shellcheck disable=SC2317
    die() { echo "$*" >&2; exit 42; }
    export source_build=no
    # Used by core_dependencies extracted from install.sh.
    # shellcheck disable=SC2034
    as_root=()
    # shellcheck disable=SC2317
    apt-get() { [[ $* == *update && $repo_ok == yes ]]; }
    # shellcheck disable=SC2317
    apt-cache() {
        if [[ $2 == nftables ]]; then echo 'Candidate: (none)'
        else echo 'Candidate: 1.0'; fi
    }
    repo_ok=no
    (core_dependencies) 2>"$scratch/network" && fail 'expected APT refresh failure'
    grep -q 'repository refresh failed' "$scratch/network"
    repo_ok=yes
    (core_dependencies) 2>"$scratch/missing" && fail 'expected missing nftables'
    grep -q 'Unsupported distro: missing core packages: nftables' "$scratch/missing"
)

# Confirm the persistent guard comes first, without touching systemd.
(
    # shellcheck source=deploy/modules.sh
    source deploy/modules.sh
    has_existing_state() { return 1; }
    systemctl() {
        case $1 in
            mask) printf 'mask %s\n' "$2" >>"$scratch/order" ;;
            is-active) return 3 ;;
            *) return 1 ;;
        esac
    }
    readlink() { echo /dev/null; }
    install_packages() { echo "install $1" >>"$scratch/order"; }
    guarded_install keepalived keepalived=2
    [[ $(cat "$scratch/order") == $'mask keepalived.service\ninstall keepalived=2' ]]
)

# Use only the actual presentation and readiness functions with mocked systemd.
sed -n '/^core_ready() {/,/^}/p; /^title() {/,/^}/p' deploy/activate.sh > "$scratch/check"
# shellcheck source=/dev/null
source "$scratch/check"
systemctl() {
    if [[ $1 == is-active ]]; then [[ $3 != "$down" ]]; return; fi
    if [[ $4 == SubState ]]; then echo running; else echo 313; fi
}
# shellcheck disable=SC2317
ss() { echo 'LISTEN users:(("firewall404",pid=313,fd=7))'; }
runuser() { return 0; }
down=firewall404d.service
expect_rc 1 core_ready
down=firewall404.service
expect_rc 1 core_ready
down=''
core_ready
ss() { echo 'LISTEN unrelated pid=320,'; }
expect_rc 1 core_ready
[[ $(title) == 'Firewall 404' ]]
grep -Fq "cat <<'FIREWALL404'" deploy/activate.sh
if [[ $(uname -s) == Linux ]] && command -v script >/dev/null; then
    echo 'title' >> "$scratch/check"
    script -qec "stty cols 120; bash '$scratch/check'" /dev/null | tr -d '\r' > "$scratch/banner"
    [[ $(wc -l < "$scratch/banner") == 8 ]]
    grep -q '^8888888888 d8b' "$scratch/banner"
    script -qec "stty cols 80; bash '$scratch/check'" /dev/null | tr -d '\r' | grep -qx 'Firewall 404'
fi
test -s deploy/packaging/postinstall.sh
if grep -Eq '(^|[[:space:]])(apt|apt-get|dnf)([[:space:]]|$)' deploy/packaging/postinstall.sh; then
    fail "package manager in postinstall"
fi
echo 'Activation tests passed'
