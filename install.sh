#!/usr/bin/env bash
set -euo pipefail
umask 022

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: bash install.sh --fingerprint HEX [--ssh-port PORT]
       bash install.sh --fingerprint HEX --verify PACKAGE
       bash install.sh --source [--ssh-port PORT]
  --fingerprint  Trusted 40-digit GPG fingerprint from an independent source.
  --verify   Verify a downloaded package and its signed manifest without installing.
  Default    Verify and install the latest signed GitHub release, then activate.
  --source   Build this checkout with Make and nFPM as an unprivileged user.
  --ssh-port Protect an additional SSH TCP port on the first installation.
HELP
}

source_build=no
fingerprint=
verify_file=
activate=()
while (($#)); do
    case $1 in
        --source) source_build=yes ;;
        --fingerprint)
            [[ ${2:-} =~ ^[A-Fa-f0-9]{40}$ ]] || die "Expected a full signing key fingerprint"
            fingerprint=${2^^}
            shift ;;
        --verify)
            [[ -n ${2:-} ]] || die "Expected a release package path"
            verify_file=$2
            shift ;;
        --ssh-port)
            if [[ ! ${2:-} =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 65535 )); then die "Invalid SSH port"; fi
            activate=(--ssh-port "$2")
            shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

if [[ $source_build == yes ]]; then
    (( EUID != 0 )) || die "Run --source without sudo. Only installation needs root."
    [[ -z $verify_file && -z $fingerprint ]] || die "Do not combine --source with release verification"
else
    [[ -n $fingerprint ]] || die "Supply --fingerprint with the publisher fingerprint verified independently"
    if [[ -n $verify_file ]]; then command -v gpg >/dev/null || die "Verification needs gpg"; fi
fi

if [[ -z $verify_file ]]; then
# BEGIN packaged host check
# Also used as the native package pre-install script. No writes or network.
check_host() {
    local ID='' VERSION_ID='' VERSION_CODENAME='' major kernel init
    [[ $(uname -s) == Linux && -r /etc/os-release ]] || die "Unsupported distro: Linux with /etc/os-release required"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ $VERSION_ID =~ ^[0-9]+([.][0-9]+)*$ ]] || die "Unsupported distro: missing or invalid VERSION_ID"
    major=${VERSION_ID%%.*}
    case "$ID" in
        debian) (( major >= 11 )) || die "Unsupported distro: Debian $VERSION_ID (APT 2.2 required)"
            format=deb; manager=apt-get ;;
        ubuntu) (( major >= 22 )) || die "Unsupported distro: Ubuntu $VERSION_ID (APT 2.2 required)"
            format=deb; manager=apt-get ;;
        rocky|almalinux|rhel|centos|ol|fedora)
            (( major >= 8 )) || die "Unsupported distro: $ID $VERSION_ID (DNF required)"
            format=rpm; manager=dnf ;;
        *) die "Unsupported distro: $ID $VERSION_ID (need APT or DNF on a supported Linux release)" ;;
    esac
    case $(uname -m) in
        x86_64|amd64) arch=amd64; rpm_arch=x86_64 ;;
        aarch64|arm64) arch=arm64; rpm_arch=aarch64 ;;
        *) die "Unsupported distro architecture: $(uname -m). Need x86_64 or aarch64" ;;
    esac
    kernel=$(uname -r)
    if ! [[ $kernel =~ ^([0-9]+)\.([0-9]+) ]] || (( BASH_REMATCH[1] < 4 || (BASH_REMATCH[1] == 4 && BASH_REMATCH[2] < 18) )); then
        die "Unsupported kernel $kernel: nftables NAT requires Linux 4.18 or newer"
    fi
    [[ -d /run/systemd/system && -r /proc/1/comm && $(< /proc/1/comm) == systemd ]] ||
        die "Unsupported distro: systemd must be PID 1"
    command -v systemctl >/dev/null || die "Unsupported distro: missing systemctl"
    init=$(systemctl show --value -p Version) || die "Unable to contact systemd"
    [[ $init =~ ^[0-9]+ ]] || die "Unable to determine systemd version"
    (( BASH_REMATCH[0] >= 239 )) || die "Unsupported systemd version $init. Need 239 or newer."
    command -v "$manager" >/dev/null || die "Unsupported distro: missing $manager"
    if [[ $format == deb ]]; then
        command -v dpkg >/dev/null || die "Unsupported distro: missing dpkg"
        [[ $(dpkg --print-architecture) == "$arch" ]] || die "Unsupported distro: incompatible dpkg architecture (need $arch)"
    else
        command -v rpm >/dev/null || die "Unsupported distro: missing rpm"
        [[ $(rpm --eval '%{_arch}') == "$rpm_arch" ]] || die "Unsupported distro: incompatible RPM architecture (need $rpm_arch)"
    fi
    printf 'Host: %s %s, %s, Linux %s, systemd %s\n' "$ID" "$VERSION_ID" "$arch" "$kernel" "$init"
    distro=$ID
    release=$VERSION_ID
    codename=$VERSION_CODENAME
    export distro release codename
}
check_host
# END packaged host check
as_root=()
if (( EUID != 0 )); then
    command -v sudo >/dev/null || die "Run from an account with sudo access"
    as_root=(sudo)
fi

# A successful metadata refresh is required before diagnosing a missing package.
core_dependencies() {
    local name info candidate_re='Candidate:[[:space:]]+[^[:space:](]'
    local -a required=(nftables bash systemd util-linux coreutils sed grep) missing=() bootstrap=()
    if [[ $format == deb ]]; then
        required+=(iptables iproute2)
        command -v apt-cache >/dev/null || die "Unsupported distro: missing apt-cache"
        "${as_root[@]}" apt-get -o APT::Update::Error-Mode=any update ||
            die "APT repository refresh failed. Check network, sources and signatures."
    else
        required+=(iptables-nft iproute gawk)
        "${as_root[@]}" dnf -q --refresh --setopt='*.skip_if_unavailable=False' makecache ||
            die "DNF repository refresh failed. Check network, sources and signatures."
    fi
    if [[ $source_build == no ]]; then
        if ! command -v curl >/dev/null; then bootstrap+=(curl); fi
        if [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then bootstrap+=(ca-certificates); fi
        if ! command -v gpg >/dev/null; then
            if [[ $format == deb ]]; then bootstrap+=(gpg); else bootstrap+=(gnupg2); fi
        fi
    else
        for name in make git; do
            command -v "$name" >/dev/null || bootstrap+=("$name")
        done
        if ! command -v go >/dev/null; then
            if [[ $format == deb ]]; then bootstrap+=(golang-go); else bootstrap+=(golang); fi
        fi
    fi
    for name in "${required[@]}" "${bootstrap[@]}"; do
        if [[ $format == deb ]]; then
            info=$(LC_ALL=C apt-cache policy "$name") || die "APT repository query failed for $name"
            [[ $info =~ $candidate_re ]] || missing+=("$name")
        else
            if rpm -q "$name" >/dev/null 2>&1; then continue; fi
            if ! info=$(LC_ALL=C "${as_root[@]}" dnf -q --cacheonly list --available "$name" 2>&1); then
                case $info in
                    *"No matching"*|*"No matches"*) missing+=("$name") ;;
                    *) die "DNF repository query failed for $name: $info" ;;
                esac
            fi
        fi
    done
    (( ${#missing[@]} == 0 )) || die "Unsupported distro: missing core packages: ${missing[*]}"
    if (( ${#bootstrap[@]} )); then
        if [[ $format == deb ]]; then
            "${as_root[@]}" apt-get --no-remove install -y "${bootstrap[@]}"
        else
            "${as_root[@]}" dnf install -y "${bootstrap[@]}"
        fi
    fi
}
core_dependencies
fi

work=$(mktemp -d /tmp/firewall404-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
verify_manifest() {
    local dir=$1 signer
    local -a verifier=(gpg --no-options --batch --homedir "$work/keys" --no-autostart)
    mkdir -m 0700 "$work/keys"
    "${verifier[@]}" --dearmor -o "$work/signing.gpg" -- "$dir/firewall404.asc"
    # Use only the downloaded keyring. Require exactly one valid signature
    # from the independently pinned primary key. Never alter user keyrings.
    signer=$("${verifier[@]}" --no-default-keyring --keyring "$work/signing.gpg" \
        --no-auto-key-retrieve --status-fd 1 --verify -- "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS" |
        awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3 }
             $2 ~ /^(EXPKEYSIG|EXPSIG|REVKEYSIG|BADSIG|ERRSIG)$/ { exit 1 }') ||
        die "Release signature verification failed"
    [[ $signer == "$fingerprint" ]] || die "Unexpected release signer"
}

version='[0-9]+[.][0-9]+[.][0-9]+-1'
if [[ -n $verify_file ]]; then
    [[ -f $verify_file && ! -L $verify_file ]] || die "Expected a regular package file"
    asset=${verify_file##*/}
    [[ $asset =~ ^firewall404_${version}_(amd64|arm64)[.]deb$ || $asset =~ ^firewall404-${version}[.](x86_64|aarch64)[.]rpm$ ]] ||
        die "Unexpected package name"
    dir=$(dirname -- "$verify_file")
    verify_manifest "$dir"
    digest=$(awk -v name="$asset" '$2 == name {print $1}' "$dir/SHA256SUMS")
    [[ $digest =~ ^[0-9a-fA-F]{64}$ ]] || die "Missing or duplicate checksum"
    (cd -- "$dir" && printf '%s  %s\n' "$digest" "$asset" | sha256sum --check --strict -)
    exit 0
fi

if [[ $source_build == yes ]]; then
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
    for tool in go make git; do
        command -v "$tool" >/dev/null || die "Missing $tool"
    done
    make tools
    make packages ARCH="$arch" NFPM="$PWD/bin/tools/nfpm" DIST_DIR="$work"
    manifest="$work/SHA256SUMS.$arch"
else
    command -v curl >/dev/null || die "Install curl and ca-certificates"
    base=https://github.com/nz404/firewall404/releases/latest/download
    download() {
        curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 3 --connect-timeout 15 --max-time 300 --output "$work/$1" "$base/$1" ||
            die "Download failed: $1. Check GitHub Releases or use --source."
    }
    download firewall404.asc
    download SHA256SUMS
    download SHA256SUMS.asc
    verify_manifest "$work"
    manifest="$work/SHA256SUMS"
fi

if [[ $format == deb ]]; then
    pattern="^firewall404_${version}_${arch}[.]deb$"
else
    pattern="^firewall404-${version}[.]${rpm_arch}[.]rpm$"
fi
# Only a single canonical basename is allowed. Never feed arbitrary paths to sha256sum.
entry=$(awk -v re="$pattern" '$2 ~ re {
    if (NF != 2 || length($1) != 64 || $1 ~ /[^a-fA-F0-9]/) exit 1
    print $1, $2
    count++
} END { if (count != 1) exit 1 }' "$manifest") || die "Missing or invalid checksum for $format/$arch"
read -r digest asset <<< "$entry"
[[ $asset =~ $pattern ]] || die "Unexpected asset name"
if [[ $source_build == no ]]; then download "$asset"; fi
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum --check --strict -)
package="$work/$asset"
case $format in
    deb)
        [[ $(dpkg-deb -f "$package" Package) == firewall404 &&
           $(dpkg-deb -f "$package" Architecture) == "$arch" &&
           $(dpkg --print-architecture) == "$arch" ]] || die "Incompatible DEB"
        "${as_root[@]}" apt-get --no-remove install -y "$package"
        ;;
    rpm)
        [[ $(rpm -qp --qf '%{NAME}.%{ARCH}' "$package") == "firewall404.$rpm_arch" ]] ||
            die "Incompatible RPM"
        "${as_root[@]}" dnf install -y "$package"
        ;;
esac
if (( EUID != 0 )) && [[ -n ${SSH_CONNECTION:-} ]]; then
    as_root+=(--preserve-env=SSH_CONNECTION)
fi
"${as_root[@]}" /usr/sbin/firewall404-activate "${activate[@]}"
