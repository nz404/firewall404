#!/usr/bin/env bash
set -euo pipefail
umask 022

die() { printf 'Firewall 404: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: bash install.sh [--source] [--ssh-port PORT]
  Default    Install the latest stable GitHub release and activate both services.
  --source   Build this checkout with Make and nFPM as an unprivileged user.
  --ssh-port Protect an additional SSH TCP port on the first installation.
HELP
}

source_build=no
activate=()
while (($#)); do
    case $1 in
        --source) source_build=yes ;;
        --ssh-port)
            if [[ ! ${2:-} =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 65535 )); then die "Invalid SSH port"; fi
            activate=(--ssh-port "$2")
            shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

[[ -r /etc/os-release && -d /run/systemd/system ]] || die "Linux with systemd is required"
# shellcheck source=/dev/null
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) format=deb; manager=apt-get ;;
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" fedora "*) format=rpm; manager=dnf ;;
    *) die "Unsupported Linux distribution: ${ID:-unknown}" ;;
esac
case $(uname -m) in
    x86_64|amd64) arch=amd64; rpm_arch=x86_64 ;;
    aarch64|arm64) arch=arm64; rpm_arch=aarch64 ;;
    *) die "Unsupported CPU: $(uname -m)" ;;
esac
command -v "$manager" >/dev/null || die "Missing $manager"
as_root=()
if (( EUID != 0 )); then
    command -v sudo >/dev/null || die "Run from an account with sudo access"
    as_root=(sudo)
fi

work=$(mktemp -d /tmp/firewall404-install.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
if [[ $source_build == yes ]]; then
    (( EUID != 0 )) || die "Run --source without sudo. Only installation needs root."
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
    download SHA256SUMS
    manifest="$work/SHA256SUMS"
fi

version='[0-9]+[.][0-9]+[.][0-9]+-1'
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
"${as_root[@]}" /usr/sbin/firewall404-activate "${activate[@]}"
