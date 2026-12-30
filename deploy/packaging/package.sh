#!/bin/sh
set -eu
case "$ARCH" in
    amd64) rpm_arch=x86_64 ;;
    arm64) rpm_arch=aarch64 ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

VERSION=$(sh deploy/packaging/version.sh)
export VERSION
out=${DIST_DIR:-dist}
mkdir -p "$out"
cp bin/THIRD-PARTY-NOTICES.txt "$out/THIRD-PARTY-NOTICES.$ARCH.txt"
deb="firewall404_${VERSION}-1_${ARCH}.deb"
rpm="firewall404-${VERSION}-1.${rpm_arch}.rpm"
"$NFPM" package --config deploy/packaging/nfpm.yaml --packager deb --target "$out/$deb"
"$NFPM" package --config deploy/packaging/nfpm.yaml --packager rpm --target "$out/$rpm"
(cd "$out" && sha256sum "$deb" "$rpm" > "SHA256SUMS.$ARCH")
