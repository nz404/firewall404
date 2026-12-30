#!/bin/sh
set -eu
case "$ARCH" in
    amd64) rpm_arch=x86_64 ;;
    arm64) rpm_arch=aarch64 ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

VERSION=$(sh deploy/packaging/version.sh)
export VERSION
# The standalone installer and both native formats must enforce the same checks.
{
    echo '#!/usr/bin/env bash'
    echo 'set -eu'
    echo 'die() { echo "Firewall 404: $*" >&2; exit 1; }'
    sed -n '/^# BEGIN packaged host check$/,/^# END packaged host check$/p' install.sh
} > bin/preinstall.sh
grep -qx 'check_host' bin/preinstall.sh
commit=$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)
if [ "$commit" != unknown ] && [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    commit="$commit+local"
fi
printf '%s\n' "$commit" > bin/BUILD-COMMIT
out=${DIST_DIR:-dist}
mkdir -p "$out"
cp bin/THIRD-PARTY-NOTICES.txt "$out/THIRD-PARTY-NOTICES.$ARCH.txt"
deb="firewall404_${VERSION}-1_${ARCH}.deb"
rpm="firewall404-${VERSION}-1.${rpm_arch}.rpm"
"$NFPM" package --config deploy/packaging/nfpm.yaml --packager deb --target "$out/$deb"
"$NFPM" package --config deploy/packaging/nfpm.yaml --packager rpm --target "$out/$rpm"
(cd "$out" && sha256sum "$deb" "$rpm" > "SHA256SUMS.$ARCH")
