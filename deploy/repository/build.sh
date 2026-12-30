#!/usr/bin/env bash
# Run in a clean checkout after both architectures have been packaged.
set -euo pipefail
set +x
export LC_ALL=C
version=$(cat internal/identity/VERSION)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ $SIGNING_FINGERPRINT =~ ^[A-F0-9]{40}$ ]]
work=$(mktemp -d)
export GNUPGHOME="$work/gpg"
mkdir -m 700 "$GNUPGHOME" "$work/rpmdb"
cleanup() {
    gpgconf --kill all || true
    rm -rf -- "$work"
}
trap cleanup EXIT
printf '%s' "$SIGNING_KEY_B64" | base64 --decode | gpg --batch --import
unset SIGNING_KEY_B64
actual=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1=="sec"{primary=1} primary && $1=="fpr"{print $10; primary=0}')
[[ $actual == "$SIGNING_FINGERPRINT" ]] || { echo 'Unexpected signing key' >&2; exit 1; }
mkdir site
gpg --batch --armor --export "$actual" > site/firewall404.asc
gpg --batch --export "$actual" > "$work/public.gpg"
rpmkeys --dbpath "$work/rpmdb" --import site/firewall404.asc
sign() {
    gpg --batch --pinentry-mode error --local-user "$actual" --digest-algo SHA256 --armor --detach-sign "$1"
    gpgv --keyring "$work/public.gpg" "$1.asc" "$1"
}

suite=site/apt/dists/stable
for arch in amd64 arm64; do
    case $arch in
        amd64) cpu=x86_64 ;;
        arm64) cpu=aarch64 ;;
    esac
    deb="firewall404_$version-1_$arch.deb"
    rpm="firewall404-$version-1.$cpu.rpm"
    [[ $(dpkg-deb -f "dist/$deb" Package) == firewall404 ]]
    [[ $(dpkg-deb -f "dist/$deb" Version) == "$version-1" ]]
    [[ $(dpkg-deb -f "dist/$deb" Architecture) == "$arch" ]]
    [[ $(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "dist/$rpm") == "$rpm" ]]
    rpmsign --define "_gpg_name $actual" --define "__gpg /usr/bin/gpg" \
        --define "_gpg_digest_algo sha256" --addsign "dist/$rpm"
    rpmkeys --dbpath "$work/rpmdb" --checksig --verbose "dist/$rpm" > "$work/check"
    grep -Ei 'RSA/SHA(256|384|512) Signature.*: OK' "$work/check"
    # Compare both payloads with the notices generated from this architecture's ELF files.
    notices=usr/share/doc/firewall404/THIRD-PARTY-NOTICES.txt
    expected="dist/THIRD-PARTY-NOTICES.$arch.txt"
    grep -Fq 'github.com/pquerna/otp ' "$expected"
    grep -Fq ' / NOTICE =====' "$expected"
    grep -Fq ' / LICENSE-3RD-PARTY.md =====' "$expected"
    dpkg-deb --fsys-tarfile "dist/$deb" | bsdtar -xOf - "*$notices" | cmp - "$expected"
    bsdtar -xOf "dist/$rpm" "*$notices" | cmp - "$expected"
    wg=usr/share/doc/firewall404/wireguard-licenses.txt
    dpkg-deb --fsys-tarfile "dist/$deb" | bsdtar -xOf - "*$wg" | cmp - docs/wireguard-licenses.txt
    bsdtar -xOf "dist/$rpm" "*$wg" | cmp - docs/wireguard-licenses.txt
    echo "Verified DEB and RPM notices for $arch"
    sign "dist/$deb"
    # nFPM's original checksums predate the embedded RPM signature.
    (cd dist && sha256sum "$deb" "$rpm" > "SHA256SUMS.$arch")

    index="$suite/main/binary-$arch"
    mkdir -p "$index" "site/apt/pool/$arch"
    cp "dist/$deb" "dist/$deb.asc" "site/apt/pool/$arch/"
    (cd site/apt && apt-ftparchive packages "pool/$arch") > "$index/Packages"
    grep -Fx "Filename: pool/$arch/$deb" "$index/Packages"
    gzip -n -9 -c "$index/Packages" > "$index/Packages.gz"

    repo="site/rpm/$cpu"
    mkdir -p "$repo"
    cp "dist/$rpm" "$repo/"
    createrepo_c --checksum sha256 "$repo"
    sign "$repo/repodata/repomd.xml"
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=Firewall404 \
    -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures='amd64 arm64' \
    -o APT::FTPArchive::Release::Components=main release "$suite" > "$work/Release"
mv "$work/Release" "$suite/Release"
gpg --batch --local-user "$actual" --digest-algo SHA256 --clearsign -o "$suite/InRelease" "$suite/Release"
gpgv --keyring "$work/public.gpg" "$suite/InRelease"
gpg --batch --local-user "$actual" --digest-algo SHA256 --armor --detach-sign -o "$suite/Release.gpg" "$suite/Release"
gpgv --keyring "$work/public.gpg" "$suite/Release.gpg" "$suite/Release"
(cd dist && cat SHA256SUMS.amd64 SHA256SUMS.arm64 > SHA256SUMS && sha256sum --check --strict SHA256SUMS)
sign dist/SHA256SUMS
cp dist/SHA256SUMS dist/SHA256SUMS.asc site/
printf '<!doctype html><title>Firewall 404</title><h1>Firewall 404 %s</h1><p>Signing fingerprint <code>%s</code></p><a href="https://github.com/nz404/firewall404#signed-apt-and-dnf-repositories">Installation instructions</a>\n' "$version" "$actual" > site/index.html
