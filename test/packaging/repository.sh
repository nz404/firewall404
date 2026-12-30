#!/usr/bin/env bash
# Disposable CI/VM test. Never use production credentials here.
set -euo pipefail
tmp=$(mktemp -d)
export GNUPGHOME="$tmp/keys"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill all || true; rm -rf -- "$tmp"' EXIT
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    'Firewall 404 Test <ci@example.invalid>' rsa2048 sign 1d
SIGNING_FINGERPRINT=$(gpg --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')
SIGNING_KEY_B64=$(gpg --batch --export-secret-keys | base64 -w0)
export SIGNING_FINGERPRINT SIGNING_KEY_B64
bash deploy/repository/build.sh
unset SIGNING_KEY_B64
cp site/firewall404.asc dist/
for file in dist/*.deb dist/*.rpm; do
    bash install.sh --verify "$file" --fingerprint "$SIGNING_FINGERPRINT"
done
reject() {
    if bash install.sh --verify "$1" --fingerprint "$2" >/dev/null 2>&1; then
        echo "Installer accepted untrusted release data" >&2
        exit 1
    fi
}
debs=(dist/*.deb)
reject "${debs[0]}" 0000000000000000000000000000000000000000
cp dist/firewall404.asc dist/SHA256SUMS "${debs[0]}" "$tmp/"
local_deb="$tmp/${debs[0]##*/}"
reject "$local_deb" "$SIGNING_FINGERPRINT"
cp dist/SHA256SUMS.asc "$tmp/"
echo modified >> "$tmp/SHA256SUMS"
reject "$local_deb" "$SIGNING_FINGERPRINT"
cp dist/SHA256SUMS "$tmp/"
echo modified >> "$local_deb"
reject "$local_deb" "$SIGNING_FINGERPRINT"
echo "Installer rejected wrong key, missing signature, modified manifest and modified package"
gpg --batch --dearmor -o "$tmp/public.gpg" site/firewall404.asc
cp dist/SHA256SUMS "$tmp/changed"
echo tampered >> "$tmp/changed"
if gpgv --keyring "$tmp/public.gpg" dist/SHA256SUMS.asc "$tmp/changed"; then
    echo 'Tampering was accepted' >&2
    exit 1
fi
mkdir -p "$tmp/lists/partial" "$tmp/empty"
echo "deb [arch=amd64,arm64 signed-by=$tmp/public.gpg] file:$PWD/site/apt stable main" > "$tmp/test.list"
opts=(-o "Dir::Etc::sourcelist=$tmp/test.list" -o "Dir::Etc::sourceparts=$tmp/empty"
    -o "Dir::State::lists=$tmp/lists" -o "Dir::Cache=$tmp" -o "APT::Sandbox::User=$(id -un)"
    -o APT::Architectures::=amd64 -o APT::Architectures::=arm64 -o APT::Update::Error-Mode=any)
apt-get "${opts[@]}" update
for arch in amd64 arm64; do
    apt-cache "${opts[@]}" show "firewall404:$arch" | grep -Fx "Architecture: $arch"
done
for cpu in x86_64 aarch64; do
    dnf -y --installroot="$tmp/$cpu" --releasever=9 --forcearch="$cpu" \
        --disablerepo='*' --repofrompath="local,file://$PWD/site/rpm/$cpu" --enablerepo=local \
        --setopt=local.repo_gpgcheck=1 --setopt=local.gpgcheck=1 \
        --setopt="local.gpgkey=file://$PWD/site/firewall404.asc" \
        list available firewall404 | grep -F "firewall404.$cpu"
done
