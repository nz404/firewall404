# Publishing signed Firewall 404 packages

The existing tag workflow builds amd64 and arm64 packages, signs them, verifies the results and uploads the same bytes to GitHub Releases and Pages. Push one reviewed stable tag at a time. Creating a release by hand does not trigger this workflow. The tag must match `internal/identity/VERSION` and be newer than the published stable release. GitHub Pages replaces the entire project site with the latest version. Do not use this setup unchanged if the project already hosts other content.

## One-time GitHub setup

1. Use a public repository. In **Settings > Pages > Build and deployment**, select **GitHub Actions**. The default project URL is `https://nz404.github.io/firewall404/`. Adjust the README if using a custom domain. See [GitHub Pages workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).
2. Protect release tags with a ruleset for `v*`. Restrict creation, updates and deletion to trusted maintainers. Review tagged commits and changes to the build scripts, dependencies and workflows before approval.
3. In **Settings > Environments**, create `package-signing` and allow only selected tags matching `v*`. Configure reviewers if available. A solo maintainer must be able to approve their own deployments. Allow those tags in `github-pages` too. Do not allow branch deployments to the signing environment.
4. Use a trusted Linux machine with GnuPG, GNU coreutils and the GitHub CLI authenticated to the repository. Generate a dedicated signing-only RSA key in temporary memory. This unattended key has no passphrase. Treat the base64 value like the private key itself. Never print it, paste it into a ticket, enable shell tracing or save it in a repository file.

```bash
(
  set +x
  set -euo pipefail
  umask 077
  repo=nz404/firewall404
  export GNUPGHOME
  GNUPGHOME=$(mktemp -d /dev/shm/fw404.XXXXXXXX)
  trap 'gpgconf --kill all || true; rm -rf -- "$GNUPGHOME"' EXIT
  gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    'Firewall 404 Package Signing' rsa3072 sign 2y
  fp=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')
  [[ $fp =~ ^[A-F0-9]{40}$ ]]
  printf 'Publish this fingerprint independently  %s\n' "$fp"
  gh variable set SIGNING_FINGERPRINT --repo "$repo" --env package-signing --body "$fp"
  gpg --batch --export-secret-keys "$fp" | base64 -w0 |
    gh secret set SIGNING_KEY_B64 --repo "$repo" --env package-signing
  gh secret list --repo "$repo" --env package-signing
)
```

Keep only the public fingerprint and the revocation certificate if needed. To retain the latter, copy the file from `$GNUPGHOME/openpgp-revocs.d/$fp.rev` to protected offline storage before the subshell exits. The only persistent private key copy belongs in GitHub Secrets. A signing run imports it into a temporary directory on a hosted runner and cleans up on exit. GitHub cannot display the secret again. If it is lost or compromised, replace the key, announce the new fingerprint independently and update client key files before the next release. Schedule rotation before expiry. Do not silently trust a replacement key.

## Release and verification

Run the following in a clean Ubuntu 24.04 VM with the project build prerequisites. This uses disposable credentials, modifies the RPMs in `dist/` and requires an absent `site/` directory. Never upload this test output.

```bash
set -e
sudo apt-get update
sudo apt-get install -y apt-utils gnupg rpm createrepo-c dnf libarchive-tools
make tools
for arch in amd64 arm64; do
  make packages ARCH="$arch" NFPM="$PWD/bin/tools/nfpm"
done
bash test/packaging/repository.sh
```

Check both APT architectures, DNF listings, notice files inside all four packages and the expected rejection of altered or unsigned downloads. CI performs the same test without access to the production key.

When ready to publish, review the exact commit, update the release notes and version, then push its stable tag.

```bash
tag="v$(cat internal/identity/VERSION)"
git tag -a "$tag" -m "Firewall 404 $tag" && git push origin "refs/tags/$tag"
```

Approve the protected environment after verification. Missing credentials or any failed signature check stops publication. If only Pages fails, correct the Pages configuration and re-run the failed deployment job while the original artifact is available (seven days). Avoid re-signing the same version. Check there is no newer release before retrying a deployment.

Use the [README instructions](../README.md#signed-apt-and-dnf-repositories) in fresh Debian and Fedora VMs to confirm the published site. Verify the package version and both services after activation. In a directory with the release assets and the independently verified public key, check the detached signatures manually.

```bash
gpg --dearmor -o public.gpg firewall404.asc
gpgv --keyring "$PWD/public.gpg" SHA256SUMS.asc SHA256SUMS &&
  sha256sum --check --strict SHA256SUMS
for deb in ./*.deb; do
  gpgv --keyring "$PWD/public.gpg" "$deb.asc" "$deb" || exit 1
done
```

The key is scoped to the Firewall 404 source in APT. DNF checks repository metadata and RPM signatures separately. The scripts regenerate checksums after RPM signing to keep existing installer checks valid. For a direct download the installer requires an independently trusted fingerprint and verifies the detached signature on `SHA256SUMS` before it accepts the package hash. The key in this workflow signs directly with the primary key. Use `bash install.sh --fingerprint "$expected" --verify ./PACKAGE` with the downloaded package, `SHA256SUMS`, `SHA256SUMS.asc` and `firewall404.asc` in the same directory. Unsigned legacy releases will fail verification.
