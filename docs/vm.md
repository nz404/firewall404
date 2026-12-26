# Firewall 404 v2.0.2 release checks

Use disposable Linux VMs with console access, two network adapters and snapshots. Keep a second client on a different source network. Run the package checks on Debian or Ubuntu amd64 and arm64 and on an RPM-based distribution x86_64 and aarch64. Keep the primary SSH link up when testing the secondary adapter. Never run the integration tests on a production machine.

## Build and automated checks

From the candidate checkout with Go 1.26, Git, Bash, Make and ShellCheck installed, run the following.

```bash
make test
shellcheck install.sh uninstall.sh deploy/activate.sh deploy/packaging/*.sh
make tools
for arch in amd64 arm64; do
  make packages ARCH="$arch" NFPM="$PWD/bin/tools/nfpm"
  (cd dist && sha256sum --check --strict "SHA256SUMS.$arch")
done
```

Check that the package version is 2.0.2 before installing. Use a candidate commit for packaging. To exercise the embedded UI with mocked HTTP responses on a Chrome workstation, run the following in the project root.

```bash
npm install --prefix bin --no-save --ignore-scripts playwright-core@1.56.1
NODE_PATH="$PWD/bin/node_modules" node test/appearance.cjs
```

The optional Linux integration tests require two separate fresh VM snapshots. Install nftables, iptables-nft, iproute2 and util-linux. Ensure the kernel supports bridge, 8021q, IPv6 and network namespaces. Build the native binaries with `make build ARCH=amd64` or `ARCH=arm64`. Run `go test -c -o bin/vm.test ./test`. In each test VM install the binaries as root without activating the package.

```bash
getent passwd firewall404 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin firewall404
install -o root -g root -m 0755 bin/firewall404d /usr/local/sbin/
install -o root -g root -m 0755 bin/firewall404 bin/firewall404ctl /usr/local/bin/
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

Run the first command on VM A and the second on VM B. The network namespace isolates kernel networking. The tests write real files under /var/lib and /run in each VM.

```bash
unshare --net --mount --propagation private env FIREWALL404_DISPOSABLE_VM=yes FIREWALL404_WEB_VM=yes \
  ./bin/vm.test -test.run '^TestWebVM$' -test.v -test.timeout=480s
unshare --net --mount --propagation private env FIREWALL404_DISPOSABLE_VM=yes \
  ./bin/vm.test -test.run '^TestDaemonVM$' -test.v -test.timeout=360s
```

## 1. Appearance

Open the browser console and Network inspector. Save Indonesian and dark mode, then English and light mode. Verify immediate text and color changes without tab navigation or a password prompt. The preferences response must contain lang and theme. Check that no null-property exception appears. Repeat as a viewer and reload.

## 2. Passwords and session isolation

Try 7 and 8 ASCII characters, 72 and 73 ASCII bytes, and 36 and 37 copies of é in activation, password reset, user creation and password change. Expect at least 8 characters and at most 72 UTF-8 bytes. Check a wrong password five times with the default policy and verify HTTP 429 on the next attempt. Use a separate fresh session for the remaining tests.

Log in twice with different browser profiles. On A create a viewer, configure TOTP and regenerate recovery codes. Verify one current-password prompt and check that subsequent requests omit it. On B the first sensitive action must still challenge. At 9 minutes 59 seconds A should remain verified. After 10 minutes the next action must prompt again. Replay a sensitive request without a password using the browser network inspector after expiry. Expect HTTP 403. Confirm a password change revokes sessions and a second use of a recovery code fails.

## 3. Defaults and upgrade preservation

On a clean profile expect English. Change one account to Indonesian and dark mode. Verify another new account defaults to English. Before upgrading a 2.0.1 VM, record roles, preferences, factor and recovery counts, rule IDs, aliases, audit history, SSH ports, addresses and routes. Use the [offline upgrade procedure](deploy.md#upgrade-and-recovery). Compare the previous state with the new one, including working TOTP login and saved language. Check that the original environment and network manager files are byte-identical. Run SQLite integrity and foreign-key checks on a private copy.

## 4. Activation and access modes

Activate a fresh package on a VM using nonstandard SSH. Check detected SSH ports and switch modes with `sudo firewall404-activate --access`. Verify with `sudo ss -ltn`. Local must listen on 127.0.0.1 and work through SSH only. Test a specific IPv4 address, a specific IPv6 address and the wildcard bind. From the second machine check HTTPS on both families. Plain HTTP must never return the login page on a network listener. Compare the console fingerprint with the following output, substituting the server address and port.

```bash
openssl s_client -connect 192.0.2.10:8443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

Repeat with a matching and a mismatched PEM pair. Check the mismatched pair fails before new configuration is saved. Test a loopback proxy and a remote proxy with a verified TLS upstream. Confirm the frontend uses HTTPS and overwrites X-Forwarded-For.

## 5. Panel source policy

Start open and check the 2FA warning. Restrict to the current client and one IPv6 prefix. Check included and excluded clients against both the login page and /api/me. Inspect `sudo nft -a list ruleset` for panel accepts and the following drop, even with zero user rules. Attempt to exclude your own IP in both Settings and a v4 restore. Expect rejection before apply. A forged X-Forwarded-For from a direct client must have no effect. In proxy mode test missing and malformed headers and a second untrusted peer. Cancel a valid edit, then confirm a different edit and reboot. Verify persistence.

## 6. Lockout protection

With the console ready, preview a broad TCP drop on each backend. Open a fresh SSH connection on each detected port and open the panel from an allowed source. Close the browser without confirming. After 122 seconds inspect `sudo runuser -u firewall404 -- firewall404ctl status`. The previous revision must be active and pending absent. Verify an excluded source remains excluded. Confirm at the deadline must fail. Check explicit cancel and a second session attempting to confirm.

## 7. Network changes and recovery

1. Compare inventory with `ip -s -d link`, `ip -br addr`, `ip -4 route show table all` and `ip -6 route show table all`. Check managers and dynamic address labels. Verify a viewer can read all tabs and receives 403 on mutation.
2. On a spare adapter check ifupdown, netplan, NetworkManager, systemd-networkd, Docker and VPN ownership in suitable snapshots. Verify the read-only default, override warning and rejection when an override is missing. Compare configuration files after changes.
3. Create a bridge, bring it up, set MTU 1400, create VLAN 20 and add addresses 192.0.2.1/24 and 2001:db8:33::1/64. Add connected static routes, then routes through reachable lab gateways. Edit gateway and metric. Test both default prefixes only from the console. Review each preview, verify kernel state and confirm within 120 seconds. Test invalid VLAN IDs, wrong-family gateways, invalid MTU and duplicate routes.
4. Save a v4 backup. Remove routes, addresses, VLAN and bridge in dependency order, then restore. Check audit entries, boot persistence and a restore that omits previously managed devices. Confirm v1–v3 restores leave the network alone.
5. On separate snapshots, remove the active static address, take a link down and change each default route. For each trial disconnect without confirming. Test expiry, daemon restart, a forced daemon crash with systemd recovery and a VM reboot while pending. Check that only committed settings return, routes work and SQLite and daemon revisions reconcile. Check both IP families and unrelated links.

## 8. Packaging and documentation

Test the README commands, password reset with an enrolled factor, package upgrade, uninstall and reinstall. Verify preserved data and no automatic network edits during package installation. Capture fresh images from a sanitized lab account. Replace dashboard.png, dashboard-dark.png, dashboard-mobile.png, login.png, login-mobile.png, settings.png and settings-mobile.png under docs/images. Add separate Interface, Address, Route, allowlist warning and pending-confirmation screenshots. Keep credentials, QR codes and real network details out of screenshots.
