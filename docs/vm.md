# Firewall 404 v2.2.0 beta checks

Use disposable Linux VMs with console access, two network adapters and snapshots. Keep a second client on a different source network. Run the package checks on Debian or Ubuntu amd64 and arm64 and on an RPM-based distribution x86_64 and aarch64. Keep the primary SSH link up when testing the secondary adapter. Never run the integration tests on a production machine.

## Diagnostics checks

Use a disposable Linux VM with `iproute2`, nftables, dnsmasq, ping and
traceroute. The namespace test binds DNS only inside an isolated stack.

```bash
go test -c -o bin/diag.test ./test/integration
sudo unshare --net env FIREWALL404_DIAGNOSTIC_NS=yes FIREWALL404_REQUIRE_PROBES=yes \
  ./bin/diag.test -test.run '^TestDiagnosticNamespace$' -test.v -test.timeout=60s
```

Sign in as an administrator and exercise each Diagnostics page. Compare
managed rule IDs and zone labels with known traffic and Live Log. Test
the service log filter, the 100-line limit, restart cancellation, password
rejection, pending changes, service recovery and audit entries. Test HA
only on an isolated pair with console access. Check that a viewer cannot
open the pages or call the endpoint. Inspect the report for unexpected
fields before sharing it. The health check makes external connections.

## Software update checks

1. Upgrade a disposable 2.1.1 VM with a native candidate package. Keep its configuration, run `sudo firewall404-activate --resume` and compare users, rules, history and SSH access. Verify **Help → About** reports 2.2.0.
2. Compare `sudo firewall404-update --check` with **System → Update**. Only administrators should see this page. An empty list is expected when no compatible alternative is published. A network error must be reported separately.
3. With a signed compatible target available, test cancellation and the five-minute expiry of `sudo firewall404-update --panel`. Check that pending network changes and a paused firewall prevent installation. Try an incorrect signing fingerprint and verify the installed version and both services remain unchanged.
4. On a snapshot, retry with the trusted fingerprint and a disposable public age key. Verify the encrypted archive can be decrypted offline. Check the requested package version, both services, a new SSH connection and panel login. Verify a second request requires new console authorization. Test a downgrade only from a later 2.2.x patch to a signed earlier 2.2.x package.

## Verify the panel access policy

On a clean installation try All clients, `::/0` and two IPv4 /1 networks. The wizard must request a restricted selection until all admins have enabled 2FA. Choose an individual client or a private subnet, complete setup and check the listener using `sudo ss -ltn`. Keep console access. Verify that public network expansion is rejected from the panel as well. Enroll every administrator in 2FA and keep recovery codes offline. Run `sudo firewall404-activate --access` with an isolated test network. Select a wildcard listener and press Enter at the exposure warning. Check the original listener is unchanged. Repeat, select `2` to proceed and cancel at final review. Check again.

Run `make test` from the checkout. In a clean Ubuntu VM, follow [the repository test](repositories.md#release-and-verification) to inspect both package formats and verify that unsigned or modified downloads fail. Use only the disposable key in that test.

## Safe mode console

On a disposable Linux host with Go, nftables, iproute2, util-linux and iptables-nft installed, run these tests in an empty network namespace.

```bash
go test ./internal/firewall ./internal/web -run 'TestSafeExpiry|TestConsole'
go test -c -o ./safe.test ./internal/firewall
sudo unshare --net env FIREWALL404_SAFE_NS=yes ./safe.test -test.run '^TestSafeTraffic$' -test.v -test.timeout 90s
```

The TCP probe uses two namespaces. For each backend the managed test port must be blocked, then reachable during a pause, then blocked again. The SSH test port must stay reachable. The client excluded from the panel must remain blocked. The separate administrator table and rule handles must be identical.

In a package VM, keep a hypervisor console open and create a reversible test rule on an unused test port. Confirm it in the panel. Run `sudo firewall404-safe`. In option 1 wait 120 seconds without confirming and check that the test rule returns. Repeat with confirmation, inspect the warning after reloading the panel and use option 2. Repeat once with a reboot instead of option 2. Test option 3 with a cancellation first, then a confirmed restore. Check both the active kernel rule and the SQLite-backed dashboard after the panel returns. Verify choice 4 using an SSH tunnel. Use choice 5 on a test viewer and verify session revocation, the unchanged viewer role and second factor. Try an unknown username and verify that no account appears.

## First activation and recovery

Install a package built from this checkout on a disposable VM with systemd. Take a clean snapshot before activation. Keep the hypervisor console open. Do not publish the management panel on the Internet for this test.

1. Run `go test ./internal/setup ./cmd/firewall404d` on Linux. Run `sudo firewall404-activate --ssh-port 2222` if the test SSH listener uses 2222. Check all displayed interfaces, the protected ports and the LAN URL. Test `0`, invalid input and `-1`. Cancellation must leave no new active listener or account.
2. Temporarily occupy 8443 on the chosen LAN IP with a test listener. Check the port list and try that port manually. Verify that the wizard rejects it and proposes another port. Stop the test listener.
3. Select LAN and a restricted client address. Choose different WAN and LAN interfaces or skip both. Review and select 1. Verify the certificate fingerprint from a second client, sign in as `admin` and check that a fresh SSH session works. Confirm that the zone draft alone has no effect. Preview a disposable change and let it expire after 120 seconds.
4. Run `sudo firewall404-activate --access` and cancel. Verify the existing login, rules, zones and listener still work. Repeat a successful change and check the service logs and existing accounts.
5. On a separate clone, select public IP with a manually entered address for a router you control. Keep outbound access blocked. Inspect `sudo ss -ltnp` and the certificate IP subject alternative names. The listener must use a local IP and the generated certificate must include both IPs. Only test the optional lookup with permission to contact ipify. Verify manual fallback if the lookup fails.
6. Test the SSH tunnel and proxy modes separately. Verify that a non-loopback proxy upstream uses TLS. On disposable snapshots, interrupt setup during initialization and rerun `sudo firewall404-activate --resume`. Check that committed credentials survive and that a failed access change restores the previous file.

## Zone traffic

In a disposable Debian or Ubuntu Linux VM with Go 1.26.12 or later, IPv6 and network namespaces, run from the project root as a regular user with sudo access.

```bash
sudo apt-get update
sudo apt-get install -y iproute2 nftables util-linux
go test -count=1 ./...
mkdir -p bin
go test -c -o bin/zones.test ./test/integration
sudo unshare --net env FIREWALL404_ZONE_NS=yes ./bin/zones.test \
  -test.run '^TestZoneTraffic$' -test.v -test.timeout 300s
```

Expect **PASS** after about two and a half minutes. The gateway namespace must start with only loopback and an empty ruleset. Three child namespaces use veth links. Before applying, the WAN peer reaches the gateway, LAN and DMZ. After applying, new connections time out except for protected ports and an explicit WAN to DMZ exception. LAN and DMZ can reach WAN, an existing TCP stream still echoes, UDP replies reach both DHCP client ports and an excluded panel client times out. Tests cover both IP families, both backends, cancellation, actual 120-second expiry and preservation of foreign objects and policy. The TCP listeners are echo services. The UDP probes exercise ports without negotiating leases.

On a second VM with a saved 2.0.2 installation, compare rule lists, users, aliases and reachability before and after upgrade. Check that zone filtering remains disabled. Test Network → Zones with two adapters and console access. Try a custom zone, cancel preview, then start a trial and leave it unconfirmed. Verify automatic recovery. Repeat, confirm in the original session and reboot. Test a fresh SSH login and panel login, DHCP renewal, IPv6 routing, a restricted service and any production proxy or VPN paths. Verify viewer access is read-only and that v5 backup restore and Undo show the proposed changes.

## Dynamic protection

On a disposable Linux VM with Go 1.26.12 or later, nftables, iproute2, util-linux, dnsmasq-base and kernel NFLOG and NAT support, run from the checkout.

```bash
go test -count=1 ./...
mkdir -p bin
go test -c -o bin/protection.test ./test/integration
sudo unshare --net env FIREWALL404_PROTECTION_NS=yes ./bin/protection.test \
  -test.run '^TestProtectionTraffic$' -test.v -test.timeout=120s
```

The namespace must be empty. This test uses local synthetic lists and peer namespaces. Check Monitor, Block, independent DMZ forwarding, DNS redirection, DoT and known DoH IP blocking, allowed DNS forwarders, actual IPv4 and IPv6 traffic, an invalid refresh, restart recovery, manual exceptions, unrestricted management allowlists and removal of the owned table. For the larger test add `FW404_LARGE_TEST=yes` after `env` and allow 300 seconds. The web VM test with DNS enabled also checks an application domain, HTTP logs, cancellation and leases.

The optional command below downloads the built-in feeds to memory without applying them. Check [provider terms](rules.md#sources-and-terms) first. Keep this test out of CI and do not run it more than once per hour.

```bash
FW404_CHECK_PUBLIC_FEEDS=yes go test -count=1 ./internal/web -run '^TestFeedFormatsOnline$' -v -timeout 360s
```

For a manual test use an isolated LAN client, a working DNS forwarder and a hostname under your control. Compare normal resolution with Monitor, then Block. Check the matching log entry, preview **Allow**, confirm and repeat from a fresh client. Test a failed custom download, check the warning and restore all modes to Off. Verify SSH and panel access after each trial.

## Live log

Use a disposable Linux VM with the prerequisites from the zone test and kernel support for `nfnetlink_log`. If modular, load it with `sudo modprobe nfnetlink_log`. From the project root run the following.

```bash
mkdir -p bin
go test -c -o bin/zones.test ./test/integration
sudo unshare --net env FIREWALL404_LOG_NS=yes ./bin/zones.test \
  -test.run '^TestLogTraffic$' -test.v -test.timeout 90s
```

Expect **PASS** on nftables and iptables-nft. A WAN peer namespace sends IPv4 and IPv6 TCP traffic to the gateway and through an explicit policy to a DMZ peer. Port 41000 echoes, port 41001 times out and the WAN default blocks 41002. A held connection to 41003 survives while an additional connection is denied. The test checks NFLOG metadata, refusal of a second subscriber, cancellation and restored connectivity. Run the separate web VM test below to check the HTTP endpoint with a real peer.

In a panel VM, enable **Live log** on one accept and one drop rule. Preview and confirm. Connect from an independent test client. Verify filters, pause, resume and both languages. Choose **Create rule from this row** and close the draft. Check that the revision and rules are unchanged. Verify a viewer cannot read the feed. With traffic stopped, check expiry after five minutes. In an upgrade VM verify old kernel logging still emits messages and new live-only rules produce no per-packet journal output.

## Dashboard

Use the same disposable Linux VM, kernel with IPv6, tools and Go version as above. Ensure the kernel supports `nf_conntrack_netlink` and `nfnetlink_log`. Load the modules with `sudo modprobe nf_conntrack_netlink` and `sudo modprobe nfnetlink_log` if needed.

```bash
go test -count=1 ./...
mkdir -p bin
go test -c -o bin/dashboard.test ./test/integration
sudo unshare --net env FIREWALL404_LOG_NS=yes ./bin/dashboard.test \
  -test.run '^TestLogTraffic$' -test.v -test.timeout 90s
```

Look for **conntrack ESTABLISHED** on both backends and a final **PASS**. This test also checks a forwarded IPv6 tuple, refused connections, rollback, argument validation and the 128-row limit with 140 open sockets. The separate web VM test exercises the actual non-root panel, privileged daemon, SQLite session, metrics and connection endpoints.

1. In a panel VM, open **Dashboard** and wait for two samples. Compare RAM with `free -b`, the disk with `df -B1 /` and uptime with `cat /proc/uptime`. Compare the RX and TX totals with `ip -s link`.
2. Select the test interface. Transfer data from a peer over an allowed TCP connection and leave the connection open. Verify that the graph responds, switch interfaces, then search for the peer address and port as an admin. Check that the connection still works.
3. Sign in as a viewer. Check that the system overview remains visible, the table is hidden and an authenticated GET to `/api/conntrack` returns HTTP 403.
4. In browser developer tools, check that dashboard requests stop on navigation or when the tab is hidden. Confirm no asset requests go to external domains. Repeat in Bahasa Indonesia, dark mode and a narrow viewport.

## DHCP and DNS

Use an isolated disposable Debian or Ubuntu VM with IPv6 and Go 1.26.12 or later. Run from the project root.

```bash
sudo apt-get update
sudo apt-get install -y dnsmasq-base nftables iproute2 util-linux
mkdir -p bin
go test -c -o bin/services.test ./test/integration
sudo unshare --net env FIREWALL404_SERVICE_NS=yes ./bin/services.test \
  -test.run '^TestServicesTraffic$' -test.v -test.timeout 90s
```

Expect **PASS**. The test uses private gateway, LAN and WAN network namespaces. It checks local listener conflicts and a competing DHCP offer, accepts a dynamic lease and a reservation, resolves a host override, forwards another query to a test upstream, and checks that WAN receives no service even with a permissive WAN policy. It cancels the first successful trial, confirms the next and checks a daemon restart.

To exercise the HTTP workflow on the fresh web test VM below, also set `FIREWALL404_DNS_VM=yes` on the TestWebVM command. The extra test applies a DMZ scope and checks DNS, a lease, the protected API and backup. On a packaged system, repeat with the shipped systemd unit. Verify any AppArmor or SELinux policy allows dnsmasq to read the supplied configuration and maintain the private lease file. Leave system DNS configuration intact.

## Configuration history and encrypted backups

Run the API and SQLite checks as an ordinary user from the project root.

```bash
go test -count=1 ./internal/web -run 'TestHistoryReview|TestEncryptedSchedule|TestSnapshotRecoveryAndRetention|TestBackupFailureAndRetry' -v
```

For traffic tests, use a **fresh disposable Linux VM** with console access and no existing Firewall 404 state. Install dnsmasq-base and the dependencies in the next section. Follow the VM A build and binary installation steps below. As root, run this command once on VM A in place of the regular TestWebVM command.

```bash
unshare --net --mount --propagation private env FIREWALL404_DISPOSABLE_VM=yes FIREWALL404_WEB_VM=yes FIREWALL404_DNS_VM=yes \
  ./bin/vm.test -test.run '^TestWebVM$' -test.v -test.timeout=480s
```

Expect PASS after the real 120-second timeout. The test uses HTTP, a non-root panel, the root daemon and real packet traffic. It downloads and decrypts a scheduled age backup, compares the result with the corresponding history entry, rejects a direct restore, previews it and checks that a DMZ DNS query succeeds during the restore trial. Cancellation must stop replies without adding a history entry.

On a separate installed VM, follow the [backup instructions](../README.md#encrypted-backups). Compare versions before and after an alias change. Import the decrypted JSON and cancel in preview. Check that no trial started. Repeat and confirm the trial from the original session after testing fresh access. Verify the alias, allowlist, unaffected admin rules and a new history entry. Restart the panel after a daily run and check that the same UTC day does not produce a duplicate. Check that a viewer cannot read history or download files.

## Upgrade from 2.0.2

Use another fresh, disposable VM with the same prerequisites and VM A setup below. Place verified 2.0.2 binaries named `firewall404` and `firewall404d` under `/opt/firewall404-2.0.2/` as root-owned executables. Keep the new binaries on PATH. Run the test as root on empty state directories.

```bash
unshare --net --mount --propagation private env FIREWALL404_DISPOSABLE_VM=yes FIREWALL404_WEB_VM=yes FIREWALL404_UPGRADE_VM=yes \
  ./bin/vm.test -test.run '^TestWebVM$' -test.v -test.timeout=480s
```

For 2.1.1 use `/opt/firewall404-2.1.1/` and `FW404_FROM_211=yes` after `env`. To test an upgrade from the unmodified 2.1.0 release instead, place its binaries under `/opt/firewall404-2.1.0/` and add `FW404_FROM_210=yes` to the same command after `env`. This also compares existing history and verifies that no feeds were enabled.

This mode creates accounts, preferences, MFA, an alias and a confirmed firewall rule with the old services. It stops them, starts the new binaries against the same data, compares the exported configuration and checks access, revision, history, disabled defaults and the independent admin table. It tests binary and state compatibility. Test the package manager, systemd restart and reboot separately on your distribution.

## Build and automated checks

Run the commands from the repository root. Unit tests stay beside the Go packages they exercise.

| Path | Purpose |
| --- | --- |
| `test/integration/` | Linux integration tests and shared network namespace helpers |
| `test/browser/appearance.cjs` | Chrome tests for the embedded panel with simulated API responses |
| `test/packaging/repository.sh` | [APT and DNF checks](repositories.md#release-and-verification) with a disposable signing key |
| `test/scripts/frr-traffic.sh` | Isolate the FRR traffic test from the host network and runtime files |
| `test/scripts/require-pass.sh` | Check Go test output for required tests that were skipped or missing |

From the candidate checkout with Go 1.27.5, Git, Bash, Make and ShellCheck installed, run the following.

```bash
make test
shellcheck install.sh uninstall.sh deploy/activate.sh deploy/safe.sh deploy/packaging/*.sh deploy/repository/build.sh test/packaging/*.sh test/scripts/*.sh
make tools
for arch in amd64 arm64; do
  make packages ARCH="$arch" NFPM="$PWD/bin/tools/nfpm"
  (cd dist && sha256sum --check --strict "SHA256SUMS.$arch")
done
```

Check that the package version is 2.2.0 before installing. After installation, compare the contents of `/usr/lib/firewall404/BUILD-COMMIT` with the output of `git rev-parse HEAD` from the checkout used for the build. Use a candidate commit for packaging. To exercise the embedded UI with mocked HTTP responses on a Chrome workstation with Node.js 20 or later, run the following in the project root. Playwright Core (Apache-2.0) is only used for this test.

```bash
npm install --prefix bin --no-save --ignore-scripts playwright-core@1.66.1
NODE_PATH="$PWD/bin/node_modules" node test/browser/appearance.cjs
```

The optional Linux integration tests require two separate fresh VM snapshots. Install nftables, iptables-nft, iproute2 and util-linux. Ensure the kernel supports bridge, 8021q, IPv6 and network namespaces. Build the native binaries with `make build ARCH=amd64` or `ARCH=arm64`. Run `go test -c -o bin/vm.test ./test/integration`. In each test VM install the binaries as root without activating the package.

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

Open the browser console and Network inspector. Save **Auto (follow system)** under **Settings > My account > Appearance**. Switch the device between dark and light. Verify the panel follows immediately without a reload or another preferences request. Reload and check that the saved mode is still automatic. Save Indonesian and dark mode, then English and light mode. Verify each manual theme stays fixed when the device changes. The preferences response must contain lang and theme. Repeat as a viewer and check that changing the sign-in language preserves the chosen mode.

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
