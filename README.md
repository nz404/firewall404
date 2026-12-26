# Firewall 404

Manage Linux firewall rules, NAT and network interfaces from a small Go web panel. Preview changes, test a new connection and keep them within **120 seconds**. If you lose contact, the root daemon rolls back the pending change.

![Firewall 404 dashboard from the previous release](docs/images/dashboard.png)

[Release downloads](https://github.com/nz404/firewall404/releases) · [Deployment](docs/deploy.md) · [Network and rules](docs/rules.md) · [VM checks](docs/vm.md)

The screenshots in this guide show the previous interface. Version 2.0.2 opens in English for new accounts. You can also select Bahasa Indonesia.

## Features

- IPv4 and IPv6 filters, port forwarding, redirect, SNAT and masquerade with nftables and iptables-nft support.
- Rule previews, aliases, priorities, schedules, counters, conflict warnings and audit history.
- Interface, Address and Route views with reversible network changes over Linux netlink.
- Admin and viewer accounts, TOTP, single-use recovery codes, session revocation and rate limits.
- Local SSH tunnel, direct HTTPS or a trusted reverse proxy. Panel access accepts IPv4 and IPv6 addresses and CIDRs.
- An unprivileged web service, a root daemon and a restricted Unix socket. No web terminal.

## Install a package

Use a Linux host with systemd, nftables and IPv6 support. Keep console access and a second SSH session available. Check the architecture with `uname -m`. Download the matching package and `SHA256SUMS` from the [v2.0.2 release](https://github.com/nz404/firewall404/releases/tag/v2.0.2) once published.

| System | CPU | Package |
| --- | --- | --- |
| Debian / Ubuntu | amd64 | `firewall404_2.0.2-1_amd64.deb` |
| Debian / Ubuntu | arm64 | `firewall404_2.0.2-1_arm64.deb` |
| Fedora / RHEL family | x86_64 | `firewall404-2.0.2-1.x86_64.rpm` |
| Fedora / RHEL family | aarch64 | `firewall404-2.0.2-1.aarch64.rpm` |

Run one block in the download directory. Stop if verification fails.

**Debian and Ubuntu**

```bash
pkg="firewall404_2.0.2-1_$(dpkg --print-architecture).deb"
awk -v name="$pkg" '$2 == name' SHA256SUMS | sha256sum --check --strict - &&
  sudo apt install "./$pkg"
```

**Fedora and RHEL family**

```bash
pkg="firewall404-2.0.2-1.$(uname -m).rpm"
awk -v name="$pkg" '$2 == name' SHA256SUMS | sha256sum --check --strict - &&
  sudo dnf install "./$pkg"
```

For a source build, use Go 1.26, Make, Git and Bash. Run `make test`, then `make tools` and `make packages ARCH=amd64 NFPM="$PWD/bin/tools/nfpm"`. Repeat with `ARCH=arm64`. Check the version printed by `sh deploy/packaging/version.sh` before packaging.

## Activate

```bash
sudo firewall404-activate
```

Create the first admin password with **at least 8 characters and at most 72 UTF-8 bytes**. Review the detected SSH ports, choose an unused panel TCP port from 1024 to 65535 and select an access mode. If the SSH listener is missing, use `sudo firewall404-activate --ssh-port 2222` on first installation. No manual environment file edits are required.

| Mode | How to connect |
| --- | --- |
| Local | Bind to 127.0.0.1. Connect through the SSH tunnel below. |
| LAN / Public | Choose a local address or `*` for IPv4 and IPv6. Generate a self-signed certificate or supply a PEM chain and private key. Compare the printed SHA-256 fingerprint over a trusted channel. |
| Reverse proxy | Enter the upstream bind address and the trusted proxy IP. Terminate HTTPS at the public endpoint. A non-loopback upstream also uses HTTPS. See [proxy setup](docs/deploy.md). |

For the default local port, run this command on your workstation and open [the local panel](http://127.0.0.1:18080/).

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 operator@SERVER
```

The initial allowlist `0.0.0.0/0,::/0` includes all clients. Restrict it before publishing the panel. In **Settings → Network**, include the current client address shown next to the allowlist. For a local tunnel include `127.0.0.1`. Enable 2FA under **Settings → Security** and store the recovery codes offline. To reconfigure access later, run `sudo firewall404-activate --access` at the console.

## Use the network menus

- **Interface** shows link state, MAC, MTU and traffic. Create a bridge or VLAN, bring a link up or down, set its MTU or delete an unused managed device.
- **Address** shows address origin when known. Add and remove static addresses such as `192.0.2.10/24` and `2001:db8:1::10/64`.
- **Route** lists routing tables. Add, edit or remove simple main-table static routes. Use `0.0.0.0/0` or `::/0` for a default route. Enter a gateway and metric as needed.

External links start read-only. A manager may reapply its own configuration after an override. See [supported operations and limits](docs/rules.md). Test SSH and the panel from a new connection before choosing **Keep changes** in the original session.

Appearance saves immediately without a password. Sensitive actions ask for your password once per session for a fixed 10-minute window. Changing your password ends all your sessions.

## Reset a password

Use a trusted console. Substitute the existing username for `admin` as needed. Creating a previously unknown name creates an administrator. The reset preserves the existing role and second factor.

```bash
sudo systemctl stop firewall404
read -rs -p 'New password (8 characters minimum, 72 bytes maximum) ' pw
printf '\n'
printf '%s\n' "$pw" | sudo runuser -u firewall404 -- /usr/bin/firewall404 passwd admin
unset pw
sudo systemctl start firewall404
```

## Upgrade from 2.0.1

1. Finish pending changes. Take a [consistent offline backup](docs/deploy.md#upgrade-and-recovery) including the database, daemon state and configuration.
2. Install the new package using the matching block above. Keep the existing package configuration when prompted.
3. From the console, run `sudo firewall404-activate --resume`. Existing accounts, 2FA and preferences stay in SQLite. Existing hosts with plain HTTP on a network interface need `sudo firewall404-activate --access` to choose a safe listener.
4. Check the version under **Settings → My account**, verify old rules and test a second login. The legacy importer is only for pre-Go snapshots.

## Uninstall

Run `sudo bash uninstall.sh` from the checkout, or use `sudo apt remove firewall404` or `sudo dnf remove firewall404`. Resolve pending changes first. The helper backs up the original environment file. State, the system account and active kernel rules remain. Plan how to maintain access before rebooting.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Cannot connect | Check the listener with `sudo ss -ltn`, the access mode, both allowlist families and upstream firewall policies. Reconfigure from the console with `--access`. |
| Login loops | Check HTTPS, cookie settings, proxy headers and the server clock. For Local use the SSH tunnel. |
| Changes disappeared | Check the audit log for cancellation or timeout. Only the session that started a trial can confirm it. |
| Daemon will not start | Inspect `sudo journalctl -b -u firewall404d -u firewall404 -n 100`. Preserve both state directories on a revision mismatch. Never flush the ruleset to fix a mismatch. |

<details>
<summary>More screenshots from the previous release</summary>

![Sign-in page](docs/images/login.png)
![Account settings](docs/images/settings.png)
![Dark dashboard](docs/images/dashboard-dark.png)

</details>

[MIT license](LICENSE)
