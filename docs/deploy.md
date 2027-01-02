# Deploy Firewall 404 on Linux

## 1. Prepare the host

Use a supported Debian or RPM package, systemd, nftables and iptables-nft. Keep an independent console open. Check which services already manage firewall rules, networking and SSH. Start with a disposable VM. Do not flush existing rules.

## 2. Install and activate

See [host checks and optional software](installation.md). The native packages declare core dependencies. First setup offers a numbered menu. On an existing host use `sudo firewall404-activate --modules` to add optional software without rerunning the access wizard. Declining an upstream FRR source leaves it unused.

Install the package matching your architecture from a verified release. The package creates the system account and state directories and installs vendor units. It leaves activation to the operator. On a new host run `sudo firewall404-activate`. Use `--ssh-port PORT` for an additional port on first activation. Confirm the detected SSH listeners before proceeding.

Enter at least 8 characters and at most 72 UTF-8 bytes for the admin password. Select a mode, an unused TCP port from 1024 to 65535 and a client allowlist. The wizard prefers 8443 if available. Review the detected SSH client or enter comma-separated IPs and networks manually. Start with an individual client IP, a private network or an SSH tunnel. To grant access to a public network, first enroll every administrator in 2FA. Run `sudo firewall404-activate --access` again. For a wildcard bind or a public network grant, choose `2` to acknowledge the exposure warning. The final review requires `1` to save. Enter cancels either prompt.

## 3. Choose access

- **SSH tunnel** binds to 127.0.0.1 with HTTP on loopback. Run `ssh -N -L 127.0.0.1:18080:127.0.0.1:8443 operator@SERVER` on the workstation, then open `http://127.0.0.1:18080/`. Adjust the remote port to match the wizard. Allow 127.0.0.1.
- **LAN or Public** uses HTTPS. Select an assigned IP. Behind NAT, select the server address receiving forwarded connections. The external IP is used in the URL and as an additional certificate IP. Check the route and port forwarding separately. The advanced all-interface mode also listens on public links. Choose 1 for a one-year self-signed certificate and verify the SHA-256 fingerprint, or 2 for a certificate chain and matching unencrypted PEM key. In public IP mode, an imported certificate must cover the external IP. Use the hostname covered by your certificate. Rerun `sudo firewall404-activate --access` after renewal. Imported credentials are private copies.
- **Proxy** accepts requests only from one trusted proxy address. Let the proxy terminate public HTTPS and overwrite the forwarded client IP. The upstream may use HTTP only on loopback. For an off-host proxy use HTTPS to the panel and verify its certificate. The kernel can see only the upstream peer. The panel checks the final forwarded client address against its allowlist. Enforce the same client restrictions at the proxy if you need earlier filtering.

An nginx location inside an existing HTTPS virtual host with a loopback upstream can use the following settings.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
```

Keep the proxy's frontend port accessible through its own firewall. Policy in other tables and external gateways still applies.

## 4. Change panel access

First activation publishes the database only after creating the admin account. The initial journal and database cannot replace existing files. If interrupted during initialization, run `sudo firewall404-activate --resume`. It may ask for a new password if the account was never committed. An incomplete installation without the setup marker requires the matching backup. Never create a marker manually or delete a journal to force setup.

On an existing host, finish any pending firewall trial first. The access wizard stages changes before switching listeners. A detected startup failure restores the previous access file. After an interrupted switch use `--resume` to recover the earlier listener. Successful service startup cannot prove reachability from your browser. Keep console access and test a second session. The 120-second confirmation applies to managed firewall and network changes in the panel. The console wizard has a separate review and startup recovery process.

Use `sudo firewall404-activate --access` from the console. Both units load the original `/etc/firewall404/firewall404.env` followed by the optional generated `/etc/firewall404/access.env`. A new wizard configuration supersedes earlier panel settings. Confirmed web allowlist changes are stored with the matching access configuration ID in the daemon journal. Use **Settings → Network** for subsequent allowlist edits. Preserve both configuration files, keys and daemon state together.

## 5. Verify service health

```bash
sudo systemctl status --no-pager firewall404d firewall404
sudo journalctl -b -u firewall404d -u firewall404 --no-pager -n 100
sudo stat -c '%U:%G %a %n' /run/firewall404/control.sock
sudo runuser -u firewall404 -- firewall404ctl status
sudo nft -a list ruleset
sudo ss -ltn
```

Expect a root-owned socket with group firewall404 and mode 0660. Check a fresh SSH connection and a fresh browser login. Verify both IP families where available. To reset a password stop only the web service, pass the new password on stdin to `runuser -u firewall404 -- /usr/bin/firewall404 passwd admin` as root, then restart the web service. Keep the factor and recovery codes available.

## 6. Legacy migration

For a pre-Go host, follow [migration.md](migration.md) before activation. Do not initialize a second database over an existing installation.

## Optional DNS and DHCP

The service binary is optional. Keep the shipped `firewall404d.service` unit in sync with the daemon. Its capability bounding set includes `CAP_NET_BIND_SERVICE` to open the service ports, `CAP_SETUID` and `CAP_SETGID` for the dnsmasq privilege drop, and `CAP_KILL` to stop the managed processes after they drop privileges. The web unit remains unprivileged. After a manual unit update, use `systemctl daemon-reload` and restart the daemon from a console with no pending trial. Review custom systemd overrides before enabling services.

Run only one instance of the Firewall 404 daemon per network namespace. Keep systemd supervision active. A manually launched daemon that is forcibly killed can leave listener processes behind. Check local ports before restarting. Do not kill unrelated dnsmasq instances. See [DHCP and DNS](rules.md#dhcp-and-dns) for listener scope, conflict handling and lease behavior.

## Upgrade and recovery

Finish outstanding trials. Install age, keep the recovery identity offline and set AGE_RECIPIENT to its public age1 key. Use a console and run the following in a root Bash shell before installing a replacement package. Always encrypt backups and VM snapshots. The daemon state directory can include WireGuard private keys even after a server was deleted.

```bash
set -euo pipefail
umask 077
test -n "$AGE_RECIPIENT"
command -v age
systemctl stop firewall404.service
systemctl stop firewall404d.service
backup=$(mktemp -d /root/firewall404-backup.XXXXXXXX)
tar -C / -cf - var/lib/firewall404 var/lib/firewall404d etc/firewall404 |
  age -r "$AGE_RECIPIENT" -o "$backup/system.tar.age"
printf '%s\n' "$backup"
```

Keep a VM snapshot and the old package. Install the 2.2.1 candidate over 2.0.1, 2.0.2, 2.1.0, 2.1.1 or 2.2.0, retain the original configuration, then run `firewall404-activate --resume`. An older non-loopback HTTP binding requires `firewall404-activate --access`. Schema v5 gains tables for session verification, configuration history and backup scheduling. Existing accounts and rules stay in place. Zones, DHCP, DNS and scheduled backups remain off until configured on an upgraded 2.0.x host. New accounts explicitly select English even where the old schema still defaults to Indonesian. The daemon replays only network objects explicitly committed through Firewall 404. No network manager files are rewritten.

Verify account roles, TOTP, recovery counts, alias and rule ordering, network state and the daemon revision. If recovery fails, stop both units and restore the matching package and complete snapshot together. Older daemons may reject newer network or zone fields. Keep the failed state for diagnosis.
