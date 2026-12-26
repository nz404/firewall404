# Deploy Firewall 404 on Linux

## 1. Prepare the host

Use a supported Debian or RPM package, systemd, nftables and iptables-nft. Keep an independent console open. Check which services already manage firewall rules, networking and SSH. Start with a disposable VM. Do not flush existing rules.

## 2. Install and activate

Install the package matching your architecture from a verified release. The package creates the system account and state directories and installs vendor units. It leaves activation to the operator. On a new host run `sudo firewall404-activate`. Use `--ssh-port PORT` for an additional port on first activation. Confirm the detected SSH listeners before proceeding.

Enter at least 8 characters and at most 72 UTF-8 bytes for the admin password. Supply an unused panel port from 1024 to 65535, select a mode, enter a comma-separated list of networks and review the connection details. The initial list `0.0.0.0/0,::/0` admits every client. Restrict it and enable 2FA before exposing a panel.

## 3. Choose access

- **Local** binds to 127.0.0.1 with HTTP on loopback. Run `ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 operator@SERVER` on the workstation, then open `http://127.0.0.1:18080/`. Adjust the remote port to match the wizard. Allow 127.0.0.1.
- **LAN or Public** uses HTTPS. Enter an assigned IP or `*` to listen on both families. Choose `auto` for a one-year self-signed certificate with local IP subject alternative names. Compare the SHA-256 fingerprint shown on the console with the browser certificate. Choose `own` to import a certificate chain and matching unencrypted PEM key. Use the hostname covered by your certificate. Rerun `sudo firewall404-activate --access` after renewal. Imported credentials are private copies.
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

## Upgrade and recovery

Finish outstanding trials. Use a console and run the following in a root shell before installing a replacement package.

```bash
set -eu
umask 077
systemctl stop firewall404.service
systemctl stop firewall404d.service
backup=$(mktemp -d /root/firewall404-backup.XXXXXXXX)
mkdir "$backup/data" "$backup/config"
cp -a /var/lib/firewall404 /var/lib/firewall404d "$backup/data/"
cp -a /etc/firewall404 "$backup/config/"
printf '%s\n' "$backup"
```

Keep a VM snapshot and the old package. Install 2.0.2, retain the original configuration, then run `firewall404-activate --resume`. An older non-loopback HTTP binding requires `firewall404-activate --access`. Version 5 databases receive an additive session verification table. New accounts explicitly select English even where the old schema still defaults to Indonesian. The daemon replays only network objects explicitly committed through Firewall 404. No network manager files are rewritten.

Verify account roles, TOTP, recovery counts, alias and rule ordering, network state and the daemon revision. If recovery fails, stop both units and restore the matching package and complete snapshot together. A 2.0.1 daemon cannot parse the new network journal fields. Keep the failed state for diagnosis.
