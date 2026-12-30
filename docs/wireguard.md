# WireGuard gateway

This feature uses Linux kernel WireGuard. It starts off on new and upgraded gateways. It needs no subscription, external data, API key, QR service or client telemetry. The daemon uses typed netlink operations. The test harness uses tools in isolated network namespaces.

## Set up a remote client

1. Keep a console open. Verify the SSH and panel ports, the allowlist and a second management connection. Enable zone filtering and confirm your WAN and LAN assignments. If a custom zone already uses the name VPN, move its members and update its policies before continuing.
2. In **Network → WireGuard**, add a server. Choose an unused name such as `wg404a`, UDP port `51820` and a reachable lowercase endpoint such as `vpn.example.org` or an IP literal without brackets or port. Use an unused private IPv4 subnet such as `10.88.0.1/24` or a unique IPv6 ULA subnet such as `fd88::1/64`, or both. Enable the server. The supported prefixes are /24 through /30 and /64 through /126. Avoid overlaps with routes on either side.
3. Add a peer named Phone and enable it. Enter `10.88.0.2` and/or `fd88::2` as individual addresses. Empty client routes send only the tunnel server addresses through the VPN. Enter comma-separated CIDRs to replace those defaults. Include the server addresses if you still need them. The gateway restricts each peer to its own /32 and /128. Server changes recreate that server's interface, which resets counters and interrupts its peers briefly.
4. Review the public configuration and generated rules, apply and confirm from the original session within 120 seconds. A timeout, cancel or daemon restart during a trial restores the previous configuration. Keep a second independent way to reach the host. Disable or delete a server or peer by editing this same draft. Deleting the final server requires first removing VPN rules and policies that refer to the zone. Clear obsolete listener rules separately.
5. In **Zones**, add an ordered WAN to HOST UDP accept rule for the chosen port, scoped to the intended source where practical. Review and confirm. Check ordinary filters and any upstream port forwarding. VPN to HOST follows ordinary input rules by default. VPN to other zones defaults to drop. Configure forwarding, return routes and any NAT explicitly before sending LAN or Internet traffic through the tunnel. Other firewall managers can still deny traffic.
6. Open **Config and QR** under the confirmed peer and enter your current password. Scan locally or import `wg404.conf`. Use HTTPS with secure cookies, or access the loopback listener through SSH. The dialog closes after 60 seconds. Treat the QR, downloaded file and any screenshots as private keys. Download again after endpoint or route changes. Use **Refresh** to check handshake time and received and transmitted bytes.

Up to eight servers with 64 peers each are supported. Interface names start with `wg404` and have 1–10 additional lowercase letters, digits, underscores or hyphens. The daemon checks the link type, owner alias and public key before removing a recorded tunnel. It refuses conflicting names and overlapping active routes. Leave managed links out of other network managers. If an existing interface conflicts, choose a different name. Install kernel support before use and ensure it is available at boot.

## Encrypted backup and recovery

The root daemon saves private keys in `/var/lib/firewall404d/wireguard.keys` with mode 0600 inside a 0700 directory. This live file relies on filesystem permissions. Use encrypted storage for protection against offline disk access. The journal, database, audit log, preview and history contain no private keys. Public keys reference the local key file. Key generation happens when adding a draft row. Canceled drafts and deleted keys stay in that file, with a limit of 8192 keys. This allows historical recovery. Deleting a peer revokes its active access upon application. Restoring old history can reauthorize it.

With any server configured, including disabled servers, use **Configuration history and backups** and a trusted public age recipient. Both scheduled and manual backups include keys referenced by the confirmed configuration in a separate age-encrypted field inside the age archive. Preserve older encrypted backups if you need historical keys. Encrypt complete offline copies as described in [deployment](deploy.md#upgrade-and-recovery).

On the same gateway the normal JSON restore preview can reuse existing keys. For another gateway, first decrypt the outer archive on a trusted recovery workstation. Use a protected temporary directory and a trusted archive. Check the destination host key. In a console maintenance window, stop the panel and daemon on the destination, then stream keys to the locked import command over SSH. The commands below use Bash and an account with permission to run that specific command via noninteractive sudo.

```bash
set -euo pipefail
umask 077
age -d -i recovery.key -o restore.json backup.json.age
ssh -t admin@gateway sudo systemctl stop firewall404.service firewall404d.service
jq -er .wireguardKeys restore.json | base64 -d | age -d -i recovery.key |
  ssh -T admin@gateway sudo -n /usr/sbin/firewall404d -import-wg-keys
ssh -t admin@gateway sudo systemctl start firewall404d.service firewall404.service
```

The import verifies key pairs and server bindings and refuses to overwrite a conflicting entry. It merges keys without changing live network settings. Use **Restore from JSON** with `restore.json`, inspect the diff, apply and confirm. Remove the temporary decrypted archive securely. If import fails, investigate from the console and restart both services with the original state.

## Test in a disposable Linux VM

Use a current Ubuntu VM with Go matching `go.mod`, IPv6 and kernel WireGuard. Run from the source tree. Keep the fresh network namespace in the command. The integration test refuses nonempty namespaces.

```bash
sudo apt-get install -y iproute2 nftables util-linux kmod
sudo modprobe wireguard
go mod verify
go test -count=1 ./...
go test -c -o /tmp/fw404-wg.test ./test/integration
sudo unshare --net env FIREWALL404_WG_NS=yes FIREWALL404_WG_TIMEOUT=yes \
  /tmp/fw404-wg.test -test.run '^TestWireGuardTraffic$' -test.v -test.timeout 240s
```

Expect real TCP echoes through IPv4 and IPv6, a handshake and nonzero counters, timeout with the disabled peer, restored traffic after restart and after 120 seconds, and preservation of an external WireGuard link and nftables table. CI runs the shorter variant without the two-minute wait.

For a cold-boot check, use a disposable installed gateway and a second VM as a peer. Confirm the tunnel and verify a fresh SSH session and panel access. Apply a server disable and reboot before confirmation. Check that the original peer reconnects after boot and that the pending banner clears. Check QR import on a separate phone and recovery on a clean VM before using this in production.

## Open source components

The [Linux driver](https://git.zx2c4.com/wireguard-linux/tree/drivers/net/wireguard/main.c) uses GPL-2.0. The [WireGuard control library](https://github.com/WireGuard/wgctrl-go/blob/master/LICENSE.md) and [QR encoder](https://github.com/boombuler/barcode/blob/master/LICENSE) use MIT. The [netlink library](https://github.com/vishvananda/netlink/blob/main/LICENSE) uses Apache-2.0 and [age](https://github.com/FiloSottile/age/blob/main/LICENSE) uses BSD-3-Clause. The pinned dependency notices are in `docs/wireguard-notices.txt` in the source tree and `/usr/share/doc/firewall404/wireguard-licenses.txt` in installed packages. The recovery example uses [jq](https://github.com/jqlang/jq/blob/master/COPYING). VM checks can use [QEMU](https://www.qemu.org/docs/master/about/license.html).
