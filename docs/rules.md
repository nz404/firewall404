# Rules and network changes

## Firewall

Managed rules support IPv4, IPv6 or both. Lower priorities run first. Select a template or create a rule, check the conflict list, preview the generated batch and apply. Keep an independent connection open. Test a new connection before choosing **Keep changes** within 120 seconds. The original admin session can also roll back immediately.

The Linux rules view reads nf_tables, including iptables-nft. Refresh after any external changes. Chain positions are display numbers. Only simple uncommented TCP or UDP rules with supported expressions can be edited. The daemon rechecks the handle and original expression. External edits last until the next reload or reboot. Avoid simultaneous edits from multiple managers.

**Settings → Network** includes forwarding, the panel allowlist and the firewall backend. Persisting forwarding reapplies it at startup. Enabling IPv6 forwarding preserves existing router advertisement reception on interfaces configured to accept it. Review forwarding policy before enabling routing.

## Network

Both roles can refresh the inventory. Only an administrator can change it. The daemon uses rtnetlink for link, address and route operations. No interface or route text becomes a shell command.

1. **Interface** shows administrative and operational state, MAC, MTU and RX/TX totals. Create an empty bridge or VLAN (ID 1–4094). Bring the device up and set an MTU between 1280 and 65535 if needed. Remove addresses, static routes and dependent devices before deleting a managed bridge or VLAN.
2. **Address** accepts canonical host addresses with a prefix length. Address origin uses DHCP route metadata, systemd leases and address flags. Where a lease and SLAAC cannot be distinguished the display says dynamic. Dynamic, peer and special addresses remain read-only.
3. **Route** displays the kernel routing tables. Edit simple static unicast routes in the main table, including those with protocol boot. Enter a network prefix, interface, optional gateway and metric. Use metric 1 or higher for IPv6. The default prefixes are `0.0.0.0/0` and `::/0`. Editing replaces the original route within one trial. Kernel, learned, multipath and unsupported routes remain read-only.

The daemon checks ifupdown, netplan, NetworkManager and systemd-networkd files and runtime markers. Link type and name identify common container and VPN links. These are conservative indicators. Unrecognized external devices are also read-only by default. Select **Manage external objects for this change** only with console access. The owner may reapply its configuration and disconnect the current session. Loopback stays protected. Device deletion is limited to VLANs and bridges created by Firewall 404.

Review every preview, including deletion and restore. After applying, verify both directions of connectivity. A browser disconnect does not stop the daemon timer. A daemon restart discards unconfirmed changes and replays the last committed network plan. A reboot discards kernel-only trial state and replays the confirmed settings after the system network comes online. Independent managers can change dynamic state.

## Backup and history

Version 4 JSON backups include panel rules, aliases, the allowlist and the desired network settings managed by Firewall 404. Restore can remove managed settings omitted by the backup. Review the preview and test a second connection. Imported overrides require a fresh decision. Versions 1–3 restore only the older rule and alias payloads. The dashboard Undo button covers the previous managed firewall configuration. It does not reverse confirmed interface changes.

No JSON backup includes passwords, TOTP keys, recovery codes, sessions, TLS keys, system network files or unrelated kernel rules. Use the [offline backup procedure](deploy.md#upgrade-and-recovery) for full recovery.
