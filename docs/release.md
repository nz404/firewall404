# Firewall 404 v2.2.1

This patch delivers the updated web panel to existing 2.2.0 installations. It does not require a database migration or change firewall policy.

## Interface setup

- Select a device under **Interfaces > Overview** to add an IP address, route or VLAN. Switching devices clears the external management override.
- Choose **New interface** to create an empty bridge or configure PPPoE, L2TP, PPTP or PPP. PPP uses a serial or USB modem. Bridge port assignment is not supported.
- Use **With schedule** in **Firewall > Rules & NAT** to filter rules by schedule. Existing Schedules and VLAN & Bridge bookmarks still work.

## Upgrade from 2.2.0

Keep console access, finish pending changes and take a backup. Run `firewall404-update --check` and then `sudo firewall404-update`. Select **Upgrade to 2.2.1**. Have your independently verified signing fingerprint and public age recipient ready. The installer stops services during the upgrade.

For the panel workflow, open **System > Update** and authorize one request with `sudo firewall404-update --panel` from the server console. For versions before 2.2.0, use the [native package instructions](https://github.com/nz404/firewall404/blob/v2.2.1/README.md).

Check a new SSH session and panel login, verify **Help > About** shows 2.2.1 and refresh the browser. The 120-second network rollback does not revert software upgrades. Keep the previous package and matching backup for recovery.
