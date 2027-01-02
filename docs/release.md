# Firewall 404 v2.2.0

## Gateway changes

- Configure managed WAN links under **Interfaces > IPv4** and **Interfaces > IPv6**. Check per-family addresses, routes, neighbors, connections and traffic in **Status**. Offloaded traffic can bypass counters.
- Choose optional DHCP or static configuration, PPPoE over Ethernet or VLAN, L2TP with optional IPsec, legacy PPTP or serial modem PPP. See the [WAN setup guide](https://github.com/nz404/firewall404/blob/v2.2.0/docs/wan.md) before changing a live link.
- Find filtering and address translation in **Firewall > Rules & NAT**. Existing NAT bookmarks open the combined page.
- Use **Diagnostics** for connectivity checks, service status, bounded logs and a redacted report. Rule matching estimates likely causes. It cannot reproduce every kernel decision.

WAN modules require separate selection in `sudo firewall404-activate --modules`. Keep a management connection outside the test link. Verify SSH, dashboard access and routing before confirming a network change within 120 seconds. PPTP is insecure and plain L2TP does not encrypt traffic. Modem users should verify the data port and SIM PIN before dialing. Rollback cannot recover SIM attempts.

## Software updates

- Use `sudo firewall404-update --check` to list alternative versions or `sudo firewall404-update` to select a release by number.
- Administrators can choose a version under **System → Update**. Run `sudo firewall404-update --panel` from the server console to authorize one request for five minutes. Keep the console open and enter your password in the panel when prompted.
- The updater checks the selected package against a signed SHA-256 manifest before stopping services. It requires an independently verified signing fingerprint and a public age recipient for an encrypted offline backup under `/root/firewall404-*/system.tar.age`.
- Finish pending firewall changes and resume paused rules before installing. Plan downtime for both services. The console reports the outcome of the installation.

## Version selection

The updater lists stable releases with the required signature assets for the host. A 2.2.x installation can upgrade to a newer 2.x release or downgrade to an earlier patch in 2.2.x. Version 2.2.0 has no earlier patch in its series. An empty list is normal when no compatible alternative is available. A downgrade can remove security fixes.

## Installation and upgrade

The updater first ships in 2.2.0. On 2.1.1 or earlier, use a native package for this upgrade. The updater does not change the database schema from 2.1.1.

The signed APT and DNF channels are updated after successful Pages deployment. Follow the README to verify the repository key. For manual downloads the installer now requires GnuPG and `--fingerprint` with the full 40-digit signing fingerprint obtained independently. It verifies the signature on `SHA256SUMS` before checking package hashes. Unsigned downloads from older releases will be rejected. Use Go 1.27.5 and nFPM v2.49.2 to build packages. The application module minimum remains Go 1.26.12. Both package formats include third-party licenses and notices generated from the release binaries.

Choose the DEB or RPM for your architecture and verify it against `SHA256SUMS`. Follow the installation instructions in the repository README. The optional DHCP and DNS features need the dnsmasq executable. Avoid starting a second system-wide DNS or DHCP service.

Before upgrading, finish any pending changes and take an offline copy of the database, daemon state and configuration. Keep your old package and console access. Install the 2.2.0 package, retain your configuration and run `sudo firewall404-activate --resume`. For an existing plain HTTP listener on a network interface, run `sudo firewall404-activate --access`. Check a new SSH connection and panel login before closing the original session.

## Recovery and compatibility

The wizard requires a separate confirmation for wildcard listeners and public networks. Enroll all administrators in 2FA before adding a public network to the panel allowlist. You can continue to use a single admin address or a private subnet. Upgrading leaves existing access settings unchanged.

Configuration restores require a preview in the same session within five minutes. Restore clients using versions 1 through 5 must also preview first. Version 6 includes the backend, access policy, zones and managed network settings. A v6 snapshot without zones clears zones. Check forwarding separately.

Local history and the legacy JSON export are unencrypted. Configuration backups exclude accounts, authentication secrets and operating system files. For a full rollback, restore the matching offline state and old package together. See `/usr/share/doc/firewall404/deploy.md` on the installed host.

The 120-second confirmation window applies to network changes only. Software rollback requires a matching package and backup or a recoverable VM snapshot.
