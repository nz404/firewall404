# Firewall 404 v2.1.1 beta

This candidate updates the embedded web panel. Upgrading from 2.1.0 requires no configuration migration. Existing 2.0.x installations keep their rules and accounts. Enabling zones, local DHCP or DNS, or automatic backups requires administrator action.

## Panel changes since 2.1.0

- Select the Firewall 404 logo to return to the dashboard. Role-aware menus and page links support keyboard navigation and reloads.
- Review interface assignments, VPN peers, feed matches and service health in dedicated views. DHCP and DNS share one draft.
- Use System → Backup & History for configuration comparisons and restore previews. The pending confirmation bar remains visible across pages.

## Gateway features introduced in 2.1.0

- Assign interfaces to WAN, LAN, DMZ or custom zones. Preview directional policies and test new connections before confirming within 120 seconds.
- Filter and pause the live packet log. Turn on logging per rule and open a rule draft from a packet.
- Monitor interface traffic, system resources and services with embedded charts. Admins can inspect a bounded conntrack sample.
- Run optional dnsmasq DHCPv4 and forwarding DNS on selected LAN and DMZ interfaces. Check for existing listeners and competing DHCP servers first.
- Compare confirmed configurations and preview a restore. Schedule daily age-encrypted backups using an X25519 public key. Keep the private key offline and copy encrypted backups off the gateway.
- New accounts use English by default. Bahasa Indonesia remains available.

## Installation and upgrade

The signed APT and DNF channels are updated after successful Pages deployment. Follow the README to verify the repository key. For manual downloads the installer now requires GnuPG and `--fingerprint` with the full 40-digit signing fingerprint obtained independently. It verifies the signature on `SHA256SUMS` before checking package hashes. Unsigned downloads from older releases will be rejected. Use Go 1.27.5 and nFPM v2.49.2 to build packages. The application module minimum remains Go 1.26.12. Both package formats include third-party licenses and notices generated from the release binaries.

Choose the DEB or RPM for your architecture and verify it against `SHA256SUMS`. Follow the installation instructions in the repository README. The optional DHCP and DNS features need the dnsmasq executable. Avoid starting a second system-wide DNS or DHCP service.

Before upgrading, finish any pending changes and take an offline copy of the database, daemon state and configuration. Keep your old package and console access. Install the 2.1.1 candidate, retain your configuration and run `sudo firewall404-activate --resume`. For an existing plain HTTP listener on a network interface, run `sudo firewall404-activate --access`. Check a new SSH connection and panel login before closing the original session.

## Recovery and compatibility

The wizard requires a separate confirmation for wildcard listeners and public networks. Enroll all administrators in 2FA before adding a public network to the panel allowlist. You can continue to use a single admin address or a private subnet. Upgrading leaves existing access settings unchanged.

Configuration restores now require a preview in the same session within five minutes. Restore clients using versions 1 through 5 must also preview first. Version 6 includes the backend, access policy, zones and managed network settings. A v6 snapshot without zones clears zones. Check forwarding separately.

Local history and the legacy JSON export are unencrypted. Configuration backups exclude accounts, authentication secrets and operating system files. For a full rollback, restore the matching offline state and old package together. See `/usr/share/doc/firewall404/deploy.md` on the installed host.
