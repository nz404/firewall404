# Changelog

All notable changes to Firewall 404 are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Historical version numbers are preserved. Release dates use UTC.

## [Unreleased]

## [2.2.1] - 2027-01-02

### Changed

- Filter scheduled rules in **Firewall > Rules & NAT**. Existing Schedules
  bookmarks open the filtered list.
- Select the target in **Interfaces > Overview** before adding an address,
  route or VLAN. Choose **New interface** for an empty bridge, PPPoE, L2TP,
  PPTP or serial PPP. Existing VLAN & Bridge bookmarks open Overview.

## [2.2.0] - 2027-01-02

### Added

- Add optional serial and USB modem PPP with an APN, restricted dial
  numbers, single-use SIM PIN, reconnect and rollback confirmation.
- Add optional IPv4 PPTP for legacy ISPs with explicit risk acknowledgement,
  a pinned server route, scoped GRE tracking and 120-second rollback.
- Add optional IPv4 L2TP over an active WAN with a dedicated server route,
  optional strongSwan IKEv1 PSK transport and rollback confirmation.
- Add optional IPv4 PPPoE over Ethernet or a managed VLAN, stable WAN
  names, isolated pppd settings and confirmation with timed rollback.
- Split IPv4 and IPv6 configuration and status. Use per-family live edits
  for managed WAN connections, with DHCP, optional DHCPv6 and a prefix
  hint, static addresses and rollback. Offer NetworkManager separately
  in the activation menu.
- Show per-interface IPv4 and IPv6 traffic from named nftables counters,
  with offload warnings, address uptime and ARP or NDP neighbors.
- Add admin diagnostics for IPv4 and IPv6 probes, network tables, service
  control, bounded logs, live rules, rule matching and health checks.
  Download a summary without raw logs, network addresses or secrets.
- Select a signed release for upgrade or a compatible patch downgrade with
  `firewall404-update` or the administrator-only System → Update page.
  Installation requires console authorization and creates an encrypted
  offline backup before replacing the native package.

### Changed

- Combine firewall rules and NAT in **Firewall > Rules & NAT**. Existing
  links to the NAT page open the combined view.

### Security

- Block installation during pending rule changes or paused protection.
  Require a fresh administrator password and a one-use, five-minute console
  authorization for installation from the panel.

## [2.1.1] - 2027-01-01

### Added

- Add role-aware navigation, breadcrumbs and reloadable page links for the 2.1.1 beta panel.
- Add dedicated views for service health, active connections, packet and audit logs, configuration history and help.

### Changed

- Open the dashboard from the Firewall 404 logo. Keep pending rollback controls visible while navigating.
- Update the sign-in screen, responsive editors, status tables and README previews in the existing light and dark themes.
- Keep DHCP and DNS changes in one draft while switching between their tabs.

### Fixed

- Show confirmed CAKE bandwidth separately from edits when refreshing status.
- Improve configuration diff contrast and close the WireGuard export dialog on navigation.

## [2.1.0] - 2026-12-30

### Added

- Select optional gateway software in the activation wizard. Check compatibility before installation and require separate consent for the verified FRR repository.
- Display build provenance, access details, service health and recovery commands after activation. Existing installations can use `sudo firewall404-activate --modules`.
- Group interfaces into WAN, LAN, DMZ and custom zones. Preview rules and policies for traffic between zones before applying them.
- View interface traffic, system resources and service health on the dashboard. Administrators can inspect active connections, filter the live packet log and draft a rule from a log entry.
- Configure DHCPv4 and DNS forwarding with dnsmasq on selected LAN and DMZ interfaces.
- Filter IP addresses and domains using blocklists, monitor DNS matches, add exceptions and apply country rules by zone and direction.
- Manage WireGuard servers and peers in a dedicated VPN zone. Generate client profiles and QR codes locally.
- Configure Multi-WAN failover and shape upload and download traffic with CAKE.
- Enable Suricata IDS or IPS per interface, or configure IPv4 BGP and OSPFv2 with FRRouting.
- Set up an active/standby IPv4 gateway pair with Keepalived, conntrackd and an independent lease witness.
- Compare configuration snapshots, preview restores and schedule daily backups encrypted with age.
- Receive rate-limited Telegram or Discord alerts for WAN outages, repeated login failures, failed list updates and rollbacks.
- Run `sudo firewall404-safe` to pause managed rules, restore a previous configuration or recover panel access from the console.
- Follow the device's light or dark theme automatically. New accounts use this mode by default. Existing accounts keep their saved theme.
- Report vulnerabilities privately using the [security policy](SECURITY.md). GitHub issue forms and a pull request checklist cover bug reports, feature requests and testing.

### Changed

- The activation wizard lists detected interfaces, addresses and ports. It asks permission before contacting an external service to look up a public IP.
- Release builds now use Go 1.27.5 and nFPM 2.49.2. The minimum Go version for the application is 1.26.12.
- DEB and RPM packages include third-party licenses and notices generated from the release binaries. CI checks the packaged notices and fails if required tests are missing or skipped.
- Run Linux integration tests from `./test/integration`. Browser tests, repository checks and test helpers have separate directories under `test/`. See the [test guide](docs/vm.md#build-and-automated-checks).

### Fixed

- Keep the build identifier available to the activation wizard on minimal installations that exclude files under `/usr/share/doc`.
- BGP previews on FRR 10.5.1 use `vtysh -C` to avoid a `bgpd -C` abort with active peers. [Ubuntu AppArmor instructions](README.md#optional-dynamic-routing-with-frr) cover access to the private routing directory.
- Newly created bridges and VLANs retain their Firewall 404 ownership marker on kernels that ignore the interface alias during creation. The daemon verifies the new interface before setting the marker.

### Security

- The release workflow signs packages, checksum manifests and APT and DNF repository metadata. See the [repository setup guide](docs/repositories.md).
- The wizard requires explicit confirmation for wildcard listeners and public network access. All administrators must enable two-factor authentication before expanding the panel allowlist to a public network. Existing access settings stay in place on upgrade.
- Console password recovery only updates existing accounts. The daemon limits root socket clients to the defined console operations.

### Breaking changes and upgrade steps

- For release downloads, `install.sh` now requires GnuPG and `--fingerprint` with the full 40-digit signing fingerprint obtained independently. Unsigned releases are rejected. Follow the [package verification instructions](README.md#install-a-package).
- Restore clients must preview the same configuration in the same session within five minutes before applying it. This also applies to backup formats 1 through 5. Restoring a version 6 snapshot without zones clears existing zones.

Before upgrading from 2.0.x, resolve pending changes, keep console access and [back up the database, daemon state and configuration together](docs/deploy.md#upgrade-and-recovery). Keep the previous package. After installation, run `sudo firewall404-activate --resume` and verify a new SSH connection and panel login. Zones, DHCP, DNS and scheduled backups remain off until configured.

## [2.0.2] - 2026-12-26

### Added

- Interface, address and route management through Linux netlink, including bridges, VLANs, static addresses and main-table static routes.
- Interactive panel access setup for a local SSH tunnel, direct HTTPS or a trusted reverse proxy. Administrators can configure IPv4 and IPv6 client allowlists.
- A session verification table for existing schema version 5 databases.

### Changed

- Extended the confirmation window for pending changes from 60 to 120 seconds.
- New accounts default to English. Existing accounts retain their language preferences.

### Breaking changes and upgrade steps

- A plain HTTP listener on a non-loopback address requires reconfiguration.
- The 2.0.1 daemon cannot read the new network journal fields. Downgrading only the binary can prevent recovery.

To upgrade from 2.0.1, keep console access, resolve pending changes and [back up the database, daemon state and configuration together](https://github.com/nz404/firewall404/blob/v2.0.2/docs/deploy.md#upgrade-and-recovery). Retain the old package. Verify the new package against `SHA256SUMS` and install it while preserving local configuration. Run `sudo firewall404-activate --resume` from the console. For a previous non-loopback HTTP listener, use `sudo firewall404-activate --access` to choose a safe mode. Test a new SSH session, panel login and forwarding before closing the original session.

For recovery, stop both services and restore the matching package and complete snapshot together.

[Release and packages](https://github.com/nz404/firewall404/releases/tag/v2.0.2) · [Pull request #2](https://github.com/nz404/firewall404/pull/2)

## [2.0.1] - 2026-12-26

### Added

- A privileged firewall daemon communicating with the unprivileged web application through a Unix socket.
- Live kernel rule inspection and editing, SSH and panel access protection, and a 60-second rollback window.
- Embedded web assets, installation and removal scripts, and automated DEB and RPM builds for AMD64 and ARM64.

### Changed

- Migrated the application from Node.js to Go, retaining IPv4 and IPv6 firewall and NAT management, authentication, TOTP, audit logs and backups.

### Breaking changes and upgrade steps

The Go services replace the legacy Node.js deployment. Finish pending changes, take a full snapshot and stop legacy writers before copying the database, journal and configuration. Install the package manually and complete the [offline migration and cutover](https://github.com/nz404/firewall404/blob/v2.0.1/docs/deploy.md#6-migrasi-dari-node) before activation. Test a fresh SSH connection and forwarded services before confirming cutover.

[Release and packages](https://github.com/nz404/firewall404/releases/tag/v2.0.1) · [Pull request #1](https://github.com/nz404/firewall404/pull/1)

[Unreleased]: https://github.com/nz404/firewall404/compare/v2.2.1...beta
[2.2.1]: https://github.com/nz404/firewall404/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/nz404/firewall404/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/nz404/firewall404/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/nz404/firewall404/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/nz404/firewall404/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/nz404/firewall404/commits/v2.0.1
