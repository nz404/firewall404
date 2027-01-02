# Installation and optional software

Use a disposable Linux gateway with provider console access, a backup and a second working SSH login. Install the matching package with APT or DNF so dependencies are resolved. A signed release can also be installed through the trusted installer with an independently verified signing fingerprint. Do not use a release download to test a local beta build.

Run `sudo firewall404-activate` after a first package install. Follow the dashboard wizard, then choose software by number. Type several numbers separated by spaces, such as `3 4`. Enter or `0` skips the software step. On a configured host run `sudo firewall404-activate --modules` to use this menu without restarting the panel or firewall. Resolve any pending rule changes first.

| Choice | Module | APT | DNF |
| --- | --- | --- | --- |
| 1 | FRR 10 | frr | frr |
| 2 | Suricata 8 | suricata | suricata |
| 3 | WireGuard | wireguard-tools | wireguard-tools |
| 4 | DNS and DHCP | dnsmasq-base | dnsmasq |
| 5 | Keepalived | keepalived | keepalived |
| 6 | Connection tracking daemon | conntrackd | conntrack-tools |
| 7 | Install all gateway modules | Choices 1–6 | Choices 1–6 |
| 8 | WAN connections (separate opt-in) | network-manager | NetworkManager |
| 9 | IPv4 PPPoE (separate opt-in) | ppp | ppp |
| 10 | [IPv4 L2TP](wan.md#l2tp) | xl2tpd, ppp | xl2tpd, ppp |
| 11 | L2TP with IPsec | Choice 10 plus strongswan-charon and strongswan-swanctl | Choice 10 plus strongswan |
| 12 | [Legacy PPTP](wan.md#legacy-pptp) (insecure) | pptp-linux, ppp | pptp, ppp if available |
| 13 | [Serial/USB modem](wan.md#serial-and-usb-modems) | ppp | ppp |

Choices 10, 11, 12 and 13 require explicit selection. Check configured package sources first. RPM hosts may need EPEL 9. The installer does not enable extra repositories for these modules. Keep stock services masked when using the isolated instances. Existing installations and configuration can cause a skip. Inspect the module summary before connecting.

Choice 9 checks for pppd and its PPPoE plugin. A pre-existing installation or configuration can prevent automatic installation. Review [PPPoE requirements](wan.md#pppoe) before connecting. The template service is never enabled at boot. The daemon starts confirmed profiles after installing the firewall.

Choice 8 uses the existing distribution package checks and preserves current installations. A newly installed NetworkManager stays masked. Starting a second network manager can interrupt SSH. Review interface ownership at the VM console first. See the [WAN guide](wan.md).

The Firewall 404 daemon never invokes a package manager. Package hooks check the host, prepare storage and install the service account. The interactive root command runs the selected transactions. Newly installed distribution daemons stay masked across reboots. This avoids duplicate listeners and competing routing processes. Firewall 404 starts its own instances only after the relevant gateway policy is configured. The WireGuard tools do not create a tunnel. A running kernel with WireGuard support is required.

Existing packages, custom unit files, service conflicts and old configuration can cause a module to be skipped. Review these cases on the console. The wizard never replaces an existing routing installation to change its major version. On Ubuntu, a new FRR installation can append the [private routing rules](../deploy/apparmor/frr-local) to unused local AppArmor includes. A site policy that already contains rules is left for the administrator to review. AppArmor remains enabled.

## Host checks and availability

The supported installer paths check Linux, the distribution ID and version, x86-64 or ARM64 userspace, kernel version, PID 1 and the systemd manager before installing. The current acceptance thresholds are Debian 11+, Ubuntu 22.04+ and DNF on the listed Enterprise Linux families or Fedora, Linux 4.18+ and systemd 239+. The package manager must be able to provide the declared dependencies. Activation also checks the fixed nftables and iptables-nft paths and reads the current ruleset. Restricted containers may lack the required network administration capability.

The table summarizes the official FRR indexes checked for the installer. Security revisions change. The live native package query takes precedence.

| Distribution | Native FRR family | Official FRR 10 fallback |
| --- | --- | --- |
| [Debian 11](https://deb.frrouting.org/) and [12](https://packages.debian.org/bookworm/frr) | Check enabled sources on 11, 8.x on 12 | amd64, arm64 |
| [Debian 13](https://packages.debian.org/trixie/frr) | 10.x | amd64, arm64 |
| [Ubuntu 22.04](https://packages.ubuntu.com/jammy/frr) and [24.04](https://packages.ubuntu.com/noble/frr) | 8.x | amd64, arm64 |
| [Ubuntu 26.04](https://packages.ubuntu.com/resolute/frr) | 10.x | amd64, arm64 |
| [Rocky 9](https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/Packages/f/) and [AlmaLinux 9](https://repo.almalinux.org/almalinux/9/AppStream/aarch64/os/Packages/) | 8.x | x86_64 only |
| [Rocky 10](https://dl.rockylinux.org/pub/rocky/10/AppStream/aarch64/os/Packages/f/) and [AlmaLinux 10](https://repo.almalinux.org/almalinux/10/AppStream/x86_64/os/Packages/) | 10.x | x86_64 only |
| Enterprise Linux 8 | Check enabled sources and core tools | x86_64 only |
| Fedora, Oracle Linux and unmatched releases | Check enabled sources | No automatic external source |

If FRR 10 is missing and an upstream build exists for this platform, a separate prompt displays its source. Only `1` accepts. The wizard uses the official [FRR APT repository](https://deb.frrouting.org/) or [FRR RPM repository](https://rpm.frrouting.org/) for that transaction only. Revisit the source when planning FRR security updates. The APT keyring exports only the signer `A90FC36D9429409798E9C2D874DEED43AB194DBF` from the [official key bundle](https://deb.frrouting.org/frr/keys.gpg) and is scoped with `signed-by`. The landing page lists different fingerprints. The pinned signer was verified against official signed indexes for [bullseye](https://deb.frrouting.org/frr/dists/bullseye/InRelease), [bookworm](https://deb.frrouting.org/frr/dists/bookworm/InRelease), [trixie](https://deb.frrouting.org/frr/dists/trixie/InRelease), [jammy](https://deb.frrouting.org/frr/dists/jammy/InRelease), [noble](https://deb.frrouting.org/frr/dists/noble/InRelease) and [resolute](https://deb.frrouting.org/frr/dists/resolute/InRelease). The RPM path checks the repository RPM digest, extracts only the public key, verifies the published fingerprint, and requires package signatures. DNF may retain the imported signing key. A changed repository RPM or signing key requires a fresh review. Never bypass a verification failure.

The RPM architecture check uses the upstream [EL 8](https://rpm.frrouting.org/repo/el8/frr10/repodata/repomd.xml), [EL 9](https://rpm.frrouting.org/repo/el9/frr10/repodata/repomd.xml) and [EL 10](https://rpm.frrouting.org/repo/el10/frr10/repodata/repomd.xml) package indexes. Each listed x86_64 binaries and source packages. No x86_64 package is substituted on an ARM server.

Suricata 8 is available from sources such as [Debian trixie-backports](https://packages.debian.org/trixie-backports/suricata) and [Ubuntu 26.04 Universe](https://packages.ubuntu.com/resolute/suricata) when enabled. The installer does not enable unrelated repositories. It reports `unsupported on this distro` when the required version, architecture or kernel support is unavailable. A failed refresh or signature check reports a separate error. Other independent modules can still be installed. After a failure, check the package manager logs and retry `sudo firewall404-activate --modules`.

## Completion and recovery

Run `cat /usr/lib/firewall404/BUILD-COMMIT` to compare the installed build with the expected Git commit. A `+local` suffix indicates uncommitted changes at build time. Minimal systems may omit package documentation, so the wizard reads this file from the application directory.

The completion banner requires both running systemd units, a listener owned by the web process and a working daemon status call. An installation error suppresses the success banner. Check the individual module results. A narrow console uses a plain title. Verify the displayed port and TLS fingerprint before signing in. The default account on a fresh install is `admin`. No password is printed.

Use `sudo journalctl -b -u firewall404d -u firewall404` and `sudo firewall404-safe` from the provider console if needed. Use `sudo firewall404-uninstall` to remove the main package. It retains application data, active kernel rules, optional packages and their service masks. Review those separately before returning the machine to another use. Do not unmask stock daemons while the gateway manages them.
