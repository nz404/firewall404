# Firewall 404

Manage Linux firewall rules, NAT and network interfaces from a small Go web panel. Preview changes, test a new connection and keep them within **120 seconds**. If you lose contact, the root daemon rolls back the pending change.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img src="docs/images/dashboard.png" alt="Firewall 404 dashboard with resource usage, interface traffic, service status and active connections">
</picture>

*Firewall 404 2.1.1 dashboard with sample traffic and connection data.*

<details>
<summary>Firewall rules, sign-in and account settings</summary>

![Firewall rules with a port forward, a scheduled maintenance rule and a block rule](docs/images/firewall.png)

![Sign-in form with an optional two-factor authentication code](docs/images/login.png)

![Account settings with language, theme and password controls](docs/images/settings.png)

</details>

<details>
<summary>Mobile screenshots</summary>

| Dashboard | Sign-in | Account settings |
| :---: | :---: | :---: |
| ![Mobile dashboard](docs/images/dashboard-mobile.png) | ![Mobile sign-in form](docs/images/login-mobile.png) | ![Mobile account settings](docs/images/settings-mobile.png) |

</details>

[2.2.1 release notes](docs/release.md) · [Release downloads](https://github.com/nz404/firewall404/releases) · [Deployment](docs/deploy.md) · [Network and rules](docs/rules.md) · [VM checks](docs/vm.md)

Select the **Firewall 404** logo to return to the dashboard. The menu follows your account role. Open **Help → Documentation** for guides or **Help → About Firewall 404** for the installed version.

New accounts start in English and follow the device's light or dark theme. Under **System → General → Appearance**, choose **Auto (follow system)**, **Light** or **Dark** and select **Save appearance**. Bahasa Indonesia is also available.

## Features

- Optional active/standby IPv4 gateway pair with Keepalived, conntrackd and an independent lease witness.
- Optional FRRouting for IPv4 BGP and OSPFv2, with exact peer prefix filters and separate forwarding policies.
- Optional Suricata 8 IDS and inline IPS per zone interface with ET Open, alert filtering and reviewed SID exceptions.
- Optional WAN upload and download limits with CAKE, IFB and NAT-aware per-device fairness.
- Optional Multi-WAN failover with independent IPv4 and IPv6 priorities, health checks, reply routing and switch history.
- Optional IPv4 and IPv6 country blocking with reviewed DB-IP Lite updates per interface zone.
- Optional [WireGuard VPN](docs/wireguard.md) with its own zone, dual-stack client profiles, local QR codes, handshake times and transfer counters.
- Optional dynamic IP and DNS filtering, source status, short-lived match logs and reviewed exceptions.
- Optional WAN, LAN, DMZ and custom interface zones with ordered filter rules and directional policies.
- IPv4 and IPv6 filters, port forwarding, redirect, SNAT and masquerade with nftables and iptables-nft support.
- Optional dnsmasq DHCPv4 and forwarding DNS on explicitly selected LAN and DMZ interfaces.
- Dashboard with interface traffic charts, CPU, RAM, root disk usage, uptime, service checks and a searchable conntrack sample for admins.
- Admin-only live packet log with filters, pause and rule drafts. The live feed uses bounded memory.
- Configuration history with field comparisons, reviewed restores and optional daily encrypted backups.
- Rule previews, aliases, priorities, schedules, counters, conflict warnings and audit history. Use **Firewall > Rules & NAT > With schedule** to find rules with a start or end time.
- Interface, Address and Route views with reversible network changes over Linux netlink.
- Admin and viewer accounts, TOTP, single-use recovery codes, session revocation and rate limits.
- Local SSH tunnel, direct HTTPS or a trusted reverse proxy. Panel access accepts IPv4 and IPv6 addresses and CIDRs.
- An unprivileged web service, a root daemon and a restricted Unix socket. No web terminal.

## Signed APT and DNF repositories

Available after the maintainer [configures signing and deploys the first stable release](docs/repositories.md). GitHub Pages serves the latest stable packages for amd64 and arm64. Older assets remain on GitHub Releases. If the site or trusted fingerprint is unavailable, stop and check the release announcement.

**Verify the public key first**

Install curl, GnuPG and CA certificates using your distribution. In Bash, get the full 40-character signing fingerprint from a trusted maintainer announcement independent of the Pages download. Replace the placeholder below. Run the remaining commands in the same shell only after verification succeeds.

```bash
base=https://nz404.github.io/firewall404
expected=REPLACE_WITH_TRUSTED_UPPERCASE_FINGERPRINT
key=$(mktemp)
(
  set -eu -o pipefail
  [[ $expected =~ ^[A-F0-9]{40}$ ]]
  curl -fsS --proto '=https' "$base/firewall404.asc" -o "$key"
  actual=$(gpg --batch --show-keys --with-colons "$key" |
    awk -F: '$1=="pub"{p=1} p && $1=="fpr"{print $10; p=0}')
  [[ $actual == "$expected" ]]
  echo "Verified $actual"
) || { rm -f "$key"; echo 'Key verification failed. Stop here.' >&2; }
```

**Debian and Ubuntu**

```bash
sudo install -d -m 0755 /etc/apt/keyrings &&
sudo install -m 0644 "$key" /etc/apt/keyrings/firewall404.asc &&
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/firewall404.asc] $base/apt stable main" |
  sudo tee /etc/apt/sources.list.d/firewall404.list >/dev/null &&
sudo apt update && sudo apt install firewall404
```

**Fedora and RHEL family**

```bash
sudo install -m 0644 "$key" /etc/pki/rpm-gpg/firewall404.asc &&
sudo tee /etc/yum.repos.d/firewall404.repo >/dev/null <<'EOF'
[firewall404]
name=Firewall 404 stable
baseurl=https://nz404.github.io/firewall404/rpm/$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/firewall404.asc
includepkgs=firewall404
EOF
```

After the file is installed, run `sudo dnf --refresh install firewall404`. Check each import prompt against the trusted fingerprint. DNF may prompt separately for metadata and packages.

Remove the temporary key with `rm -f "$key"`. For a new installation run `sudo firewall404-activate`. Before upgrades follow the backup and console precautions below. Use `sudo apt update && sudo apt install --only-upgrade firewall404` or `sudo dnf --refresh upgrade firewall404`. Never bypass a signature error.

APT authenticates InRelease or Release.gpg and checks the package hashes in the signed index. Detached DEB signatures are also published for manual verification. DNF checks signed repomd.xml and the signature embedded in each RPM. See [apt-secure](https://manpages.debian.org/bookworm/apt/apt-secure.8.en.html) and [DNF configuration](https://dnf.readthedocs.io/en/latest/conf_ref.html).

## Install a package

The examples below apply after v2.2.1 is published. To test an unreleased build, build from the beta commit and verify the installed build marker as described in the [VM checks](docs/vm.md).

Use a Linux host with systemd, nftables and IPv6 support. Keep console access and a second SSH session available. Check the architecture with `uname -m`. Download the matching package, `SHA256SUMS`, `SHA256SUMS.asc` and `firewall404.asc` from [GitHub Releases](https://github.com/nz404/firewall404/releases) for v2.2.1.

| System | CPU | Package |
| --- | --- | --- |
| Debian / Ubuntu | amd64 | `firewall404_2.2.1-1_amd64.deb` |
| Debian / Ubuntu | arm64 | `firewall404_2.2.1-1_arm64.deb` |
| Fedora / RHEL family | x86_64 | `firewall404-2.2.1-1.x86_64.rpm` |
| Fedora / RHEL family | aarch64 | `firewall404-2.2.1-1.aarch64.rpm` |

Use `install.sh` from a trusted checkout and set `expected` to the full 40-digit release signing fingerprint from an independent maintainer announcement. The key offered alongside the download cannot establish trust on its own. With GnuPG installed, run one block in the download directory. Replace `./install.sh` with the path to your trusted installer. Stop if verification fails.

**Debian and Ubuntu**

```bash
pkg="firewall404_2.2.1-1_$(dpkg --print-architecture).deb"
bash ./install.sh --fingerprint "$expected" --verify "./$pkg" &&
  sudo apt install "./$pkg"
```

**Fedora and RHEL family**

```bash
pkg="firewall404-2.2.1-1.$(uname -m).rpm"
bash ./install.sh --fingerprint "$expected" --verify "./$pkg" &&
  sudo dnf install "./$pkg"
```

To download the latest signed release and activate it, run `bash install.sh --fingerprint "$expected"` from the trusted checkout. The installer refuses missing or invalid signatures. Earlier unsigned downloads are unsupported by this path. The explicit `--source` mode trusts the current checkout and builds locally.

Use Go 1.27.5 for the release build, with Make, Git and Bash. The application keeps Go 1.26.12 as its module minimum. CI reads the `toolchain` directive in `go.mod`. The package builder uses nFPM v2.49.2. Run `make test`, then `make tools` and `make packages ARCH=amd64 NFPM="$PWD/bin/tools/nfpm"`. Repeat with `ARCH=arm64`. Check the version printed by `sh deploy/packaging/version.sh` before packaging.

The package includes `/usr/share/doc/firewall404/THIRD-PARTY-NOTICES.txt` generated from the actual binary dependencies. The repository build checks the embedded text in both package formats before publishing. After changing dependencies, run `go run ./deploy/packaging/notices -wireguard > docs/wireguard-notices.txt` from the repository root in Bash. Then run `make test` to verify the dependency files and the checked-in notices.

## Activate

First activation offers a [numbered software menu](docs/installation.md). Choose FRR 10, Suricata 8, WireGuard, DNS/DHCP, Keepalived or conntrackd. Enter skips installation, and `7` installs all compatible modules. The installer asks separately before using an official FRR repository. Existing installations can use `sudo firewall404-activate --modules` without restarting the firewall. Keep console access until a second SSH login and the dashboard work.

```bash
sudo firewall404-activate
```

Create the first `admin` password with **at least 8 characters and at most 72 UTF-8 bytes**. The wizard lists interfaces, addresses, protected SSH ports and listening TCP ports. Type a menu number or press Enter to accept the displayed default. Use `0` to go back and `-1` to cancel in the menus. At the final review choose `1` to save. Enter cancels at that prompt.

The wizard suggests one assigned address and your SSH client or a private subnet when available. With no suitable suggestion, enter a client IP or network. Start with an individual admin IP, a private subnet or an SSH tunnel. Enable two-factor authentication (2FA) for every administrator before allowing a public network. Run `sudo firewall404-activate --access` to change the listener. Wildcard listeners and public network grants require an extra confirmation in the wizard. Enter cancels at this prompt. Existing settings are preserved on upgrade. The panel also checks enrollment when expanding a public allowlist, including when restoring a backup.

Keep console access and check the SSH ports before saving. Use `sudo firewall404-activate --ssh-port 2222` on first installation if needed. When connected by SSH, use `sudo --preserve-env=SSH_CONNECTION firewall404-activate` if permitted by your sudo policy to suggest the SSH client for the allowlist. Check that your browser will use that address.

| Mode | How to connect |
| --- | --- |
| Local network | Open the displayed HTTPS URL on the selected local address. Compare the SHA-256 fingerprint from the console. |
| Public IP | Select an assigned public address or enter an external address and choose the local listener behind NAT. |
| SSH tunnel | Bind to 127.0.0.1 and use the tunnel below. |
| Reverse proxy | Enter the upstream bind address and the trusted proxy IP. Terminate HTTPS at the public endpoint. A non-loopback upstream also uses HTTPS. See [proxy setup](docs/deploy.md). |
| All interfaces | Advanced HTTPS listener covering both address families. Check exposure on every network. |

Public IP detection checks interfaces first. Only the explicit lookup option sends an HTTPS request to [ipify](https://www.ipify.org/) for the outgoing IPv4 address. You can enter it manually instead. The generated certificate includes the selected local and external IPs. Your router may require TCP port forwarding. Carrier NAT can prevent inbound access.

For an SSH tunnel with panel port 8443, run the following on your workstation and open [the local panel](http://127.0.0.1:18080/). Substitute the actual panel port.

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8443 operator@SERVER
```

WAN and LAN choices are optional. They prefill **Interfaces → Assignments & Zones** when there is no saved zone configuration. Review the draft and enable filtering separately. Firewall changes still require confirmation within 120 seconds.

If setup stops after saving, run `sudo firewall404-activate --resume`. If it stops before saving, rerun the wizard. See [recovery and verification](docs/deploy.md#4-change-panel-access).

Restrict the allowlist before publishing the panel. In **System → Advanced**, include the current client address shown next to the allowlist. For a local tunnel include `127.0.0.1`. Enable 2FA under **System → Security & 2FA** and store the recovery codes offline. To reconfigure access later, run `sudo firewall404-activate --access` at the console.

## Use the network menus

- **Interface** shows link state, MAC, MTU and traffic. Create a bridge or VLAN, bring a link up or down, set its MTU or delete an unused managed device.
- **Address** shows address origin when known. Add and remove static addresses such as `192.0.2.10/24` and `2001:db8:1::10/64`.
- **Route** lists routing tables. Add, edit or remove simple main-table static routes. Use `0.0.0.0/0` or `::/0` for a default route. Enter a gateway and metric as needed.
- **Zones** assigns each interface to one zone or leaves it unassigned. Administrators can review and apply a draft. Viewers have read-only access.

External links start read-only. A manager may reapply its own configuration after an override. See [supported operations and limits](docs/rules.md). Test SSH and the panel from a new connection before choosing **Keep changes** in the original session.

Appearance saves immediately without a password. Sensitive actions ask for your password once per session for a fixed 10-minute window. Changing your password ends all your sessions.

## Optional high availability

HA starts off, including after an upgrade. It supports two Linux gateways and one floating IPv4 address on a shared Ethernet subnet. **One independent witness host is required**. It arbitrates leases and carries no gateway traffic. A second witness or a cloned running witness can issue conflicting leases. Keep the witness outside both gateway failure domains. If it becomes unreachable, the pair withdraws the VIP. The local firewall and node addresses remain available. Plan for interruptions and keep independent console access.

### Components

Use the distribution security updates for [Keepalived](https://keepalived.org/download/) and [conntrackd](https://conntrack-tools.netfilter.org/manual.html). Both projects use GPL-2.0-or-later. See the source notices in the Debian packages under `/usr/share/doc/keepalived/copyright` and `/usr/share/doc/conntrackd/copyright`. Debian 13 lists [Keepalived 1:2.3.3-1](https://packages.debian.org/trixie/keepalived) and [conntrackd 1:1.4.8-2](https://packages.debian.org/trixie/conntrackd). Ubuntu 26.04 lists [Keepalived 1:2.3.4-1](https://packages.ubuntu.com/en/resolute/amd64/keepalived) and [conntrackd 1:1.4.9-1](https://packages.ubuntu.com/en/resolute/conntrackd). HA reuses the existing [kernel WireGuard and Go libraries](docs/wireguard.md). It requires no feed, account, subscription, new Go module or mandatory package.

On dedicated gateways run `sudo firewall404-activate --modules` and choose `5 6` for Keepalived and conntrackd. Do not enable their distribution services alongside this module. Check for existing instances, custom sockets and conflicting ports first. The daemon checks standard instance paths, generates private configurations, validates Keepalived and manages its own children. It leaves system configuration files untouched. An existing custom instance may evade detection. Avoid mixing these deployments. HA manages only its own `inet firewall404_ha` guard table and its leased address.

### Set up a pair

1. Give A and B distinct permanent IPs on the same subnet, for example `192.0.2.1/24` and `192.0.2.2/24` on `lan0`. Reserve `192.0.2.254` outside DHCP and verify it is unused. Choose the same zone names, interface names, zone ordering and VRID (for example 44) on both nodes. Configure matching forwarding, routes and upstream access separately. Keep SSH and the panel reachable via each node's permanent address. Avoid two independent DHCP servers on the same LAN.
2. Provision a dedicated Linux WireGuard mesh outside panel VPN management. Prefer a separate physical path independent of the VIP. On `sync0` give A, B and the witness one IPv4 address each, respectively `10.40.0.1/24`, `10.40.0.2/24` and `10.40.0.3/24`. Use three distinct private keys. On each machine configure two direct peers, each with exactly the corresponding remote tunnel IP as its sole `AllowedIPs` /32. Verify public keys out of band and route both peers over that device. Start the tunnel before Firewall 404 at boot. Back up keys separately with encryption.
3. Permit the chosen WireGuard UDP transport only between the three endpoints. Inside the tunnel permit VRRP (IP protocol 112), UDP 3780 for state and TCP 44045 for policy between A and B. Permit TCP 44044 from the gateways to the witness. Permit replies and keep these internal services inaccessible on other links. The module does not add allow rules. Avoid conflicts with management listeners.
4. Build the optional witness from the same checkout on Linux and run the following on the independent host. Supervise this single process on boot after the tunnel is ready. Reading WireGuard configuration requires network administration privileges.

```sh
go build -o ./firewall404-witness ./cmd/firewall404-witness
sudo ./firewall404-witness -link sync0 -local 10.40.0.3 -a 10.40.0.1 -b 10.40.0.2
```

5. In **Services → High Availability** on A choose the VIP interface, address, link, local, peer, witness and VRID. Review and apply. Refresh status, test management from a new connection and confirm within 120 seconds. Repeat on B with local and peer reversed. Only use the VIP as the client gateway once both nodes report a matching policy and a ready peer. Turning HA off on both releases the VIP and stops replication. Turn it off before changing pair identity.

### State, policy and maintenance

Keepalived runs unicast VRRP. The controller requires MASTER and an exclusive witness lease before adding a kernel-expiring /32 and announcing it by ARP. The witness waits 20 seconds after startup and holds each grant for 20 seconds. The controller renews every second, stops authorizing after six seconds without renewal and sets an eight-second address lifetime. A transfer can take about 25 seconds or longer. A returning peer does not preempt the current owner. This assumes functioning clocks, kernel timers, trusted peers and one witness. The witness keeps the current policy digest in memory. Verify policy agreement before restarting it. This is not hardware fencing. Avoid suspending or restoring running VM snapshots.

The witness compares enabled firewall and NAT rules, zone mappings, zone policies, zone rules and default logging. On a mismatch the standby may be unable to take over. After each committed policy change on the active gateway, choose **Review policy sync** on the standby, inspect the diff, apply, test and confirm locally within 120 seconds. This replaces rules including disabled entries, aliases and zone policies. It preserves node addresses, accounts, management access, secrets, HA identity and other local services. Keep these node-specific settings compatible separately. The peer cannot remotely apply a configuration. The review expires after five minutes.

conntrackd uses FTFW to replicate TCP and UDP state and requests resynchronization at startup. Peer readiness reports heartbeats and policy agreement. Check actual flows separately using `sudo conntrack -L`. State replication is asynchronous. Connections may need to reconnect, especially on repeated handovers with stale TCP windows, changed WAN addresses or NAT mappings. Firewall 404 leaves [kernel TCP validation](https://docs.kernel.org/networking/nf_conntrack-sysctl.html) unchanged.

For a rolling upgrade, take separate encrypted backups and check version compatibility. Keep the witness running. Upgrade B while A serves traffic. Wait for B to return, verify policy and replicated flows, then review **Enter maintenance** on A. Confirm only after B owns the VIP and traffic works. Upgrade A while B serves traffic. Check A, leave maintenance, confirm and verify B remains active. Stop on a failed check. Never restart both gateways together. If a child fails, inspect HA status, correct the cause and restart the affected standby service before proceeding.

### Isolated HA traffic test

On an empty disposable Linux VM with Go and the source tree, run the following. Stop only the fresh package services in this lab. The test requires root in an empty network namespace and creates separate gateway and server namespaces, ephemeral WireGuard keys, a witness and real forwarded TCP connections.

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends keepalived conntrackd conntrack iproute2 nftables util-linux
sudo systemctl stop keepalived.service conntrackd.service
sudo modprobe wireguard
go test ./...
go test -c -o ./ha.test ./internal/firewall
sudo unshare --net env FIREWALL404_HA_NS=yes ./ha.test -test.run '^TestHATraffic$' -test.v -test.timeout 180s
```

Expect an ESTABLISHED flow on B, successful echoes on the same connection after manual maintenance, then a new flow opened on B surviving loss of B's sync link and takeover by A. The test checks VIP removal on shutdown. An additional lab-only variant adds `FW404_HA_LAB_LIBERAL=yes` after `env` to repeat both transfers on one connection with relaxed TCP window validation inside the two disposable gateway namespaces. This explicitly changes the test conditions. Do not use it as evidence of repeated handover continuity under default settings.

## Optional dynamic routing with FRR

Dynamic routing starts off on new installations and upgrades. Installing FRR through the wizard leaves dynamic routing off. Firewall 404 does not open firewall ports or enable IP forwarding automatically. A gateway administrator chooses the peers and networks. The module uses IPv4 unicast BGP and OSPFv2 on numbered interfaces in active zones. It does not configure BGP multihop, OSPFv3, authentication or redistribution.

### Packages and coexistence

[FRRouting](https://docs.frrouting.org/en/latest/index.html) is distributed under GPLv2. Use the FRR 10 series. See [upstream releases](https://github.com/FRRouting/frr/releases), including 10.7.0, and install the current security updates from your distribution. The VM test used [Debian 13](https://packages.debian.org/en/stable/frr) package `10.3-3+deb13u1`. [Ubuntu 26.04](https://packages.ubuntu.com/en/resolute/frr) lists `10.5.1-1ubuntu4.1` for amd64. Package versions vary by architecture. There is no feed, subscription or new Go library.

Select `1` in `sudo firewall404-activate --modules`. The wizard checks for FRR 10, protects existing configurations and masks a newly installed stock unit. See the [source and architecture matrix](docs/installation.md#host-checks-and-availability).

The daemon rejects detected stock FRR sockets, PID files or other FRR processes in the same network namespace. It generates isolated configs, PID files, private VTY sockets and a Zebra socket below `/run/firewall404-routing`. It leaves `/etc/frr` and stock services alone. A packaged deployment uses transient [systemd](https://github.com/systemd/systemd/blob/main/LICENSES/README.md) services with fixed arguments for FRR, which requests CAP_SYS_ADMIN on Debian. The firewall daemon's own capability bounding set stays unchanged. The routing processes use FRR's privilege drop, with TCP management disabled. Use trusted routing links and restrict TCP 179 and IP protocol 89 to the intended neighbors. On WAN, check the existing zone policy before expecting adjacency.

**Ubuntu AppArmor.** With a new FRR installation the wizard can extend unused local includes for the private runtime directory. For a custom profile, review [the private path rules](deploy/apparmor/frr-local) and the [Ubuntu AppArmor guide](https://ubuntu.com/server/docs/how-to/security/apparmor/). Leave enforcement enabled.

### Configure a gateway

1. Open **Services → Dynamic Routing (FRR)** as an administrator. Set a unique IPv4 router ID. Confirm IP forwarding and the zone policies for transit separately. For example, LAN to a custom TRANSIT zone needs an explicit allow policy.
2. For BGP enter a local AS, the connected interface, on-link neighbor address and remote AS. Supply between 1 and 32 exact IPv4 CIDRs per import list, separated by commas. Wildcards, default routes and arbitrary FRR commands are rejected. **An empty export list denies every advertisement.** Explicit exports must match connected networks. Each neighbor has independent filters in both directions and an outbound local AS-path filter. There is no implicit redistribution.
3. For OSPF select one interface per network, its exact connected IPv4 CIDR and dotted area ID such as `0.0.0.0`. Each selected interface must have one IPv4 prefix. Only explicitly selected links participate. Passive is selected initially and advertises the network to other OSPF neighbors without forming an adjacency on that link. Clear passive for discovery on a broadcast network. Set a neighbor address only for a non-broadcast multi-access network. OSPF shares link-state information with adjacent routers. Use a trusted segment.
4. Review the generated configuration. Both preview and apply check syntax with each selected daemon's `-C` mode. FRR 10.5.1 can abort on an active peer during `bgpd -C`. For that version only, BGP requires `/usr/bin/vtysh` and uses `vtysh -C` offline as the `frr` user with private configuration files. A missing validator or a failed check stops the change. The panel accepts typed fields only. Check BGP state, OSPF neighbors, learned routes and a second management connection before confirming within 120 seconds. A trial that expires, is cancelled or is interrupted by daemon restart restores the committed settings. Reconvergence takes time. **Review turning off** stops the managed processes and removes their policy rules.

Reserve IPv4 table 214 and policy priorities 31998 and 31999. Forwarded traffic uses existing non-default main-table routes first, then non-default routes learned by Zebra. Local connections, including gateway SSH and panel replies, skip these two rules. Other policy rules may take precedence. The daemon verifies the selectors after installation. If a managed daemon exits, the module withdraws its forwarding policies and reports the failure. Check status after an upgrade. A missing optional package leaves the base firewall available.

### Test FRR in a disposable VM

Use Linux with Go, FRR 10, iproute2, nftables and util-linux. Run from the source directory with no stock FRR instance active. The test helper creates private network and mount namespaces. If the distribution left files under `/run/frr`, the helper mounts an empty temporary filesystem there for the test only. The test refuses a populated starting network namespace. It starts a second router and a TCP client in separate network namespaces. It uses the daemon binaries directly, outside the production systemd launcher.

```sh
go test ./...
go test -c -o /tmp/fw404-frr.test ./internal/firewall
sudo env FIREWALL404_FRR_TIMEOUT=yes sh test/scripts/frr-traffic.sh /tmp/fw404-frr.test
```

The client should reach `198.51.100.1` through BGP and `10.44.0.1` through OSPF. The BGP import filter must exclude `203.0.113.0/24`. The peer must receive no local BGP export. The optional timeout adds two minutes. For a separate deployment check, verify `ip -4 rule`, `ip -4 route show table 214` and `systemctl list-units 'firewall404-r*'` before and after turning off. Keep console access for cold boot tests.

## Optional Suricata IDS and IPS

Off is the default on new installations and upgrades. The firewall packages do not depend on Suricata. Off does not start a sensor or schedule downloads. Firewall 404 keeps its own rules cache and working directories under the daemon state directory. It does not edit the distribution YAML, restart other Suricata instances or take ownership of another administrator's nftables table. Reserve NFQUEUE 4040 exclusively for this module.

### Versions and prerequisites

- [Suricata](https://suricata.io/download/) is [GPLv2](https://github.com/OISF/suricata/blob/main/COPYING). This integration targets Linux Suricata 8 at `/usr/bin/suricata` with PCAP for IDS and NFQ for IPS. The VM test used upstream 8.0.9 from [Debian 13 trixie-backports](https://packages.debian.org/trixie-backports/suricata), package `1:8.0.9-2~bpo13+1`. [Ubuntu 26.04 Universe](https://packages.ubuntu.com/resolute/suricata) lists `1:8.0.3-1`. Check your architecture and install current security updates. [OISF reports Suricata 7 end of life](https://suricata.io/2026/12/15/suricata-8-0-9-released/).
- [Emerging Threats Open](https://community.emergingthreats.net/t/frequently-asked-questions/56) is free without an account. The official [8.0 archive](https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz) contains multiple licenses. The selected rules use the BSD range 2000000 through 2799999 documented in its LICENSE and rule headers. The package contains no ET signatures. Preserve the upstream notices if redistributing rules.
- Use `sudo firewall404-activate --modules` and select `2` for Suricata 8. Availability depends on enabled repositories. The installer does not start the stock sensor.
- Check CPU and available memory before enabling. The panel warns below two logical CPUs or 2048 MiB of available RAM. These are planning thresholds. Mixed IDS and IPS use two processes, and rule validation temporarily needs more memory. Watch the host under normal load.

### Operation

1. Confirm the interface zones. Open **Services → IDS / IPS** as an administrator and select **Update ET Open**. Refresh until validation succeeds. The daemon only fetches the fixed HTTPS URL. It limits downloads to 32 MiB compressed, 160 MiB expanded and 65000 selected signatures. It imports active alert rules from malware, phishing, exploit, worm, coinminer, DNS, current events and scan. The fixed HOME_NET profile covers RFC 1918 and IPv6 ULA addresses. Networks with other address ranges may have incomplete detection.
2. Start with **IDS** to observe traffic. **IPS** applies to forwarded packets crossing selected interfaces in either direction, after the ordinary filter. It leaves gateway input and output outside the queue, including local SSH and panel access. High-confidence ET metadata selects drop rules in IPS. Other signatures alert only. False positives are possible.
3. Pick one failure policy for all IPS interfaces. **Fail-open** uses [NFQUEUE bypass](https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html) when no listener is present and requests fail-open on queue overflow. Traffic may pass uninspected. **Fail-closed** can interrupt forwarding when the listener stops or restarts, including during updates. An unavailable kernel queue cannot enforce this policy. Neither choice guarantees delivery of packets already queued. The base firewall stays independent.
4. Review and apply. Wait for the sensor to start, verify a new management connection and confirm before the 120-second deadline. Failed starts during the trial, cancellation, timeout and daemon restart restore the committed configuration. A committed sensor failure is reported and retried. To turn off, change all interfaces to Off and confirm. This removes the managed queue table and stops managed sensors. The validated cache remains available.
5. Refresh to view up to 200 recent alerts in memory. Search by address, SID, message, interface or action. **Suppress alert** silences events for that SID and keeps enforcement. **Disable rule** removes the SID from detection and blocking. Exceptions apply across sensors. Review and confirm changes, including restores. Turning off every interface clears the exceptions in that configuration.

With inspection enabled, a daily download is validated using `suricata -T --init-errors-fatal` on both profiles outside the rollback loop. On failure the previous rules remain on disk. A changed profile replaces the cache only after the replacement sensors start. Updates may briefly interrupt inspection. After restoring configuration to a different machine, install the optional dependencies and prepare ET Open there before applying.

### Reproduce the inspection tests

Use a disposable Linux VM with Go, iproute2, util-linux, nftables and Suricata 8. Keep a console available. From the source directory run the following commands. Create the system group and user only if absent.

```sh
getent group suricata || sudo groupadd --system suricata
id suricata || sudo useradd --system -g suricata -s /usr/sbin/nologin suricata
sudo modprobe nfnetlink_queue
sudo modprobe nft_queue
go test ./...
go test -c -o /tmp/fw404-ids.test ./test/integration
sudo unshare --net env FIREWALL404_IDS_NS=yes FIREWALL404_IDS_TIMEOUT=yes /tmp/fw404-ids.test -test.run '^TestInspectionTraffic$' -test.v -test.timeout 300s
```

The isolated test uses harmless local signatures and real TCP traffic. It checks IDS, drops and unaffected traffic, suppression, disable, cancellation, both failure policies without a listener, connectivity to port 22 and queue removal. The optional timeout adds two minutes. For a separate rule validation test download the official archive to `/tmp/et.tar.gz` inside the disposable VM and run `FIREWALL404_ET_VM=yes go test -count=1 -v ./internal/firewall -run '^TestETArchive$' -timeout 440s`.

## WAN traffic shaping with CAKE

Shaping starts off on both new installations and upgrades. Assign interfaces to the active WAN zone first. Open **Firewall → Traffic Shaper** as an administrator. Select up to eight WAN interfaces and enter both rates in decimal kbit/s from 64 to 10000000. Start slightly below measured link capacity. For example, try 19000 up and 95000 down on a 20/100 Mbit/s line.

Each WAN has an upload queue and a dedicated `f404i*` IFB for download. Per-device fairness uses dual source host isolation on upload and dual destination host isolation on download with NAT lookup. It depends on Linux connection tracking. With fairness disabled CAKE isolates individual flows. Review the changes, apply and test from a second management session before confirming within 120 seconds. Cancellation, timeout or daemon startup with a pending change restores the last committed configuration.

The kernel panel reports visible modules. Built-in or unloaded support may be absent from that list. The daemon uses typed netlink requests and verifies the live queue settings and redirect. It refuses existing custom qdiscs, ingress filters and conflicting IFB names. There is no forced takeover. Review turning all off to remove managed redirects, queues and IFBs and return to kernel defaults. Avoid external traffic control changes during use. If ownership or settings change, inspect the reported conflict before retrying. A missing WAN or unsupported kernel at startup can leave shaping inactive. Check the status after boot.

This feature uses no external data, paid services or additional Go dependencies. See the upstream licenses for [Linux CAKE](https://github.com/torvalds/linux/blob/master/net/sched/sch_cake.c) (GPL-2.0 or BSD-3-Clause), [IFB](https://github.com/torvalds/linux/blob/master/drivers/net/ifb.c) (GPL-2.0-or-later) and [Go netlink](https://github.com/vishvananda/netlink/blob/main/LICENSE) (Apache-2.0).

### Test CAKE in a disposable Linux VM

Use a Linux VM with Go, iproute2, nftables, util-linux and matching kernel modules. Run from the repository root. Loading modules affects the VM kernel. The test creates isolated network interfaces inside a fresh namespace.

```sh
sudo modprobe ifb numifbs=0
sudo modprobe sch_cake
sudo modprobe sch_ingress
sudo modprobe cls_matchall
sudo modprobe act_mirred
go test -c -o /tmp/fw404-cake.test ./test/integration
sudo unshare --net env FIREWALL404_CAKE_NS=yes FIREWALL404_CAKE_TIMEOUT=yes /tmp/fw404-cake.test -test.run '^TestCAKETraffic$' -test.v -test.timeout 240s
```

The test checks custom queue and IFB conflicts, TCP rates in both directions, cancellation, daemon restart, the real timeout, cleanup and management connectivity. CI omits the long timeout. For a separate cold boot test, keep the VM console available, confirm a baseline rate, apply a different rate and reboot without confirming. Verify the baseline in CAKE and with `tc -s qdisc show`. Turn shaping off and compare with the original queues and `ip link show`.

## WAN connections

Under **Interfaces > Overview**, select an existing interface to add an IP address, route or VLAN. Choose **New interface** to create an empty bridge or configure PPPoE, L2TP, PPTP or PPP (serial/USB modem). Bridge port assignment is unsupported. If a PPP slot is needed, review and confirm the WAN assignment first, then choose the connection type again. Unavailable modules show their activation menu number.

For IPv4 PPPoE, select **9** in `sudo firewall404-activate --modules`. Use **Interfaces > Assignments & Zones > Add PPP WAN**, confirm the zone, then select the reserved interface under **Interfaces > IPv4**. Choose a dedicated Ethernet port or an existing Firewall 404 VLAN. Read the [PPPoE setup and recovery notes](docs/wan.md#pppoe) first.

Open **Interfaces > IPv4** or **Interfaces > IPv6** for addresses, routes and the selected protocol's WAN settings. **Interfaces > Overview** contains link-wide settings and reconnect controls. Network changes require review and confirmation within 120 seconds. Read the [WAN requirements and isolated VM test](docs/wan.md) before changing a default route.

For [L2TP](docs/wan.md#l2tp), select **10** for xl2tpd or **11** for xl2tpd and strongSwan. Assign the base interface to WAN, add a free PPP slot and select L2TP in **Interfaces > IPv4**. Plain L2TP does not encrypt traffic. Confirm the ISP's IPsec requirements before connecting.

For [serial and USB modems](docs/wan.md#serial-and-usb-modems), select **13** in `sudo firewall404-activate --modules`. Reserve a PPP WAN slot and choose **Serial/USB modem** under **Interfaces > IPv4**. Use a dedicated AT data port. A SIM PIN must be entered again after the SIM locks.

For [legacy PPTP](docs/wan.md#legacy-pptp), select **12** explicitly. PPTP is insecure even with MPPE. Use it only when required by the ISP and protect sensitive traffic separately.

The dashboard compares IPv4 and IPv6 counters for the selected interface. Administrators can open **Status > IPv4** and **Status > IPv6** for routing, neighbors, lease facts, connection samples and traffic charts. An unavailable measurement appears as `n/a`. The daemon maintains a separate accounting table, `inet fw404_ip_stats`. Its rules only count packets. Offloaded and bypass traffic can be absent from these figures.

## Multi-WAN failover

Multi-WAN is off on new installations and upgrades. It selects one default path per address family. It keeps existing main-table routes, earlier policy routing and user-managed NAT in place. There is no traffic sharing between uplinks.

1. Keep a recovery console open. Check the panel allowlist, SSH ports and both upstreams. Configure stable local addresses and on-link gateways in the operating system. Assign two or more interfaces to the WAN zone and confirm the zone change.
2. Open **Interfaces → Multi-WAN**. Add a row for each participating interface and IP family. Use local addresses without a prefix, numeric gateways and distinct priorities from 1 to 999. The lowest number wins. Use two or more devices per enabled family and up to eight rows in total. IPv6 link-local gateways use the selected interface.
3. For each row give two to five different addresses of independent, authorized TCP 443 endpoints of the same IP family. The daemon checks TCP connection establishment through that device and source address with a 1.5-second timeout. It sends no application data. These checks measure TCP reachability. They cannot verify DNS, TLS or application availability.
4. Start with a 5-second interval, 3 failed rounds, 4 recovery rounds and 10 seconds of minimum delay. One successful target keeps an uplink healthy. Both the elapsed delay and consecutive round threshold must be met to change health in either direction. A higher-priority path must recover before failback. If all probes fail, the controller keeps the last selection until another path qualifies. A disconnected interface can still lose its kernel routes.
5. Enable IPv4 masquerade only if needed. This covers traffic from assigned non-WAN zones exiting a configured IPv4 WAN. It follows the egress device and runs after ordinary source NAT. Configure forwarding and zone rules independently. For IPv6 use routed prefixes valid on the chosen upstream. Established sessions using a failed source address may require reconnection.
6. Review the proposed tables, selectors, packet marks and NAT. Apply, test a new SSH and panel connection, then confirm within 120 seconds. A cancel, timeout or restart during the trial replays the last confirmed settings. Automatic health decisions follow the confirmed policy. Use **Refresh** for current health, the selected path and up to 128 recent failover and failback events. **Review turning off** removes Multi-WAN routing and nftables objects.

The daemon uses the [Go standard library](https://go.dev/LICENSE), [x/sys](https://github.com/golang/sys/blob/master/LICENSE), [netlink](https://github.com/vishvananda/netlink/blob/main/LICENSE) and [nftables](https://www.netfilter.org/projects/nftables/index.html). No subscription, remote API or new module is required. Linux [policy routing](https://man7.org/linux/man-pages/man8/ip-rule.8.html) uses tables 40400–40408, priorities 32000–32020, protocol 204 and metric 404. The first selector respects specific routes in the main table. Source rules and connection marks keep replies on the incoming WAN, including forwarded DNAT replies. Only unmarked traffic uses the selected default. The daemon reserves the marks shown in preview and the table `inet firewall404_wan`. Avoid overlapping packet marks, conntrack marks and earlier overriding policy rules. Check Linux [reverse path filtering](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html) for asymmetric routing. Strict mode can discard return traffic. Firewall 404 leaves that setting unchanged.

The root-only `/var/lib/firewall404d/wan-history.json` stores switch history and the selected uplinks. On restart, a matching policy resumes the saved path and subjects higher priorities to the recovery threshold. If an ISP changes addresses or gateways, review the configuration again. Dynamic lease tracking and automatic ISP prefix changes are outside this version.

### Multi-WAN VM test

Use a disposable Linux VM with IPv6, Go matching `go.mod`, nftables, iproute2 and util-linux. Run from the source tree.

```bash
go mod verify
go test -count=1 ./...
go test -c -o /tmp/fw404-wan.test ./test/integration
sudo unshare --net env FIREWALL404_WAN_NS=yes FIREWALL404_WAN_TIMEOUT=yes \
  /tmp/fw404-wan.test -test.run '^TestMultiWANTraffic$' -test.v -test.timeout 240s
```

The test creates isolated WAN and LAN peers, sends TCP traffic and checks the source seen by each upstream. It verifies single-target loss, failover, hysteresis, DNAT reply routing, restart on the backup path, rollback and cleanup. CI runs the shorter variant without the 120-second wait. On an installed gateway, also test a full reboot during an unconfirmed change with console access and verify the previous routing policy and management access after startup.

## Country blocking with GeoIP

Country filtering is off on new and upgraded gateways. Existing firewall policy, WireGuard tunnels and protection feeds stay in place. Enable interface zones first. In **Firewall → GeoIP**, select one zone, one direction and up to 32 countries. The country picker uses the browser's local region names. You can also type comma-separated two-letter codes, for example `ID,JP`. This version supports one active group of countries at a time.

- **Inbound** matches the remote source on the ingress interface for traffic addressed to the gateway or forwarded through it.
- **Outbound** matches the remote destination on the egress interface for gateway-originated and forwarded traffic. Select WAN to cover Internet traffic leaving through WAN.
- Only new connections are filtered. Established and related traffic, essential IPv6 control traffic, DHCP, private and special-use networks, SSH on TCP 22 and configured protected TCP ports remain exempt from GeoIP. The panel proxy, applying administrator's IP, panel allowlist and IP exceptions from dynamic protection are excluded on the matched side. Other firewall policies can still deny access.

**An allowlist of `0.0.0.0/0` or `::/0` exempts that entire address family.** With the default unrestricted panel allowlist, both families are exempt. Check the allowlist, real SSH ports and management access from a second session before testing. Never narrow access without a working recovery console.

Select **Review block or update**. Inspect the release month, codes, range count, SHA-256 digest and rules. Apply and keep changes in the original session within 120 seconds. A cancel, timeout or daemon restart during the trial restores the prior revision. **Review turning off** removes the managed GeoIP table after applying. The daemon validates the ranges again and replaces its IPv4 and IPv6 interval sets in the same nftables transaction as the firewall. It refuses a conflicting external table.

### Data and updates

[IP Geolocation by DB-IP](https://db-ip.com/) uses [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This is free, attribution-required data. No API key, account or subscription is used. The application downloads the monthly [CSV](https://db-ip.com/db/format/ip-to-country-lite/csv.html) over HTTPS on demand and extracts and compresses the selected ranges. No database ships in the source or packages. Country results are estimates. VPNs, proxies, mobile networks and changed allocations can lead to incorrect locations.

Review updates manually each month. The panel warns when the active revision is from an earlier month. The unprivileged web process caches the current download in memory. Downloads are bounded to 16 MiB compressed and 96 MiB expanded. Both address families must have continuous ordered coverage. The selected data is limited to 150,000 intervals and 2 MiB encoded. Reduce the country selection if a limit is reached.

A failed update leaves the confirmed selection intact. The selected ranges are part of the saved configuration, history and backups, so startup, rollback and restore can operate offline. The digest detects changes between preparation and review. Restore only trusted backups. Retain the DB-IP attribution and license when sharing derived data. History remains subject to its existing size and count limits.

### GeoIP VM test

Use a disposable Linux VM with Go matching `go.mod`, nftables, iproute2, util-linux and IPv6. Run in a new network namespace from the source tree.

```bash
go mod verify
go test -count=1 ./...
go test -c -o /tmp/fw404-geo.test ./test/integration
sudo unshare --net env FIREWALL404_GEO_NS=yes FIREWALL404_GEO_TIMEOUT=yes \
  /tmp/fw404-geo.test -test.run '^TestGeoTraffic$' -test.v -test.timeout 260s
```

The test uses synthetic country mappings and real TCP sockets. Expect blocked and allowed IPv4 and IPv6 connections, protected management ports, admin and allowlist exceptions, previous coverage after an invalid update, cancellation, timeout, restart recovery and preservation of external tables. CI skips the two-minute wait and needs no DB-IP download. For an optional live-source check, run `FW404_GEO_LIVE=$(date -u +%Y-%m) go test -count=1 ./internal/web -run TestGeoLiveDownload -v`. The current month's file may be unavailable near the release boundary.

For a cold-boot test, confirm a block, apply a temporary disable and reboot before confirmation. Verify the old block and management access after boot, with the download endpoint unavailable.

## WireGuard VPN

WireGuard starts off. Existing installations keep their current rules, zones and keys. Enable interface zones first. In **VPN → WireGuard**, add a server and peers, then review and confirm the change within 120 seconds. The VPN zone is exclusive to managed tunnels. Allow the desired UDP port explicitly in **Zones**. Confirm that a new SSH connection and the panel still work before keeping the trial.

Use **Config and QR** only over HTTPS or a trusted loopback connection. The profile contains a client private key. Store all backups encrypted, including offline system copies. Read the [setup, recovery and VM test guide](docs/wireguard.md) and [dependency notices](docs/wireguard-notices.txt).

## Try interface zones

Zone filtering starts **off**, including after an upgrade. No interface is assigned automatically. Keep console access available. Check the protected SSH ports, panel allowlist and any local reverse proxy frontend port before assigning WAN.

1. Open **Interfaces → Assignments & Zones**. Assign the uplink to WAN and the inside interface to LAN. Add DMZ or a custom zone such as GUEST as needed.
2. Review the defaults. New connections from WAN are blocked except for protected traffic. LAN to WAN is allowed. Other distinct zone pairs default to drop. To publish a forwarded service, add an explicit WAN exception for its destination zone and translated port. Review [rule order and exceptions](docs/rules.md#interface-zones).
3. Select **Enable zone filtering** and **Review changes**. Read the assignments and generated firewall batch. Choose **Apply** and confirm the trial. Check fresh SSH and panel connections and both traffic directions. Choose **Keep changes** in the original session within 120 seconds. Otherwise the daemon restores the previous state.
4. Configure forwarding, routes and NAT separately if needed. [Run the isolated traffic test](docs/vm.md#zone-traffic) before deploying on a gateway.

## DHCP and DNS

Both services start **off**, including after upgrade. Firewall 404 uses [dnsmasq](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) because one small dependency supports DHCP leases, DNS caching, host overrides and forwarding. Kea would need a separate DNS resolver for this use case.

1. Run `sudo firewall404-activate --modules` and choose `4` for DNS and DHCP. Keep existing DNS and DHCP configuration intact. Check for competing servers first.
2. Confirm the interface has a stable IPv4 address. Assign it to LAN or DMZ and confirm zone filtering. Open **Services → DHCP** or **Services → DNS** as an administrator. These tabs share a draft and a single review.
3. Select DHCP, DNS or both. Enter the interface address with prefix, DHCP range, gateway and client DNS addresses. Add reservations outside the pool. For DNS, choose upstream IPv4 servers and optional host records.
4. Review the generated configuration and filter rules. Apply, test from another client and confirm within 120 seconds. Clear all checkboxes and repeat the review to stop the services.

A local listener on a required port, including a systemd-resolved stub, blocks activation. Firewall 404 leaves that listener alone. Read [service boundaries and conflicts](docs/rules.md#dhcp-and-dns) and [isolated VM checks](docs/vm.md#dhcp-and-dns) before use.

## Dynamic IP and DNS protection

Open **Firewall → Blocklists & Protection** as an admin. All modes start **Off**. IP filtering works independently of zone filtering. For domain filtering, enable the gateway resolver under **Services → DNS** first. Assign LAN and DMZ interfaces and set each zone to Off, Monitor or Block. The selected domain feeds and application suffixes are shared across these zones. Use Monitor first to check real traffic and false positives.

Choose free sources, review the provider terms and preview the changes. Check a second SSH or panel connection and confirm within 120 seconds. The first download starts on a maintenance cycle after confirmation. **No data yet** means the selected feed offers no coverage yet. Refresh the status to see counts, timestamps and warnings. Select **Allow** on a match to preview an exception. To remove protection, set all three modes to Off, review and confirm. Existing zone rules and configured DHCP and DNS services remain in place.

**A panel allowlist of `0.0.0.0/0` or `::/0` exempts that entire address family from IP feeds**, including known DoH IPs. Keep your own management addresses in the allowlist. Review access from a console before narrowing an existing range. Domain filtering and separate LAN controls have their own settings.

The optional LAN controls redirect IPv4 DNS, reject forwarded IPv6 DNS and can block DoT or known DoH endpoints. Each starts unchecked. VPNs, unknown encrypted DNS services, newly registered domains, cached results and direct IP connections can bypass domain filtering. DNS lists cannot inspect URL paths or encrypted content. Shared addresses can cause false positives. See [feed terms, formats and limits](docs/rules.md#dynamic-protection) and [VM checks](docs/vm.md#dynamic-protection).

## Monitor the gateway

Select the **Firewall 404** logo, then choose an interface. RX and TX show incoming and outgoing bits per second. CPU and rates need two samples. The graph covers up to the last minute while the tab is visible. The panel embeds its SVG chart and all scripts. No CDN or external monitoring service is required.

Both roles can see system usage and service checks. Admins can also search **Active connections** by IP, port, protocol or state. The panel reads up to 128 conntrack entries every five seconds. It flags partial results and reports unavailable sources separately. See [how readings are calculated](docs/rules.md#dashboard) and [VM checks](docs/vm.md#dashboard).

## View live firewall decisions

1. Edit a rule and choose **Packet logging → Live log**. In **Interfaces → Assignments & Zones** you can also enable logging for an individual rule, policy or default decisions. Preview the change, test access and confirm within 120 seconds.
2. Open **Status → Live Log**. Filter by action, protocol, interface, rule, IP or port. Pause to inspect a row. The panel refreshes once a second while visible.
3. **Create rule from this row** opens an editable draft. Review the protocol, port, interfaces, destination scope and rule order before previewing. A rule can accept a packet that another filter later drops.

Linux NFLOG group 404 must be available. Live log keeps up to 256 metadata records for five minutes in RAM. Existing **kernel logging** selections keep their original system log output. Choose **Live log** alone for memory-only collection. See [limits and troubleshooting](docs/rules.md#live-log) and the [isolated VM test](docs/vm.md#live-log).

## Configuration history and backups

As an admin, open **System → Backup & History**. Select two versions and choose **Compare**. The minus lines belong to the first version and the plus lines to the target. **Preview restoring selected target** compares the target against the current configuration and shows the daemon preview. Check the allowlist, management ports, network changes, DNS listeners and audit retention. Shorter retention can delete older audit entries on confirmation.

History starts with the first stable configuration read after upgrade. Each confirmed change creates a snapshot in the same SQLite transaction, including recovery after an interrupted confirmation. Policy changes are recorded when saved. Pending changes and cancellations stay out of history. SQLite keeps the newest 100 snapshots within a 64 MiB payload budget, always keeping the latest one. History is local and unencrypted. Protect the state directory.

Version 6 includes managed rules, aliases, backend, zones, DHCP and DNS settings, managed network objects, panel allowlist and login/session/audit policy. Forwarding flags are informational. Check them separately after restore. Runtime edits to external rules are recorded as events and cannot be replayed. Credentials, accounts, roles, sessions, MFA, leases, logs, backup settings and host configuration are excluded. Keep a separate [offline system backup](docs/deploy.md#upgrade-and-recovery) for disaster recovery.

### Encrypted backups

Scheduling starts disabled. Generate an [age](https://pkg.go.dev/filippo.io/age) X25519 key on a trusted workstation with the age CLI installed.

```bash
umask 077
age-keygen -o recovery.key
age-keygen -y recovery.key
```

1. Store the private key securely off the gateway. Paste only the public `age1...` line into **Public age key**. Select the UTC hour, enable **Daily** and save. Keep old private keys for older backups.
2. Use **Back up now** to test the saved recipient. Download the file and copy it to separate storage. The web service keeps 14 encrypted files under `/var/lib/firewall404/backups`. A scheduled run occurs on the first stable maintenance tick at or after the selected hour that UTC day. Failures are logged and retried after five minutes. Manual runs do not consume the daily run.
3. Test decryption on the workstation. Substitute the downloaded file name below.

```bash
umask 077
age -d -i recovery.key -o restore.json backup.json.age
```

4. Use **System → Backup & History → Backup → Restore from JSON** over a trusted connection. Import only files from a trusted source. Anyone with the public key can create a new encrypted file. Protect the decrypted JSON and remove it securely after use. The legacy JSON download is unencrypted and unavailable while any WireGuard server is configured. Follow the [key recovery procedure](docs/wireguard.md#encrypted-backup-and-recovery) first when restoring to another machine.
5. Review the differences before applying. All imports (v1 through v6) require a matching preview within five minutes in the same admin session. A newer preview replaces the previous one. Versions 1 through 3 leave networking unchanged. Versions 1 through 4 preserve zones. A v6 snapshot without zones clears them. The JSON request limit is 8 MiB.
6. Start the trial and test a fresh SSH connection and panel login. Confirm in the original session within **120 seconds** or cancel. A timeout rolls back the trial. Account policy changes take effect only on confirmation.

See [VM checks](docs/vm.md#configuration-history-and-encrypted-backups) for a disposable test.

## Telegram and Discord notifications

Both destinations are off by default. Sign in as an administrator and open **System → Notifications** over HTTPS or a private SSH tunnel. Use a private chat or channel. Anyone who has a bot token or webhook URL can use that credential.

1. For Telegram, create a bot with BotFather, start the bot in the receiving chat, and enter its token and numeric chat ID. Group IDs can be negative. See the [Bot API](https://core.telegram.org/bots/api#sendmessage).
2. For Discord, create an incoming webhook in the receiving channel and paste the [webhook URL](https://docs.discord.com/developers/resources/webhook#execute-webhook). Use the standard `https://discord.com/api/webhooks/ID/TOKEN` URL without query parameters.
3. Choose **Enable** and confirm. **Send test** queues a real message to the saved destination. Wait at least five seconds and choose **Refresh status**. Check the receiving chat too. The panel displays the most recent attempt for that provider. A failed test can indicate a revoked credential, missing chat permission, unavailable key or connectivity issue.
4. **Replace destination** requires new credentials. **Disable and remove** clears the saved destination and pending jobs. An in-flight request can still finish. Revoke compromised credentials at the provider.

Each enabled destination receives short English messages for the following events.

- A monitored link enters the Multi-WAN down state. For other interfaces in an enabled WAN zone the panel checks only the local running flag and interface presence. A working link can still have an upstream outage. A link already down at worker startup can trigger a notification.
- An account or source reaches three failed logins in the existing 15-minute window. Successful logins clear the corresponding counters. Password confirmations are separate.
- A protection feed update, DB-IP download or ET Open rule update fails.
- The daemon rolls back a pending panel change after cancellation, timeout or startup recovery, or an administrator confirms the previous firewall policy using Undo.

The panel polls every five seconds while enabled. It combines repeated events of each type per destination for five minutes. Alerts have up to three attempts spaced at least five minutes apart. Tests have one attempt and a separate one-minute limit. A provider rate limit can delay all sends to that destination. Delivery is best effort. A complete WAN outage can prevent delivery, even after retries. The queue and cooldowns survive panel restarts.

The unprivileged web service sends HTTPS requests directly to the providers. It omits usernames, addresses, URLs and raw errors from alert text. Providers can observe the gateway's outbound IP. Keep HTTP request bodies out of proxy logs. Credentials are encrypted with AES-GCM in SQLite using `/var/lib/firewall404/notifications.key` (mode 0600). Protect both files. Access to both permits decryption. Configuration exports omit destinations and the key. Configure destinations on each new host. If the key is lost, remove both destinations before configuring them again. Existing databases gain two tables on startup without replacing existing data.

### Notifications VM test

Use a disposable Linux VM with Go 1.26.12 or a newer supported patch and a console. The following checks use simulated provider responses and require no Telegram or Discord account.

```sh
go test -count=1 -v ./internal/web -run '^TestNotification'
go test -count=1 -v ./internal/firewall -run '^Test(TimeoutAndLateConfirmation|ScheduleAndRestart)$'
```

For end-to-end testing, install a build of this checkout on the VM. Keep console access available. Use a dedicated bot and webhook. Confirm both are initially off, enable each and send one test. Verify a second immediate test is refused. Restart `firewall404.service` and check the destinations persist without displaying credentials.

Use a separate test account and source to fail login three times. Preview a harmless rule for an unused port and leave it unconfirmed for 120 seconds. Check that the rule disappears and the rollback alert arrives. Disconnect only a spare WAN while another path remains online. Simulate a failed scheduled feed update with a controlled HTTPS test feed. Check provider messages, audit logs, configuration exports and `journalctl -u firewall404.service` for unexpected sensitive data. Disable both providers and verify further events produce no new sends.

## Safe mode console

From a trusted Linux terminal with console access, run the installed command.

```bash
sudo firewall404-safe
```

| Choice | Effect |
| --- | --- |
| 1 | Temporarily pause managed filter, NAT, zone, dynamic IP and DNS enforcement rules, GeoIP, IPS queues and Multi-WAN packet rules. |
| 2 | Reinstall the saved policy with currently active schedules. |
| 3 | Review and restore either the previous firewall policy or the preceding configuration history snapshot. |
| 4 | Reconfigure dashboard access with the activation wizard. For local recovery choose the SSH tunnel. |
| 5 | Reset an existing account password and revoke its sessions. Roles and TOTP remain in place. |
| 0 | Exit. |

**Exposure warning.** During a pause, other services may become reachable and NAT or forwarding may stop working. Existing SSH safeguards and panel allowlist or proxy restrictions remain. The HA sync guard stays in place. The console does not stop DNS, routing, VPN or other optional services. Use a maintenance window and keep a separate console connection. Firewall 404 never flushes the global ruleset. Independent Docker, VPN and administrator rules still apply.

Resolve pending changes first. The running daemon restores paused rules after 120 seconds unless you explicitly keep the pause. A confirmed pause lasts until choice 2 or daemon restart, including reboot. No policy rows are deleted. Reload the dashboard to check the pause warning. Resume rules before editing the firewall. A pause cannot fix a dashboard allowlist mistake. Use choice 4 for that.

Choice 3 stops the web service for exclusive database access. Test a new SSH session and confirm within 120 seconds. Cancellation, a lost terminal or timeout leaves the committed policy in force after rollback. The helper starts the web service again if it was running. The broader history restore checks your dashboard client IP against the saved allowlist and refuses conflicting forwarding settings. It does not restore passwords, key files, live kernel edits or the panel listener. See [recovery details](docs/daemon.md#safe-mode) and [VM tests](docs/vm.md#safe-mode-console).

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

## Diagnostics

Administrators can use **Diagnostics** without opening a shell. No tool
runs on page load. Each request is audited by tool and, when applicable,
service. The panel does not copy probe output, log filters or passwords
into the audit record.

- **Health Check** checks the first usable default gateway, resolves
  `example.org`, tests TCP 443 to Cloudflare (1.1.1.1, with IPv6 fallback),
  checks root disk and memory usage, time synchronization and managed
  services. The resource warning threshold is 90%. A gateway may ignore
  ICMP even when forwarding works. A failed external probe alone does not
  establish an outage.
- **Download report** runs fresh health checks. Its text contains only
  version, UTC time and predefined check results. It omits IP addresses,
  hostnames, identifiers, credentials, configuration and raw logs.
- **Network Tests** accepts one host and one address family per run.
  Ping and traceroute support a source interface. DNS can query a selected
  server IP on port 53. TCP tests a single port without sending application
  data. Loopback and link-local probe destinations are excluded. Use only
  on networks you administer.
- **Network Tables** shows TCP and UDP listeners, up to 128 sampled
  conntrack entries, ARP/NDP neighbors and IPv4/IPv6 routes.
- **Service Control** covers the panel, daemon and their managed DNS/DHCP,
  FRR, Suricata and HA processes. Restart requires the current password.
  Keep a recovery console available. Restarting the daemon also restarts
  the panel and its managed modules. A service restart can interrupt traffic
  or trigger HA failover. Check status again after reconnecting.
- **Service Logs** filters up to 100 recent journal lines from this boot
  for either core unit. Treat live output as sensitive.
- **Active Ruleset** reads nftables rules, handles and available packet
  and byte counters without listing set elements.
- **Why is this blocked?** estimates managed filter and zone matches for
  a new connection. Enter the post-DNAT destination and select the egress
  interface for forwarding. The estimate does not simulate routing,
  NAT, protection feeds, established connections, IPS, rate limits,
  management exceptions or rules installed by other applications.
  Confirm hypotheses using **Status → Live Log** and the active counters.

Allow two seconds between requests. Up to two diagnostic operations may
run concurrently and restart requests have a one-minute cooldown. Command
output is limited to 64 KiB. Missing tools show **Unsupported**. On Debian
and Ubuntu the optional probe packages are `iputils-ping` and `traceroute`.
On Rocky and AlmaLinux use `iputils` and `traceroute`.

## Choose a software version

Install a package containing `firewall404-update` first. The published 2.1.1
and earlier packages do not include this command. Follow the native package
upgrade steps below for those installations.

From the server console, list versions or start the numbered installer.

```bash
firewall404-update --check
sudo firewall404-update
```

Alternatively, open **System → Update** as an administrator and select
**Check versions**. To authorize a single installation, run the following
command on the server, keep it open and check versions again.

```bash
sudo firewall404-update --panel
```

Enter the trusted 40-character signing fingerprint obtained independently
and a public age recipient (`age1...`). Keep the recovery key offline.
The console grants the panel five minutes to request any one listed version.
Select a target, review its release notes, choose Upgrade or Downgrade and
enter your current password. An accepted request only starts preparation.
Follow the terminal for errors, backup location and final service status.

The stable APT and DNF repositories carry the latest release. The picker
checks the most recent 100 GitHub releases for the host architecture and
package format. It excludes drafts, prereleases and missing signature assets.
Version 2.2.1 offers newer stable 2.x releases. Downgrades stay within the same reviewed patch series. A 2.2.x installation cannot select 2.1.x. The list may be empty until a later release is published. Never
downgrade to an unsigned package. Older releases can remove security fixes,
settings or the updater itself. Use the native repository to return to the
latest release if the updater is absent.

Before starting, finish pending changes, resume paused rules and take an
encrypted VPS snapshot. Allow a maintenance window for both services and
managed network modules. On an HA pair, update only one node at a time.
The updater needs GnuPG, tar, a working native package manager and Internet
access. It verifies the signed manifest and package checksum before stopping
services. It writes an offline encrypted backup under
`/root/firewall404-*/system.tar.age` before invoking APT or DNF.
Copy backups off the gateway and manage their retention.

Verify **Help → About Firewall 404**, both services, SSH and a fresh panel
login before closing the console. The 120-second network trial does not
roll back software changes. On failure check the package version and
`journalctl -u firewall404d -u firewall404`. Use the provider snapshot
or [restore matching software and data](docs/deploy.md#upgrade-and-recovery)
if recovery is needed.

## Upgrade from 2.0.x or 2.1.x

1. Finish pending changes. Take a [consistent offline backup](docs/deploy.md#upgrade-and-recovery) including the database, daemon state and configuration.
2. Install the new package using the matching block above. Keep the existing package configuration when prompted.
3. From the console, run `sudo firewall404-activate --resume`. Existing accounts, 2FA and preferences stay in SQLite. Existing hosts with plain HTTP on a network interface need `sudo firewall404-activate --access` to choose a safe listener.
4. Check the version under **Help → About Firewall 404**, verify old rules and test a second login. The legacy importer is only for pre-Go snapshots.

## Uninstall

Run `sudo firewall404-uninstall` or `sudo bash uninstall.sh` from the checkout, or use `sudo apt remove firewall404` or `sudo dnf remove firewall404`. Resolve pending changes first. The helper backs up the original environment file. State, the system account and active kernel rules remain. Plan how to maintain access before rebooting.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Cannot connect | Check the listener with `sudo ss -ltn`, the access mode, both allowlist families and upstream firewall policies. Reconfigure from the console with `--access`. |
| Login loops | Check HTTPS, cookie settings, proxy headers and the server clock. For Local use the SSH tunnel. |
| Changes disappeared | Check the audit log for cancellation or timeout. Only the session that started a trial can confirm it. |
| Daemon will not start | Inspect `sudo journalctl -b -u firewall404d -u firewall404 -n 100`. Preserve both state directories on a revision mismatch. Never flush the ruleset to fix a mismatch. |

Firewall 404 is licensed under the [MIT license](LICENSE). The [WireGuard dependency notices](docs/wireguard-notices.txt) cover the third-party components used by the VPN feature.
