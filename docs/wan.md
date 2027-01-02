# WAN connections

## PPPoE

Use a VM snapshot, a separate management interface and a console. Keep an encrypted backup of the full system. Never attach PPP state or ISP credentials to an issue.

1. Run `sudo firewall404-activate --modules`, choose **9**, and verify `pppd --version`. The kernel must support PPP and PPPoE. The daemon uses a separate [open source pppd](https://github.com/ppp-project/ppp/blob/master/COPYING) process. No PPP binary is bundled. The template service needs systemd and a working kernel PPP driver.
2. Use a dedicated, up Ethernet port with no address except optional link-local IPv6. A NetworkManager port must be disconnected. Other network managers, active profiles, bridge members and foreign VLANs are rejected. For tagged service, create and bring up the VLAN under **Interfaces** first. Use its name as the parent. Do not add LAN or DMZ ports as PPP parents.
3. Under **Interfaces > Assignments & Zones**, choose **Add PPP WAN**. Enable zones, review the policy for the reserved name and confirm. Use the logical name, such as `fwppp0`, for WAN filtering, NAT and shaping. The eight slots share the WAN profile limit. The underlying Ethernet or VLAN carries discovery and session frames.
4. Under **Interfaces > IPv4**, select that name and parent. Enter the ISP account and optional service and AC names. Use printable ASCII passwords up to 127 characters without an initial dash. Changing the account, parent or service requires re-entering the password. Leave it blank to reuse the saved credential on an unchanged connection. Disconnect before changing the parent or MAC.
5. **Advanced** covers MTU and MRU (1280 to 1492, both at least eight bytes below the parent MTU), MSS clamping, cloned MAC, provider or manual DNS, default route, metric and automatic redial. MAC changes require live driver support. DNS is applied per link using an active systemd-resolved and resolvectl. Otherwise review the connection event and configure the host resolver independently. No global resolver file is replaced.
6. Choose **Connect**, review and apply. Check the assigned IP, peer, DNS, route and traffic under **Status > IPv4**. Check the connection log under **Interfaces > IPv4**. Refresh after dialing. Test the dashboard and SSH independently before confirming within 120 seconds. A failed confirmation, timeout or restart during a pending change restores the last committed profile. Check the restored connection from the console. Disconnect and reconnect follow the same review process.
7. Attach Multi-WAN or CAKE only after confirming. Detach them before editing the WAN. Multi-WAN uses the configured local and peer addresses. Update those settings if the ISP changes them. PPPoE supplies IPv4 only in this stage. Existing IPv6 on other connections is unchanged.

The daemon stores each generation under `/var/lib/firewall404d/pppoe/<uuid>/` with directory mode 0700 and options mode 0600. This file contains the ISP password in plaintext for pppd. Protect root access and encrypt disk backups. Disconnection retains the confirmed credential. Panel exports exclude it. The service has private mounts for PPP settings and runtime files. Never enable a template instance manually. PPPoE alone provides no traffic encryption. Use a trusted ISP link.

### Package checks

The optional package is `ppp`. Official indexes for amd64 and arm64 include [Debian 13](https://packages.debian.org/trixie/ppp), [Ubuntu 24.04](https://launchpad.net/ubuntu/noble/+source/ppp), Rocky Linux 9 [x86_64](https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/p/) and [aarch64](https://dl.rockylinux.org/pub/rocky/9/BaseOS/aarch64/os/Packages/p/), and AlmaLinux 9 [x86_64](https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/Packages/) and [aarch64](https://repo.almalinux.org/almalinux/9/BaseOS/aarch64/os/Packages/). Check local repositories, the kernel and distribution security policy separately.

### Isolated PPPoE test

Use a disposable Linux VM with Go, iproute2, iputils ping, nftables, util-linux, pppd and the rp-pppoe 4.0 server with its matching kernel plugin at `/etc/ppp/plugins/rp-pppoe.so`. The lab uses fixed dummy PAP credentials in an isolated mount namespace. It requires mount and network namespace privileges. Run from the project root.

```sh
go test -c -o /tmp/fw404-ppp.test ./internal/firewall
sudo modprobe pppoe
sudo modprobe 8021q
sudo unshare -mn sh test/integration/pppoe.sh /tmp/fw404-ppp.test
```

Expect two passes of TestPPPoELab. Each checks PAP, peer reachability, DNS, a metric route, PID ownership, reconnection, timeout with an advanced test clock, simulated changed boot ID and disconnection. This models the systemd mounts in a child process. For a deployment test also run `systemd-analyze verify /usr/lib/systemd/system/firewall404-pppoe@.service`, check `systemctl list-units 'firewall404-pppoe@*'`, `ip -4 route`, `resolvectl status fwppp0` and `journalctl -u firewall404d`. Test a real timeout and reboot with console access before using the link for management.

## L2TP

Use a disposable VM with console access and an independent management link. Take an encrypted snapshot first. This client supports IPv4 L2TP with a numeric server address. Plain L2TP provides no confidentiality. IPsec uses IKEv1 with a pre-shared key and transport mode for legacy ISP compatibility. Use only with an ISP that supports this configuration. Certificate authentication, IKEv2, custom identities and IPv6 are outside this profile.

1. Run `sudo firewall404-activate --modules`. Choose **10** for L2TP or **11** for both L2TP and strongSwan. Use **11** if the ISP requires IPsec. The programs are separate distribution packages. Check [Debian xl2tpd](https://packages.debian.org/trixie/xl2tpd), [Debian swanctl](https://packages.debian.org/trixie/strongswan-swanctl), [Ubuntu xl2tpd](https://launchpad.net/ubuntu/noble/+source/xl2tpd), [Ubuntu strongSwan](https://launchpad.net/ubuntu/noble/+source/strongswan), [EPEL 9 xl2tpd](https://packages.fedoraproject.org/pkgs/xl2tpd/xl2tpd/epel-9.html) and [EPEL 9 strongSwan](https://packages.fedoraproject.org/pkgs/strongswan/strongswan/epel-9.html). Local repositories, kernel support and distribution policy determine actual availability.
2. Confirm the base Ethernet or VLAN already has an IPv4 address and reaches the ISP server. Check `ip -4 route get SERVER_IP`. Assign the base to WAN. Under **Interfaces > Assignments & Zones**, choose **Add PPP WAN** and confirm the firewall policy before dialing. Select a new slot for a different connection type.
3. In **Interfaces > IPv4** choose the reserved name, L2TP and the base WAN. Supply the server IPv4 address, username and password. Enable IPsec if required and enter the PSK. Passwords accept 1 to 127 printable ASCII characters and keys accept 8 to 128. Neither can start with a dash. Re-enter both when replacing credentials. Disconnect before changing the base link. Use the base interface's MAC settings.
4. Review **Advanced** for DNS, MTU, MRU, MSS clamping, default route, metric and redial. MTU and MRU default to 1380 and must be 1280 to 1400 with at least 100 bytes of headroom. Link DNS requires systemd-resolved. Review the change, connect, check dashboard and SSH reachability and confirm within 120 seconds. The status page and connection log use the logical PPP name.
5. Verify `ip -4 route get SERVER_IP` still selects the base. Test `ping -I fwppp0 -c 3 PEER_IP` and check `ip -s link show fwppp0`. For IPsec inspect `ip xfrm policy` locally. Do not share XFRM state dumps, configuration files or credentials. Leave a test edit unconfirmed to verify rollback. Repeat with a real reboot before relying on this link for administration.

The daemon reserves a /32 route using protocol 205 and a per-generation metric. It refuses a conflicting host route. A dedicated nftables table restricts the tunnel socket to the selected server and base interface. When IPsec is enabled, it requires the corresponding inbound and outbound IPsec request ID. Client UDP ports are 41700 to 41707. The server must use UDP 1701. One managed IPsec session can run at a time and requires free UDP 500 and 4500. An existing IKE daemon, changed base address or policy routing can prevent activation. Check the base route and reconnect from the console. No external IPsec configuration is imported.

The root-only PPP directory described above also holds L2TP credentials and the recoverable PSK. Keep it out of plaintext backups. The service uses a private configuration and runtime directory. Review `systemctl list-units 'firewall404-l2tp@*'` and `journalctl -u firewall404d` locally. Never enable a template instance manually.

### L2TP namespace test

Use a dedicated Linux VM with Go, iproute2, nftables, ping, util-linux, pppd with its L2TP plugin, xl2tpd, and strongSwan for the second run. The test starts its own ISP, uses dummy credentials, and isolates mounts and networking. Kernel features may be built in.

```sh
go test -c -o /tmp/fw404-l2tp.test ./internal/firewall
sudo modprobe l2tp_ppp
sudo modprobe nft_xfrm
sudo unshare -mn sh test/integration/l2tp.sh /tmp/fw404-l2tp.test
sudo env FIREWALL404_LAB_IKE=yes unshare -mn sh test/integration/l2tp.sh /tmp/fw404-l2tp.test
```

Expect TestL2TPLab to pass twice. The lab checks peer traffic, DNS, route selection, rollback using an advanced clock, recovery with a simulated boot ID, disconnect, plaintext rejection and cleanup. A child process models systemd mounts. Verify systemd supervision, service permissions and actual power cycling separately on the target distribution.

## Serial and USB modems

Use an IPv4 PPP data port with AT commands, SIM status queries and a 115200 baud serial link. Native QMI, MBIM and USB Ethernet modes are unsupported here. A USB modem can expose several ports. Identify the data port from the modem documentation and reserve it exclusively. Never select a console, GPS receiver or port managed by another dialer. Check the port again after replacing or moving hardware because Linux device numbers can change.

1. Keep console access and an independent management link. Take a VM snapshot or encrypted system backup. Run `sudo firewall404-activate --modules` and select **13**. This option uses the distribution's [pppd](https://github.com/ppp-project/ppp) as a separate program. Check the package indexes for [Debian 13](https://packages.debian.org/trixie/ppp), [Ubuntu 24.04](https://launchpad.net/ubuntu/noble/+package/ppp), [Rocky 9](https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/p/) and [AlmaLinux 9](https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/Packages/). The kernel needs PPP async and a driver for your modem.
2. Under **Interfaces > Assignments & Zones**, choose **Add PPP WAN**, review the policy and confirm. Select the reserved slot under **Interfaces > IPv4** and choose **Serial/USB modem**.
3. Enter the full device path, such as `/dev/ttyUSB2`, `/dev/ttyACM0` or `/dev/ttyS1`. Enter the APN and the provider's packet data number. Supported formats are `*99#`, `*99***1#` with a context number from 1 to 99, and `#777`. Dialing sets the selected modem PDP context to IPv4 and the specified APN. A firewall rollback cannot undo changes retained by modem firmware or restore SIM attempts.
4. Leave credentials empty if your provider requires none. Re-enter the ISP password when changing port, account, APN or dial number. Disconnect before changing the port. A SIM PIN is optional and must contain 4 to 8 digits. Never guess it. The launcher deletes its root-only PIN file before dialing and sends the PIN only when the SIM requests it. If the SIM locks again, reconnect manually with the correct PIN. Never include the private profile directory under `/var/lib/firewall404d/pppoe` in plaintext backups.
5. Review **Advanced**, preview and connect. Check **Status > IPv4**, routes, DNS, dashboard and SSH from the management link. Confirm within 120 seconds. Check `systemctl list-units 'firewall404-modem@*' --all` and `journalctl -u firewall404d` locally. A confirmed profile with automatic reconnect enabled retries an inactive unit at most once per 30 seconds.

### Isolated serial PPP test

Use a disposable Linux VM with Go, pppd, util-linux, iproute2, ping, nftables, devpts, /etc/ppp and /dev/ppp. From the repository root run

```sh
go test -c -o /tmp/fw404-modem.test ./internal/firewall
sudo unshare -mn sh test/integration/modem.sh /tmp/fw404-modem.test
```

Expect TestModemLab to pass. The simulated AT port uses a pseudo-terminal and a second pppd in a provider namespace. The test covers the PIN exchange, real IP traffic, DNS, reconnect, simulated timeout and boot recovery, and disconnect. It substitutes service supervision and bypasses physical port selection. Test the packaged systemd unit, USB removal, signal loss, a full timeout and an actual reboot separately with a dedicated modem and console.

## Legacy PPTP

PPTP is insecure. Use it only for a legacy ISP that requires it. Protect sensitive traffic separately. The client requires MS-CHAPv2 and 128-bit MPPE. Providers that require weaker settings are unsupported.

1. Take a VM snapshot and keep a console and separate management connection open. Select **12** in `sudo firewall404-activate --modules`. Install all excludes PPTP. The [Debian 13 client](https://packages.debian.org/trixie/pptp-linux) and [Ubuntu 24.04 client](https://packages.ubuntu.com/noble/pptp-linux) use the package name `pptp-linux`. RPM hosts need `pptp` in an enabled repository. Do not assume EPEL 9 provides it. Check for `/usr/sbin/pptp`, pppd and kernel support for PPP, MPPE and PPTP connection tracking.
2. Assign an active IPv4 Ethernet or VLAN to WAN. Verify `ip -4 route get SERVER_IP` uses that link. Upstream equipment must pass TCP 1723 and GRE (IP protocol 47). Firewall 404 pins the numeric IPv4 server address to the base link and refuses conflicting host routes. Connection tracking is scoped to the ISP control session.
3. Choose **Interfaces > Assignments & Zones > Add PPP WAN**, review and confirm the policy. Select the new slot under **Interfaces > IPv4**, choose PPTP and enter the base link, server and ISP credentials. Review DNS, route metric and MTU/MRU. Acknowledge the risk for each connect or reconnect.
4. Preview and connect. Verify the server route still uses the base link, inspect the address and DNS under **Status > IPv4** and test SSH and the dashboard. Confirm within 120 seconds or let the previous state return. Test reconnect and disconnect from the console before deployment.
5. Inspect `systemctl list-units 'firewall404-pptp@*'` and `journalctl -u firewall404d` locally. Do not enable template instances manually. Keep the root-only credentials under `/var/lib/firewall404d/pppoe` out of plaintext backups. Use encrypted system backups.

### Isolated PPTP test

Use a disposable Linux VM with Go, util-linux, iproute2, nftables, pppd, pptp-linux and accel-pppd with PPTP, MS-CHAPv2 and chap-secrets support. Ensure /dev/ppp and /etc/ppp exist. Run from the repository root.

```sh
go test -c -o /tmp/fw404-pptp.test ./internal/firewall
sudo unshare -mn sh test/integration/pptp.sh /tmp/fw404-pptp.test
```

Expect TestPPTPLab to pass. The lab uses a separate provider namespace and real traffic. It simulates the service launcher, timeout and boot ID change. Check the installed systemd unit, full timeout and reboot separately on a VM with console access.

## DHCP and static requirements

Use an independent management link, a VM snapshot and console access. Leave the existing SSH and dashboard link in its current configuration. Reserve a separate Ethernet port with carrier for this feature. It must be managed by NetworkManager, disconnected, free of addresses and static routes, and outside bridges and bonds. Disable competing autoconnect profiles for the test port in your own deployment before testing. Firewall 404 does not migrate an existing connection or edit Netplan, ifupdown, PPP or persistent NetworkManager profiles.

The optional backend calls the distribution's /usr/bin/nmcli directly. NetworkManager is a [GPL-2.0-or-later program](https://networkmanager.dev/docs/api/1.48.0/license.html). Package listings include [Debian 13](https://packages.debian.org/trixie/network-manager), [Ubuntu 24.04](https://packages.ubuntu.com/noble/network-manager), [Rocky Linux 9](https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/n/) and [AlmaLinux 9](https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/Packages/). Check the candidate on the actual host and architecture. Package availability does not guarantee that NetworkManager owns your port.

Run `sudo firewall404-activate --modules` and select **8** if the software is missing. Existing installations and conflicting configurations are preserved. On a clean install the service stays masked. Use a console to review ownership and exclude management interfaces before starting a new manager. Only on a dedicated VM intended to run NetworkManager, use the following.

```sh
sudo systemctl unmask NetworkManager.service
sudo systemctl enable --now NetworkManager.service
nmcli device status
nmcli connection show
```

## Operation

1. Under **Interfaces > Assignments & Zones**, enable the reviewed zone policy with the dedicated port assigned to WAN. Confirm separately.
2. Open **Interfaces > IPv4** or **Interfaces > IPv6** as an administrator. Select DHCP, DHCPv6 with RA or Static for the chosen family. Enter static addresses in CIDR notation. Static default routes require an on-link gateway. IPv6 link-local gateways are accepted without a zone suffix.
3. With DHCPv6 enabled, NetworkManager uses router advertisements for routing and a managed advertisement for stateful DHCPv6. Optional PD length supplies the [NetworkManager prefix hint](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/nm-settings-nmcli.html). Unsupported versions can reject the profile. The hint does not guarantee IA_PD or assign a subnet to LAN. This page makes no downstream sharing changes.
4. Each protocol has its own address, gateway, default route, metric and DNS. **Interfaces > Overview** contains shared MTU, MAC clone, automatic reconnect and MSS limits for forwarded TCP SYN packets. Leave optional numeric fields empty for defaults. Use up to three comma-separated DNS addresses. Resolver use depends on host NetworkManager DNS policy. MSS caps use the configured or baseline MTU minus 40 bytes for IPv4 and 60 for IPv6.
5. Select **Save**. On a free port this creates a temporary profile. An active managed connection uses a live edit scoped to one family and keeps its UUID. An unsupported live change fails without a full reconnect. In **Overview**, **Connect**, **Reconnect** and **Disconnect** affect the entire link. Only use those controls when both protocols can be interrupted. Preview, authenticate when prompted, then refresh status. Wait for the expected IP and gateway. Check SSH, the dashboard, DNS, egress and any NAT paths before confirming within 120 seconds. Confirmation checks configuration, not internet reachability. An early failed confirmation rolls back. Cancel or let the deadline expire to request recovery.
6. Verify that the confirmed profile returns on daemon restart. Reboot with an unconfirmed edit to test recovery from the last confirmed settings. DHCP can issue a different lease. Network availability still depends on carrier, provider, manager availability and interface identity.

Profiles use temporary NetworkManager UUIDs on the original device name. The daemon journal stores up to eight profiles including disconnected settings. Include that root-only state in an encrypted VM backup. Panel history exports do not contain WAN profiles. Protocol status shows each address's age from the kernel. This is distinct from host uptime, lease duration and internet reachability. Overview retains the last 50 in-memory WAN events. Refresh to update. Review `journalctl -u firewall404d -u NetworkManager` locally for additional detail.

Existing rules, NAT and zones keep referring to the same device name. Configure Multi-WAN and shaping after confirming the connection. Detach dependencies such as Multi-WAN, CAKE, FRR or HA before changing the address. Multi-WAN source and gateway settings must be reviewed if the ISP changes the lease. No automatic source or gateway rewrite is performed.

## Compatibility and measurements

Existing combined WAN profiles are projected into both editors without rewriting the journal during upgrade. The first per-family change retains the other family's settings, including existing provider DNS suppression. The previous addresses, routes and WAN URLs redirect to Interfaces > IPv4. Select IPv6 to see that family's entries. No backup format migration is required. Keep a protected copy of daemon state for the WAN settings as described above.

The dashboard uses the existing interface selector. Status pages have a separate interface selector for traffic, addresses, routes and neighbors. Active connections show a family-filtered system sample of up to 128 original conntrack tuples across both families. Neighbor samples are limited to 256 rows. A reported prefix hint is a request only. A delegated prefix, lease expiration or duration is shown only if reported and parsed. Check the actual lease with your provider when the field is unavailable.

Named counters belong to `inet fw404_ip_stats`. RX uses prerouting and TX uses postrouting. This measures IP traffic at those hooks, including forwarded traffic on both sides. The aggregate link graph still uses kernel device totals. A flowtable or a sampled offloaded conntrack entry triggers a warning. Driver offload, segmentation, early drops and bypass paths can produce different totals. No offload settings are changed.

Counters continue between dashboard visits. Active pages sample at two-second intervals and keep one minute of history in the browser. A missing sample or a decrease starts a new rate interval. A true measured zero is displayed as zero. The daemon never flushes the accounting table. Up to 1,024 counters are registered per table lifetime, including old interface names and indexes. Reboots and external table removal can reset totals. A conflicting table, missing nft support or unavailable sample yields `n/a`.

## Isolated Linux integration test

Use a disposable console-only VM with no production connections, no running Firewall 404, and no existing firewall or DNS policy. This test changes real default routes, DNS and firewall rules in the VM. Revert the VM snapshot after testing. Build from this source tree with Go. The VM needs NetworkManager with the PD hint property for the IPv6 test, D-Bus, nftables, iproute2, dnsmasq, iputils ping and veth support. Keep the stock dnsmasq service stopped. Ensure NetworkManager has no automatic default wired profile for ethlab. The following configuration is for a fresh lab only.

```sh
go test -c -o /tmp/wan.test ./internal/firewall
sudo mkdir -p /run/NetworkManager/conf.d
printf '[main]\nno-auto-default=*\n[device-fw404-lab]\nmatch-device=interface-name:ethlab\nmanaged=1\n' |
  sudo tee /run/NetworkManager/conf.d/99-fw404-lab.conf
sudo nmcli general reload conf
sudo ip netns add provider
sudo ip link add ethlab type veth peer name isp netns provider
sudo ip -n provider link set lo up
sudo ip -n provider link set isp up
sudo ip -n provider addr add 192.0.2.1/24 dev isp
sudo ip -n provider -6 addr add 2001:db8:44::1/64 dev isp nodad
sudo ip link set ethlab up
sudo ip netns exec provider dnsmasq --conf-file=/dev/null --port=0 \
  --no-resolv --no-hosts --dhcp-leasefile=/run/fw404-lab.leases \
  --pid-file=/run/fw404-lab.pid --enable-ra \
  --dhcp-range=2001:db8:44::20,2001:db8:44::40,64,1h \
  --dhcp-host=02:04:04:00:00:10,192.0.2.51 \
  --dhcp-range=192.0.2.50,192.0.2.50,255.255.255.0,1h \
  --dhcp-option=6,192.0.2.1
nmcli device status
sudo env FIREWALL404_WAN_LAB=ethlab FIREWALL404_WAN_IPV6=yes \
  /tmp/wan.test -test.run '^TestWANLab$' -test.v -test.timeout=180s
```

The IPv6 lab also opens persistent TCP sockets to the provider namespace. It checks that IPv6 setup leaves IPv4 traffic working, then changes IPv4 DNS, rolls back a metric edit, changes IPv6 DNS, switches IPv4 to DHCP and disables IPv6. Each step checks the other protocol's established socket. The counter checks send real ICMP traffic in both directions. For the smaller counter-only CI test, run the following after building the test binary.

```sh
sudo unshare --net env FIREWALL404_IP_NS=yes /tmp/wan.test -test.run '^TestIPCounterNamespace$' -test.v
```

Expect successful gateway pings, lease acquisition, restoration of 192.0.2.20 after a simulated timeout, restart recovery and removal of temporary profiles and MSS tables. The test advances the engine clock and changes the recorded boot identifier. Perform the separate real reboot and 120-second wait from the UI before relying on a particular deployment.
