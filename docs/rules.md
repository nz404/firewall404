# Rules and network changes

## Firewall

Managed rules support IPv4, IPv6 or both. Lower priorities run first. Select a template or create a rule, check the conflict list, preview the generated batch and apply. Keep an independent connection open. Test a new connection before choosing **Keep changes** within 120 seconds. The original admin session can also roll back immediately.

The Linux rules view reads nf_tables, including iptables-nft. Refresh after any external changes. Chain positions are display numbers. Only simple uncommented TCP or UDP rules with supported expressions can be edited. The daemon rechecks the handle and original expression. External edits last until the next reload or reboot. Avoid simultaneous edits from multiple managers.

**Settings → Network** includes forwarding, the panel allowlist and the firewall backend. Persisting forwarding reapplies it at startup. Enabling IPv6 forwarding preserves existing router advertisement reception on interfaces configured to accept it. Review forwarding policy before enabling routing.

## DHCP and DNS

Admin access is required. The managed services are IPv4 only. Select an existing fixed address, for example `192.168.10.1/24` on LAN. Each selected interface needs a distinct subnet. Assign up to 16 LAN or DMZ interfaces. Disable affected services before changing interface addresses, removing links or assigning a different zone. Enable them again after the new addresses and zones are confirmed.

| Field | Example |
| --- | --- |
| Pool start and end | `192.168.10.100` through `192.168.10.199` |
| Gateway and client DNS | `192.168.10.1` when this host provides both |
| Static reservation | `02:00:00:00:00:01=192.168.10.20` |
| Host override | `printer.home.arpa=192.168.10.20` |
| Forwarders | One to four reachable upstream IPv4 resolver addresses |

Use commas between reservations, overrides or DNS addresses. Specify up to three DNS servers for clients. The gateway, server addresses and static leases must be outside the dynamic range. The combined limit is 4096 dynamic addresses and 256 reservations. Dynamic leases last one hour. Use **Refresh** next to **Active leases** to read the daemon's private lease file. Each row shows interface, IP, MAC, host and expiration in browser local time.

DNS is a caching forwarder. All selected DNS interfaces share the upstream list and up to 128 IPv4 host overrides. The daemon runs [dnsmasq](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) with independent DHCP and DNS listeners. It supplies validated configuration through standard input. It skips the machine's dnsmasq configuration, hosts file and resolv.conf. No user scripts are accepted.

Before startup, the daemon checks assigned addresses, configuration syntax and local UDP 67 or TCP/UDP 53 listeners, including loopback stubs. DHCP also sends a discovery probe on each selected link. A competing offer or unavailable probe socket prevents activation. A silent or delayed server may escape this 1.5-second check. Verify ownership of the network separately. Never test a new pool on a production broadcast domain.

Only selected IPv4 addresses receive a DNS listener. Firewall guards restrict DNS to the intended ingress device and subnet before zone permits. DHCP is limited to selected interfaces and client port 68. Existing filtering still applies. If necessary, review the relevant LAN or DMZ to HOST permits for UDP 67 and TCP/UDP 53. No relay, WAN service, DHCPv6 or public resolver is configured.

Configuration follows the zone preview, confirmation, Undo and v5 backup path. Services can start during the trial. Cancellation or expiry restores the committed configuration, but cannot revoke leases already accepted by clients or erase their DNS cache. A change may briefly restart both managed listeners. The daemon keeps leases under `/var/lib/firewall404d/dnsmasq.leases`. Lease data is runtime state outside the configuration backup. If a listener fails at boot, open the service page to inspect the error. Correct the conflict and reapply the configuration by disabling and re-enabling the affected services.

## Dashboard

The firewall page remains the initial view. Selecting **Dashboard** starts read-only polling. Navigating away or hiding the browser tab stops polling and clears the graph and connection rows. The dashboard never applies rules or confirms a pending trial.

### System and interface samples

The unprivileged web process samples [Linux procfs](https://docs.kernel.org/filesystems/proc.html) and root filesystem statistics on demand. Sessions share a two-second cache. No background collector, metrics database or CDN is required. Admins and viewers can read `GET /api/dashboard`.

- CPU is the busy fraction of aggregate counter changes. Idle and I/O wait are excluded from busy time. The first sample shows a dash.
- RAM usage is total memory minus available memory. Disk usage is allocated blocks on the filesystem mounted at `/`. A missing reading or a filesystem with no reported capacity displays a dash. Uptime measures time since host boot.
- RX and TX use the difference between consecutive byte counters and actual elapsed time. Rates use decimal bits per second. Totals use binary byte units. New interfaces, decreasing counters and gaps over 15 seconds require a fresh baseline. The chart stores at most 31 samples per interface in browser memory. The monitor reads up to 256 interfaces and flags a longer list.
- A successful refresh confirms the web panel responded, an authenticated SQLite session was read and the daemon answered its status request. NFLOG reflects the daemon's live log subscription. A failed refresh clears the previous indicators. These are application health checks. The panel does not query or control systemd units.

### Active connections

Only admins can read `GET /api/conntrack`. The daemon accepts an argument-free `conntrack` operation and reads [Linux conntrack](https://github.com/torvalds/linux/blob/master/include/uapi/linux/netfilter/nfnetlink_conntrack.h) via netlink. It shows original addresses and ports before translation, protocol, state and remaining timeout in seconds. Tracked entries include half-open and closing flows. The timeout can change as traffic passes.

The daemon shares one sample across admin sessions for five seconds. Row, read and time limits keep the work bounded. **Partial sample** means that some entries were omitted. Search filters only the displayed sample. An empty table differs from **Conntrack unavailable**, which can mean missing kernel support for `nf_conntrack_netlink`. No connections are modified or cleared.

## Live log

The administrator can open **Live log** on the firewall page. An open, visible panel reads the latest sample once per second. Search matches text in the visible columns. The action and protocol selectors narrow the results. **Pause** freezes the browser snapshot while the daemon continues collecting. **Resume** fetches the current window. Closing the panel clears its displayed rows.

Each row is one rule decision. The same packet can match a zone permit and a later filter drop. NAT shows the action at the translation hook. Packets that bypass logged rules, including early management exceptions, do not appear. The chain, local time, protocol, addresses, ports and available interface names help correlate rows. Port fields may be absent for fragments and truncated headers. A numeric label is a regular rule ID. Z1 and P1 identify the first zone rule and policy at capture time. DEFAULT covers all built-in zone decisions. Positions can change when editing.

**Create rule from this row** suggests an exception for a block or a drop for permitted traffic. For TCP or UDP zone decisions with a destination port and matching interface assignments, check current assignments and review the proposed first zone rule. Other rows open a disabled regular filter draft. Non-TCP/UDP traffic uses the broader all-protocol option. NAT rows require checking the chain and translated addresses and ports. The filters match any destination IP. Review all fields and precedence. A regular filter cannot override a zone denial. Preview, apply and confirm are separate actions.

### Collection and retention

- Logging starts off for new rules. The regular rule field `logging` uses 0 for off, 2 for live only and 1 for the existing kernel log plus the live feed. Existing selections survive upgrades. Kernel match messages have their own rate limit and use the host journal or syslog retention. Configure the host's quotas separately if using that option.
- Live mode uses [nftables NFLOG](https://manpages.debian.org/trixie/nftables/nft.8.en.html) group 404. Up to 96 bytes are copied for header parsing. Only structured metadata is retained. No packet data is written to SQLite, backups or a log file by the live feed. Restarting the daemon clears the ring.
- Each generated logging match is limited to five packets per second with a burst of five. Verdicts are independent of the logging limit. Across both families the daemon admits at most five events per rule label per second and 64 total per second. It keeps the newest 256 entries for up to five minutes. The skipped count includes daemon rate drops and receive-buffer overruns. Kernel sampling and ring eviction are outside that count.
- Reserve group 404 for Firewall 404 in the gateway namespace. If unavailable, check the daemon journal and Linux `nfnetlink_log` support. Resolve any group conflict with the owner and restart the daemon. Startup skips live collection when subscription fails. Filtering and existing kernel logging continue. Only admins with panel access can read `GET /api/packets`.

## Interface zones

Open **Network → Zones**. The initial configuration has no assignments or zone hooks. The enable switch, assignments, rules and policies form one draft. A disabled draft keeps its settings. Leaving the tab or refreshing discards unsaved edits. Uncheck the switch and review the change to turn filtering off.

Each interface can belong to one zone. Assign multiple devices to a zone by selecting its name on each device. Only groups with members are saved. Use up to 16 zones and 128 unique interfaces. Custom names start with A–Z and use up to 24 uppercase letters, digits, underscores or hyphens. HOST means local INPUT. A named destination matches the egress interface of routed FORWARD traffic. This does not filter traffic switched within a layer 2 bridge.

| New traffic | Default after enabling |
| --- | --- |
| WAN to HOST or any routed destination, including unassigned egress | Drop |
| LAN to WAN | Accept |
| Any other two distinct assigned zones | Drop |
| Non-WAN to HOST, same non-WAN zone, or unmatched traffic | Continue to existing filters |

The panel allowlist or trusted proxy restriction runs before established traffic. The guards preserve established and related flows, loopback, protected SSH and management ports, DHCP client replies (UDP 67 to 68 and 547 to 546), ICMPv6 errors, local multicast listener and neighbor/router discovery. Review [ICMPv6 filtering guidance](https://www.rfc-editor.org/rfc/rfc4890.html). For a reverse proxy on this host, include its public listener in `FIREWALL404_PROTECTED_PORTS` or allow it explicitly before testing WAN.

Ordered zone rules run first after these guards. Use **Move up** to change precedence. Choose a source zone, destination, accept/drop/reject, address family and protocol. Choose IPv4 or IPv6 to restrict a rule to a single source IP or CIDR. Leave the source blank for all addresses. TCP and UDP support one destination port or range per rule. Both protocols can share a rule. Up to 128 rules are supported. A matching rule takes precedence over a directional policy. Only one override per ordered pair is allowed. The reverse direction has its own policy.

For example, to expose TCP 8443 translated to 443 in DMZ, first configure DNAT, then permit WAN to DMZ TCP 443. A port forward alone cannot override a zone drop. Existing filters, other managers, routing and forwarding settings still apply. An accept can be blocked later in the [nftables hook sequence](https://manpages.debian.org/trixie/nftables/nft.8.en.html). Firewall 404 adds its own IPv4 and IPv6 `firewall404_zones` tables at filter priority -5 for both backends. In iptables-nft mode it also appends the matching permits after its ordinary filters in its managed chains.

Assignments follow Linux interface names across restarts. Use stable names and review replacements before connecting them. Unassign a managed interface before removing it. An absent device can be removed from the draft. Zone assignment alone never changes addresses, link state, routes, forwarding or NAT.

## Network

Both roles can refresh the inventory. Only an administrator can change it. The daemon uses rtnetlink for link, address and route operations. No interface or route text becomes a shell command.

1. **Interface** shows administrative and operational state, MAC, MTU and RX/TX totals. Create an empty bridge or VLAN (ID 1–4094). Bring the device up and set an MTU between 1280 and 65535 if needed. Remove addresses, static routes and dependent devices before deleting a managed bridge or VLAN.
2. **Address** accepts canonical host addresses with a prefix length. Address origin uses DHCP route metadata, systemd leases and address flags. Where a lease and SLAAC cannot be distinguished the display says dynamic. Dynamic, peer and special addresses remain read-only.
3. **Route** displays the kernel routing tables. Edit simple static unicast routes in the main table, including those with protocol boot. Enter a network prefix, interface, optional gateway and metric. Use metric 1 or higher for IPv6. The default prefixes are `0.0.0.0/0` and `::/0`. Editing replaces the original route within one trial. Kernel, learned, multipath and unsupported routes remain read-only.

The daemon checks ifupdown, netplan, NetworkManager and systemd-networkd files and runtime markers. Link type and name identify common container and VPN links. These are conservative indicators. Unrecognized external devices are also read-only by default. Select **Manage external objects for this change** only with console access. The owner may reapply its configuration and disconnect the current session. Loopback stays protected. Device deletion is limited to VLANs and bridges created by Firewall 404.

Review every preview, including deletion and restore. After applying, verify both directions of connectivity. A browser disconnect does not stop the daemon timer. A daemon restart discards unconfirmed changes and replays the last committed network plan. A reboot discards kernel-only trial state and replays the confirmed settings after the system network comes online. Independent managers can change dynamic state.

## Dynamic protection

### Sources and terms

The installer, source tree and packages contain no downloaded lists. The web service fetches only selected sources at runtime. The built-in feeds require no subscription, API key, payment card or paid API. Review provider terms before opting in. List availability and terms can change.

| Provider | Use in this feature | Terms |
| --- | --- | --- |
| [HaGeZi](https://github.com/hagezi/dns-blocklists) | TIF IP, TIF Mini for malware and phishing, Fake for fraudulent shops, Light for ads and tracking, TikTok Extended for app-related domains and DoH IP/domain lists | [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) for the published lists. Read the [disclaimer](https://github.com/hagezi/dns-blocklists#disclaimer), including fair use and upstream licensing. Categories overlap. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Active botnet C2 IPv4 addresses | [CC0 public domain dedication](https://abuse.ch/terms-of-use/), including commercial use. |
| [DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | Optional IPv4 and IPv6 network feeds | **Free, proprietary, not open source.** The [DROP fair use policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) reserves IP rights and limits commercial use of the provider's name. Do not redistribute the cache. |

The combined [StevenBlack hosts](https://github.com/StevenBlack/hosts#sources-of-hosts-data-unified-in-this-variant) includes separately licensed inputs with non-commercial conditions. [FireHOL](https://github.com/firehol/blocklist-ipsets#using-these-ipsets) aggregates third-party sources requiring individual review. The project tooling license does not establish permissions for every list. [URLhaus](https://urlhaus.abuse.ch/api/) requires an authentication key and some uses can require payment. These sources are excluded from the catalog.

### Settings and formats

- IP mode applies to incoming source addresses and both endpoints of forwarded connections. It preserves established and related connections, DHCP, ICMPv6, local SSH and panel ports. Firewall 404 manages its own `inet firewall404_protection` table. Each refresh checks the batch and atomically replaces the owned table and sets. A conflicting owner stops the update.
- Private, loopback, link-local and shared IPv4 space, gateway addresses, interface addresses, configured DNS servers, the proxy, allowed management prefixes and manual IP exceptions are exempt from feed matches. An exemption applies to the matching endpoint. A private client can still be protected from a malicious public destination. Other firewall policies remain in effect.
- DNS mode applies on configured LAN and DMZ DNS listeners. Monitor records matches while leaving resolution available. Block returns NXDOMAIN for matching names and subdomains. Add specific application suffixes one per line. The automatic TikTok category targets known app-related domains and cannot guarantee disabling the whole app. Local host overrides and allowed suffixes take precedence.
- LAN Block offers separate toggles. Enforcing gateway DNS redirects TCP and UDP port 53 on IPv4 and blocks forwarded IPv6 port 53 because the current gateway resolver is IPv4. Every LAN interface must have a DNS scope for redirection. DoT denies forwarded TCP and UDP 853. DoH uses known domains and destination IPs on TCP and UDP 443. The IP allowlist applies to the DoH address feed. The separate port policies are independent of feed exceptions.
- A custom line contains a category (`ip`, `malware`, `phishing`, `ads` or `apps`), a space and a public HTTPS URL with no credentials, parameters or port. No redirects. Use only free feeds you have permission to use. Custom terms and reliability are the administrator's responsibility. The source URL is stored in configuration history and backups. Never put a secret in a path.
- Custom IP feeds use one IPv4, IPv6 or canonical CIDR per line. Minimum prefix lengths are /8 and /16 respectively. DNS feeds use one ASCII domain per line, optionally starting with `*.`. A suffix also covers the base name. Blank lines and comment lines beginning with `#`, `!` or `;` are ignored. Hosts files, URL lists and browser filter expressions require conversion by the provider.
- Up to ten selected feeds plus two automatic DoH sources, 128 application suffixes and 256 exceptions. The decompressed response limit is 3 MiB per feed, with up to 40,000 network entries or 170,000 domains. Aggregate limits are 60,000 network entries and 300,000 domains. Use fewer feeds on small machines. DNS list changes restart managed DNS listeners and may briefly interrupt resolution. DHCP leases remain separate.
- Updates run every six hours while enabled, with two hours between failed attempts. A failed fetch or invalid response keeps the last good cache in `/var/lib/firewall404d/protection`. Data older than 24 hours is stale. The cache can retain up to twelve inactive lists for rollback. Off removes the filtering rules and stops updates. Downloaded data is excluded from configuration snapshots.
- Match history is admin-only and held in memory for up to five minutes, showing the latest 256 events. IP events require NFLOG and are rate limited. Verdicts and packet counters remain independent of logging. DNS counters reflect observed matching queries. Counters reset on daemon restart. Use **Refresh** to see current results. Allowing an address or domain changes only this feature, through the same preview and confirmation workflow.

## Backup and history

The [admin history panel](../README.md#configuration-history-and-backups) compares committed configurations. Scheduled and on-demand encrypted backups use format v6, which adds the backend and login, session and audit policy. An absent zone block in v6 restores a configuration without zones. Forwarding flags are for comparison only. Verify these separately. All restore versions require review before application. A successful restore adds a new entry after confirmation. Existing entries stay available within the retention limits.


With a zone configuration the unencrypted JSON menu exports version 5, which also includes all zone settings. Restore and Undo require a fresh preview for zone changes. Older backups leave zone settings intact. Restore refuses a network plan that would remove an active zone member. Before downgrading, restore the matching pre-upgrade offline backup of both state directories and configuration. Older daemons cannot read zone fields.

Version 4 JSON backups include panel rules, aliases, the allowlist and the desired network settings managed by Firewall 404. Restore can remove managed settings omitted by the backup. Review the preview and test a second connection. Imported overrides require a fresh decision. Versions 1–3 restore only the older rule and alias payloads. The dashboard Undo button covers the previous managed firewall configuration. It does not reverse confirmed interface changes.

No JSON backup includes passwords, TOTP keys, recovery codes, sessions, TLS keys, system network files or unrelated kernel rules. Use the [offline backup procedure](deploy.md#upgrade-and-recovery) for full recovery.
