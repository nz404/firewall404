# Root daemon

The packaged systemd unit starts after the network and before the web process. Startup verifies the root journal, restores interrupted changes and reapplies confirmed rules, network settings and forwarding preferences. The web process never receives root privileges.

## Safe mode

The packaged `/usr/sbin/firewall404-safe` menu requires UID 0 and an interactive terminal. The Unix socket checks Linux peer credentials. Root connections may only pause, confirm or cancel that pause, or resume the saved policy. Web connections cannot invoke those operations. The server rejects unrelated fields and requires the current one-time ticket to settle a pause. Normal status queries continue to run as the service account.

The daemon verifies ownership of native nftables tables and marked iptables-nft chains, checks the complete batch and reads the inventory again before applying it. A foreign object in a managed chain can prevent a pause or recovery. Investigate the conflict from a console. Do not flush third-party rules. Inspect `journalctl -u firewall404d` if the dashboard still shows a pause after a recovery attempt. The pause exists only in daemon memory. Startup replays the confirmed journal.

Resume rules before restoring policy. The narrow restore uses the last saved managed policy, including rule status, aliases, backend and zone configuration. The broader restore uses the entry immediately before the newest entry in configuration history. It also restores managed networking, client allowlist and session, login limit and audit retention settings. Forwarding flags must match. Use the panel for a larger preview or another history entry. No history entry can recreate missing WireGuard key files.

For both paths the service account takes the web database lock and uses the ordinary preview, SQLite intent, daemon trial and audit path. The root daemon never opens SQLite. If interrupted, let the deadline expire and check both units. Start `firewall404.service` manually if the console process was killed before its cleanup ran. Password reset works with an existing database and preserves the prior service state. The existing access wizard restarts both services and ends a confirmed pause.

## Diagnostics

```bash
sudo runuser -u firewall404 -- firewall404ctl status
sudo runuser -u firewall404 -- firewall404ctl counters
printf '%s\n' '{"op":"inventory"}' | sudo runuser -u firewall404 -- firewall404ctl
sudo nft -a list ruleset
```

The unprivileged web process downloads public HTTPS sources for confirmed protection settings. No URL is fetched by the root daemon. The read operation `protection` reports sources and in-memory events to admins through the web API. The socket-only `protection/update` accepts one bounded text response matching an enabled source and the current stable revision. The daemon rejects unsolicited sources, pending trials and invalid content. It revalidates all entries before compiling nftables or DNS configuration. It uses a private cache with hashed names and atomic replacement. [Operational details](rules.md#dynamic-protection) cover limits, retention and exceptions.

The Unix stream socket checks peer credentials. Each message is one bounded JSON line. Unknown fields, duplicate fields and null scalars are rejected. The daemon accepts structured policy data and validated operations. Use the web interface for writes so that the matching SQLite intent and audit records exist.

## Transactions

The daemon and web process share a stable revision. The web process commits an intent before sending an apply request. The daemon journals the stable snapshot, candidate, deadline and reversal data before changing the kernel. Temporary files are synced, renamed and the parent directory is synced. A failed operation triggers rollback. One pending operation blocks other changes.

The watchdog uses monotonic time and wall time. After 120 seconds without confirmation it restores the stable state. SIGTERM also triggers recovery. The systemd process watchdog is separate from the confirmation deadline. A stopped daemon cannot run timers. systemd restarts it after failure. Startup reverses pending operations from the same boot and replays only confirmed settings after a new boot. Failed reversal keeps the journal for retry.

Web startup and periodic maintenance reconcile the stored intent and daemon revision. The audit log records apply requests, confirmation and discarded changes. A mismatch stops further mutations. Preserve the database and journal together.

## Management traffic

The daemon detects SSH listeners through /proc and protects TCP 22, discovered ports and additional configured management ports. Activation also checks SSH socket units. Management exceptions precede panel-managed filtering and redirection. The current panel port is subject to its source policy before established-connection acceptance. For a reverse proxy the kernel allows the trusted hop and the web server checks the client. Independent firewall policies remain in effect.

See [deployment](deploy.md) and [VM checks](vm.md).

## Zone review

Zone changes use the existing preview and apply operations. The daemon validates zone names, unique device membership, policy pairs, filter fields and limits. For an active assignment it checks devices in the running namespace or the proposed restore plan. It checks changed active assignments again before committing. No new executable or shell interface is exposed.

After a successful dry run the daemon issues a single-use token valid for five minutes. A newer zone preview replaces it. Apply repeats the dry run and compares the base revision, proposed snapshot, network proof and generated batch. The web service also binds the token to the reviewing administrator's session. If the preview expires or another admin replaces it, refresh and review again. The normal 120-second trial starts at apply. Confirmation, cancellation and crash recovery share the existing journal and SQLite intent.
