# Root daemon

The packaged systemd unit starts after the network and before the web process. Startup verifies the root journal, restores interrupted changes and reapplies confirmed rules, network settings and forwarding preferences. The web process never receives root privileges.

## Diagnostics

```bash
sudo runuser -u firewall404 -- firewall404ctl status
sudo runuser -u firewall404 -- firewall404ctl counters
printf '%s\n' '{"op":"inventory"}' | sudo runuser -u firewall404 -- firewall404ctl
sudo nft -a list ruleset
```

The Unix stream socket checks peer credentials. Each message is one bounded JSON line. Unknown fields, duplicate fields and null scalars are rejected. The daemon accepts structured policy data and validated operations. Use the web interface for writes so that the matching SQLite intent and audit records exist.

## Transactions

The daemon and web process share a stable revision. The web process commits an intent before sending an apply request. The daemon journals the stable snapshot, candidate, deadline and reversal data before changing the kernel. Temporary files are synced, renamed and the parent directory is synced. A failed operation triggers rollback. One pending operation blocks other changes.

The watchdog uses monotonic time and wall time. After 120 seconds without confirmation it restores the stable state. SIGTERM also triggers recovery. The systemd process watchdog is separate from the confirmation deadline. A stopped daemon cannot run timers. systemd restarts it after failure. Startup reverses pending operations from the same boot and replays only confirmed settings after a new boot. Failed reversal keeps the journal for retry.

Web startup and periodic maintenance reconcile the stored intent and daemon revision. The audit log records apply requests, confirmation and discarded changes. A mismatch stops further mutations. Preserve the database and journal together.

## Management traffic

The daemon detects SSH listeners through /proc and protects TCP 22, discovered ports and additional configured management ports. Activation also checks SSH socket units. Management exceptions precede panel-managed filtering and redirection. The current panel port is subject to its source policy before established-connection acceptance. For a reverse proxy the kernel allows the trusted hop and the web server checks the client. Independent firewall policies remain in effect.

See [deployment](deploy.md) and [VM checks](vm.md).
