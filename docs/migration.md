# Offline legacy migration

Use these steps only for a pre-Go installation with a source schema through version 4. For Go 2.0.1 and 2.0.2 follow [upgrade and recovery](deploy.md#upgrade-and-recovery). Test migration on a disposable clone before cutover.

## Inspect and snapshot

Run `firewall404-migrate -plan` to see legacy paths. On Linux use `sudo firewall404-migrate -retire-check` to inspect recognized units. Finish pending changes. Take a full snapshot, then stop legacy writers before capturing the final state. If verified legacy units must be retired, `sudo firewall404-migrate -retire` stops and archives recognized files. Review the inspection first. Do not run retirement on a source you intend to keep active.

Create a private offline copy under `/mnt/snapshot` preserving the original relative paths, ownership and SQLite sidecars. Include the database, matching daemon journal and any legacy environment and sysctl files. Do not substitute symlinks. Preserve the source for rollback.

## Verify and publish

Run in a private root shell on the destination after installing the package, before activating either unit.

```bash
set -eu
umask 077
work=$(mktemp -d /root/firewall404-import.XXXXXXXX)
out="$work/result"
firewall404-migrate -source /mnt/snapshot -check
firewall404-migrate -source /mnt/snapshot -out "$out"
```

Review the reported user, factor, recovery, alias, enabled-rule and audit counts. The importer preserves credentials and TOTP replay state. It discards sessions and unfinished enrollment. The new database must pass integrity and foreign key checks. Compare `meta.fw_revision` with the journal revision and verify rule order. Resolve any mismatch at the source.

```bash
test ! -e /var/lib/firewall404/firewall404.db
test ! -e /var/lib/firewall404d/rules.json
install -m 0600 -o firewall404 -g firewall404 "$out/web/firewall404.db" /var/lib/firewall404/firewall404.db
install -m 0600 -o root -g root "$out/daemon/rules.json" /var/lib/firewall404d/rules.json
```

Review the generated configuration separately, including protected SSH ports. Preserve the packaged configuration before adopting any legacy settings. Reject non-loopback HTTP and check proxy settings. Never publish a partial pair of state files.

## Cut over

On a clean host without legacy kernel objects, use `firewall404-activate --access` and verify authentication. When verified legacy chains still exist, use a root console for a one-time cutover with the reviewed SSH settings and active rules.

```bash
systemd-run --unit=firewall404-cutover --wait --collect --pty \
  --property=EnvironmentFile=/etc/firewall404/firewall404.env \
  /usr/sbin/firewall404d -cutover
```

Test fresh SSH and forwarded connections. Type `KEEP` within 120 seconds only if all tests pass. Otherwise let the daemon restore the old chains and recover from the snapshot. An interrupted handoff is recovered at daemon startup. Resolve foreign markers manually without flushing unrelated rules. After a successful cutover activate the services and repeat the access checks.
