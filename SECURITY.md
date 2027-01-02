# Security policy

## Supported versions

Security fixes target the latest stable release. Older versions do not receive separate backports.

| Release | Security support |
| --- | --- |
| [Latest stable release](https://github.com/nz404/firewall404/releases/latest) | Supported |
| Earlier releases | Upgrade to the latest stable release |
| Unreleased builds and beta branches | Testing only |

Check the [upgrade and recovery guide](https://github.com/nz404/firewall404/blob/main/docs/deploy.md#upgrade-and-recovery) before upgrading. Reports about development builds are welcome. Include the exact commit and indicate whether a stable release is affected, if known.

## Report a vulnerability privately

Sign in to GitHub and [submit a private vulnerability report](https://github.com/nz404/firewall404/security/advisories/new). You can also open [Security advisories](https://github.com/nz404/firewall404/security/advisories) and select **Report a vulnerability**.

If the form is unavailable, keep the details private. Wait for the maintainer to enable reporting or use a private contact the maintainer has already verified. Never post security details in public issues, discussions, pull requests or public logs.

### Scope

- The privileged `firewall404d` daemon, its Unix socket, request validation, rule application, anti-lockout and rollback.
- The `firewall404` web panel and API, including authorization, administrative actions, proxy trust and access controls.
- Login, passwords, TOTP, recovery codes, sessions and the separation between admin and viewer roles.
- Installation, activation, migration, upgrades and removal, including file ownership and service permissions.
- Release workflows, DEB and RPM packages, checksums and shipped systemd units.

For a third-party component, explain how Firewall 404's use of it affects users. Test only on systems you own or have permission to assess.

### What to include

1. A short summary, affected component, impact and required privileges or network access.
2. The release or commit, package source, Linux distribution, kernel, CPU architecture, firewall backend and panel access mode.
3. Minimal reproduction steps using a disposable environment, with expected and observed results.
4. A small sanitized log excerpt, relevant timestamps with time zone and any known workaround. Mention suspected active exploitation if relevant.

Remove passwords, private keys, tokens, cookies, TOTP secrets, recovery codes and public IP addresses from all examples and attachments. Never attach a database, backup or complete environment file. Use documentation addresses such as `192.0.2.10` and `2001:db8::10`.

## Response and disclosure

One maintainer reviews reports on a best-effort basis. The target is an initial response within seven calendar days and a triage update within 14 calendar days of submission. Complex reports or limited availability may take longer. If you have no response after 14 days, follow up in the same private report.

Please coordinate publication through the private report so users have time to apply a fix or mitigation. There is no guaranteed fix date or bug bounty.

## Enable private reporting (repository administrators)

In the public repository, open **Settings**. Under **Security and quality**, select **Advanced Security**. Find **Private vulnerability reporting** and click **Enable**. Check that **Report a vulnerability** appears on the advisories page for a signed-in user without write access. Check notification delivery as well.

See [GitHub's configuration guide](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository).
