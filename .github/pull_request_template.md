<!-- This pull request is public. Report vulnerabilities through https://github.com/nz404/firewall404/security/policy instead. -->
<!-- Redact passwords, private keys, tokens, cookies, recovery codes and public IP addresses. Never attach databases, backups or environment files. -->

## Summary

<!-- Describe the problem, the change and any related public issue. -->

## Compatibility and recovery

<!-- Describe breaking changes, migration steps, defaults and how to roll back safely. -->

## Verification

<!-- List commands, results and the tested distribution, architecture and firewall backend. State what remains untested. -->

## Checklist

Mark items that do not apply with a short explanation.

- [ ] I added or updated tests for the changed behavior and relevant failure cases.
- [ ] I ran `go test ./...` and `go vet ./...` or documented why I could not.
- [ ] For network changes, I tested real traffic, SSH and panel access, confirmation and automatic rollback in an isolated environment.
- [ ] I checked privilege boundaries, input validation and preservation of existing data and third-party rules.
- [ ] I updated the relevant README, guides and upgrade instructions.
- [ ] I recorded user-visible changes under Unreleased in `CHANGELOG.md`.
- [ ] I checked the diff, logs and attachments for sensitive data.
