# Web panel

The web service runs as firewall404 and embeds the UI. Rebuild the binary when changing assets.

## Appearance

The first visit uses English and follows the device's color scheme. The sign-in page remembers the last language and theme saved in this browser. After sign-in, the account preference takes precedence.

Under **Settings > My account > Appearance**, select **Auto (follow system)**, **Light** or **Dark** and select **Save appearance**. Automatic mode responds to system changes immediately, without reloading the page or sending the device's color scheme to the server. Each device uses its own color scheme. New accounts default to automatic mode. Existing light and dark selections survive upgrades.

## Authentication

Passwords require 8 or more characters and at most 72 UTF-8 bytes. Password hashing uses bcrypt. Failed login, password verification and factor attempts are rate limited by user and IP. The default limit is five attempts in 15 minutes. The admin can adjust session duration, attempts and audit retention under **Settings → Policy**.

Sensitive operations check a server-side verification deadline for the current session. User administration, password changes, session revocation, 2FA, recovery codes, policy, backend, firewall, network changes, allowlist updates and restore require verification. The window lasts at most 10 minutes and cannot outlive the session. Another login requires its own verification. Confirmation dialogs can still appear during the window. Session expiry or revocation invalidates the grant.

In **Settings → Security** generate the QR code, enroll it in a TOTP app and verify a fresh code. Store the eight recovery codes offline. Each works once. Generating replacements invalidates previous codes. Password reset preserves 2FA. Ensure the server clock is synchronized.

## Access

See [deployment](deploy.md) for TLS, SSH tunnels, trusted proxy and allowlist configuration. Every HTTP request including static files is checked against daemon policy. Only the configured proxy can supply the client IP. An invalid or missing final forwarded address is rejected. A direct client cannot override its TCP address.

Review the [VM checks](vm.md) before publishing a new version.
