# Roundcube Webmail Secure Persistent Login Plugin (`xor-gate/rc_persistent_login`)

This PHP software provides a secure, simple and database-less "Keep me logged in" aka "Remember Me" functionality for
[Roundcube Webmail][roundcube].

> [!TIP]
> This project is a hard fork of the unmaintained [github.com/mfreiholz/persistent_login](https://github.com/mfreiholz/persistent_login).
> The database requirement is removed, the security mechanism is replaced with encrypted
> JSON Web Tokens (JWT), and IP-based client roaming between networks is supported.
>
> Serious security problems in `mfreiholz/persistent_login` are documented and fixed;
> see [SECURITY_AUDIT.md](./SECURITY_AUDIT.md).
>
> The plugin is mostly dependency-free; see the requirements in [`composer.json`](./composer.json).
> This makes it easier to audit for security problems and makes supply-chain attacks less likely.

![Login with the Elastic skin](docs/login_elastic.png)

## Features

- Database-less by default: all state is stored in an encrypted browser cookie
- Optional stateful mode (`plogin_stateful_enable`) for refresh-token replay protection, server-side logout and "Sign out all devices" (the button requires debug mode too)
- Absolute expiry (default 30 days) that refreshes and roaming never extend
- Secure client IP-based roaming support (previous and current IP are remembered)
- Pseudonymous client ID using UUIDv7
- Cookie is an encrypted JSON Web Token (JWE, `A256GCM`)
- Audit event logging to a local JSON Lines file and/or a JSON webhook
- The persistent login session is secured by:
  - Server-side encryption of the session information, including the IMAP username and password, using a single secret
  - Current and previous IP addresses, used to rotate the roaming refresh token when switching networks (e.g. WiFi → cellular)
  - In optional stateful mode, refresh-token replay protection and user-agent pinning with support for web-browser version updates

## Installation

### Composer (recommended)

From the Roundcube root directory:

```sh
composer require xor-gate/rc_persistent_login
```

[`roundcube/plugin-installer`](https://packagist.org/packages/roundcube/plugin-installer)
installs the package into `<roundcube>/plugins/rc_persistent_login/`.

### Manual

Download `rc_persistent_login-vX.Y.Z.zip` from the [GitHub releases][github-release]
and extract it into `<roundcube>/plugins/`. The archive already contains the
`rc_persistent_login/` directory.

### Enable the plugin

Add the plugin to the active plugins array in `<roundcube>/config/config.inc.php`:

```php
$config['plugins'] = array('rc_persistent_login');
```

Persistent login requires HTTPS. Enable Roundcube's `force_https` to redirect
HTTP requests, and configure Roundcube to recognize HTTPS if it terminates at
a trusted reverse proxy.

### Configuration

The plugin no longer restricts its availability by client network. Configure
any required network access restrictions in trusted infrastructure.

| Option                     | Default       | Description                                                     |
|----------------------------|---------------|-----------------------------------------------------------------|
| `plogin_secret`            | (required)    | Random server-side encryption secret, at least 32 bytes         |
| `plogin_refresh_time_min`  | `1440` (24h)  | Minimum token age in minutes before a keep-alive/refresh reissues it (never extends expiry); must be less than `plogin_expire_time_min`, otherwise both fall back to defaults |
| `plogin_expire_time_min`   | `43200` (30d) | Absolute lifetime in minutes from UUIDv7 client ID creation (JWT `exp` and cookie expiry); no sliding expiry and no idle timeout |
| `plogin_cookie_name`       | `'plogin'`    | Cookie name; the `__Host-` prefix is always added |
| `plogin_audit_log`         | `''`          | Optional local JSON Lines path and/or HTTPS webhook URL (HTTP allowed only in debug) |
| `plogin_stateful_enable`   | `false`       | Opt-in replay protection; stores per-client state in Roundcube's database (see [stateless and stateful mode](./docs/design-details.md#stateless-and-stateful-mode)) |
| `plogin_debug_enable`      | `false`       | Enable debug preferences and audit events; overrides refresh to 1 minute (expire time is unchanged) |

`plogin_secret` must be configured: otherwise the plugin is disabled and an
error is written to PHP's error log. See [Secret and revoke issued tokens](./docs/design-details.md#secret-and-revoke-issued-tokens)

## Upgrading from `github.com/mfreiholz/persistent_login`

Version 6 and later is a complete (AI-assisted) rewrite and a breaking release:

1. **Plugin rename:** the plugin is now `rc_persistent_login`. Remove
   `plugins/persistent_login`, install as described above and replace
   `persistent_login` with `rc_persistent_login` in `$config['plugins']`.
2. **Config prefix `ifpl_` → `plogin_`.** See the [key mapping](./docs/design-details.md#upgrading-from-githubcommfreiholzpersistent_login-v5x-and-older).
3. **Logins:** existing persistent login cookies are invalid, so users must log in once again.

## Security

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the (AI-assisted) security review.

## Docs & standards

- [Design details](./docs/design-details.md)
- [TODO and considerations](./docs/todo-and-considerations.md)
- [RFC 9562: UUID version 7](https://www.rfc-editor.org/rfc/rfc9562#name-uuid-version-7)
- [RFC 7519: JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519) and [RFC 7516: JSON Web Encryption](https://www.rfc-editor.org/rfc/rfc7516)
- [The JWT Handbook](https://auth0.com/resources/ebooks/jwt-handbook)
- [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## License

This project is licensed under the GNU General Public License, version 3 or
later (`GPL-3.0-or-later`). See [LICENSE.md](LICENSE.md).

[roundcube]: https://roundcube.net/
[github-release]: https://github.com/xor-gate/rc_persistent_login/releases