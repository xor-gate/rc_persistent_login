# Roundcube Webmail Secure Persistent Login Plugin (`xor-gate/rc_persistent_login`)

This PHP software provides a secure, simple and database-less "Keep me logged in" aka "Remember Me" functionality for
[Roundcube Webmail][roundcube].

> [!TIP]
> This project is a hard-fork of the unmaintained [github.com/mfreiholz/persistent_login](https://github.com/mfreiholz/persistent_login)
> it has the database requirement stripped. And the security mechanism is improved to use JWT
> (JSON Web Tokens) mechanism and adds support for IP-based client roaming between networks.
>
> Serious security problems are present in mfreiholz/persistent login. And are documented and
> fixed, see [SECURITY_AUTDIT.md](./SECURITY_AUDIT.md)
> 
> The plugin is mostly dependency free, for requirements in the PHP [`composer.json`](./composer.json) file. This makes future security problems easier to audit, and supply chain
> attacks are less likely.

![Login with Larry Skin](docs/login_elastic.png)

## Features

- Database-less, because all state is stored securely in an encrypted browser cookie for the HTTP client
- Secure client IP-based roaming support (previous and current IP is remembered)
- Anonymous client ID using UUIDv7 algorithm
- Secured cookie using JSON Web Token (JWT) using AES256-GCM encryption
- Audit event logging to a local JSON Lines file and/or a JSON webhook
- Persistent login session is locked/secured on the following:
  - Server-side encryption of the session information using a single secret (contains the needed IMAP username & password)
  - Current IP-address & previous IP-address is used to refresh the JWT cookie when switching networks (e.g. WiFi -> Cellular)
  - HTTP user agent hashed with SHA256 (also saves a few hundred bytes in the cookie)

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

Plugin configuration options:

The plugin no longer restricts its availability by client network. Configure
any required network access restrictions in trusted infrastructure.

| Option                     | Default       | Description                                                     |
|----------------------------|---------------|-----------------------------------------------------------------|
| `plogin_secret`            | (required)    | Random server-side encryption secret, at least 32 bytes         |
| `plogin_refresh_time_min`  | `1440` (24h)  | Minimum token age in minutes before a keep-alive/refresh reissues it (never extends expiry); must be less than `plogin_expire_time_min`, otherwise both fall back to defaults |
| `plogin_expire_time_min`   | `43200` (30d) | Absolute lifetime in minutes from UUIDv7 client ID creation (JWT `exp` and cookie expiry); no sliding expiry and no idle timeout |
| `plogin_audit_log`         | `''`          | Optional local JSON Lines path and/or HTTPS webhook URL (HTTP allowed only in debug) |
| `plogin_debug_enable`      | `false`       | Enable debug preferences and audit events; overrides refresh to 1 minute (expire time is unchanged) |

`plogin_secret` must be configured: otherwise the plugin is disabled and an
error is written to PHP's error log. See [Secret and revoke issued tokens](./docs/design-details.md#secret-and-revoke-issued-tokens)
for setup and migration from the former `des_key` fallback.

## Upgrading from `github.com/mfreiholz/persistent_login`

Version 6 and onward is a total (AI assisted) rewrite and breaking release:

1. **Plugin rename:** the plugin is now `rc_persistent_login`. Remove
   `plugins/persistent_login`, install as described above and replace
   `persistent_login` with `rc_persistent_login` in `$config['plugins']`.
2. **Config prefix `ifpl_` → `plogin_`
3. **Logins:** existing persistent login cookies are invalid, so users must log in once again.

## Security

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the (AI assisted) security review.

## Docs & standards

- [`rc_persistent_login` - TODO & consideration](./docs/todo-and-considerations.md)
- [`rc_persistent_login` - Design details](./docs/design-details.md)
- UUID version 7 (RFC 9562)
- JWT
  - <https://auth0.com/resources/ebooks/jwt-handbook>
- IP addresses (roaming)
- OWASP
- Browser user agent
- SHA256

# License

This project is licensed under the GNU General Public License, version 3 or
later (`GPL-3.0-or-later`). See [LICENSE.md](LICENSE.md).

[roundcube]: http://roundcube.net/
[github-release]: https://github.com/xor-gate/rc_persistent_login/releases