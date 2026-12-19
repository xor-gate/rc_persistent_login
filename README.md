# Roundcube Webmail Secure Persistent Login Plugin (`xor-gate/rc_persistent_login`)

Provides a secure and database-less "Keep me logged in" aka "Remember Me" functionality for
selfhost [Roundcube Webmail][roundcube] instances.

![Login with Larry Skin](docs/login_elastic.png)

> [!TIP]
> This project is a hard-fork of the unmaintained [github.com/mfreiholz/persistent_login](https://github.com/mfreiholz/persistent_login)
> it has the database requirement stripped. And the security mechanism is improved to use JWT
> (JSON Web Tokens) mechanism and adds support for IP-based roaming (WiFi,Ethernet,Cellular) seamsless switching.
>
> Serious security problems are present in mfreiholz/persistent login. And are documented and
> fixed, see [SECURITY_AUTDIT.md](./SECURITY_AUDIT.md)
> 
> The plugin is mostly dependency free, for requirements in the PHP [`composer.json`](./composer.json) file. This makes future security problems easier to audit, and supply chain
> attacks are less likely.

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
a trusted reverse proxy. No database is required.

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
- Browser user agent (hashing)
- SHA256

# License

This project is licensed under the GNU General Public License, version 3 or
later (`GPL-3.0-or-later`). See [LICENSE.md](LICENSE.md).

[roundcube]: http://roundcube.net/
[github-release]: https://github.com/xor-gate/rc_persistent_login/releases
