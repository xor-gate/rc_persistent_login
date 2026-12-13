# Persistent Login (Roundcube)
Provides a "Keep me logged in" aka "Remember Me" functionality for [Roundcube][roundcube].

![Login with Larry Skin](docs/login_elastic.png)

> [!TIP]
> This project is a hard-fork of the stable and unmaintained github.com/mfreiholz/persistent_login
> it has the database requirement stripped. And the security mechanism is improved to use JWT
> (JSON Web Tokens) mechanism.

## Download

You can download the plugin from the latest [release tags][github-release] on GitHub.

## Installation

- Extract the downloaded archive into Roundcube’s plugin directory
  `<roundcube>/plugins/` and rename it to `persistent_login`.

- Open the Roundcube's main configuration file `<roundcube>/config/main.inc.php`
  and add the plugin’s name to the active plugins array, e.g.:

```php
$config['plugins'] = array('persistent_login');
```

Thats it. No database is required.

## How it works

When the user ticks "Keep me logged in", the plugin stores an encrypted and
authenticated JSON Web Token (JWE compact serialization, `alg: dir`,
`enc: A256GCM`) in a cookie. The token contains the username, the IMAP host and
the password (still additionally encrypted with Roundcube's `des_key`), and
standard `iss`, `aud`, `iat`, `nbf`, `exp` and `jti` claims. On the next visit
the token is decrypted, validated and used to log the user in again.

> [!WARNING]
> Upgrading from the upstream plugin or from a version without JWT invalidates
> all existing persistent login cookies. Users have to log in once again.

## Configuration (Optional)

Copy `config.inc.php.dist` to `config.inc.php` to change the defaults.

### Secret

The token encryption key is derived (HKDF-SHA256) from `ifpl_secret`. When it is
empty, Roundcube's `des_key` is used instead. The plugin disables itself if no
secret of at least 24 bytes is available, or if `des_key` still has Roundcube's
default value. A dedicated random secret of 32 bytes or more is recommended:

```sh
openssl rand -base64 32
```

```php
$config['ifpl_secret'] = '<output of the command above>';
```

Changing the secret (or `des_key` when used as fallback) invalidates all
persistent login cookies. This is the only way to revoke issued tokens.

## Development

```sh
composer install
vendor/bin/phpunit
```

## Security

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the security review.

# TODO and Considerations

- Web application firewall (WAF)
- Session refreshing using a refresh token, expire after N time in minutes (e.g 1440 for one day)
- Audit logging to plain textfile
- Locking JWT to current IP address (need to keep in mind HTTP proxied X-Forwarded-For IP)
- Roaming (5G) IP rotation refreshing of JWT using a refresh token
 - `ip_old`, `ip_new`: supporting IP rotation between networking switching (e.g WiFi or Ethernet from Cellular 5G)
 - `user_agent_sha256`: crypto hash of the whole 100-250+ bytes of user agent to save cookie data size
 - `session_id`: extra strong server side check if this is a valid session (optional)
 - `refresh_token`: token to refresh the session

[roundcube]: http://roundcube.net/
[github-release]: https://github.com/xor-gate/rc_persistent_login/releases