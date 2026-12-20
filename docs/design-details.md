# Roundcube Webmail Secure Persistent Login Plugin (`xor-gate/rc_persistent_login`)

Provides a secure and database-less "Keep me logged in" aka "Remember Me" functionality for
selfhost [Roundcube Webmail][roundcube] instances.

![Login with Larry Skin](docs/login_elastic.png)

> [!TIP]
> This project is a hard-fork of the unmaintained [github.com/mfreiholz/persistent_login](https://github.com/mfreiholz/persistent_login)
> it has the database requirement stripped. And the security mechanism is improved to use JWT
> (JSON Web Tokens) mechanism.
>
> See requirements in the PHP [`composer.json`](composer.json) file.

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

## How it works

When the user ticks "Keep me logged in", the plugin stores an encrypted and
authenticated JSON Web Token (JWE compact serialization, `alg: dir`,
`enc: A256GCM`) in a cookie. The token contains the username, the IMAP host and
the password (still additionally encrypted with Roundcube's `des_key`), and
standard `iss`, `aud`, `iat`, `nbf`, `exp` and `jti` claims. On the next visit
the token is decrypted, validated and used to log the user in again.

### Session timeout and sliding expiry

Roundcube's `session_lifetime` controls its own web session, independently of
the persistent cookie. If Roundcube rejects a stale web session during a normal
GET, the plugin redirects to sign-in and tries the remembered cookie. Background
requests use Roundcube's normal session-expired handling.

`plogin_expire_time_min` sets both the browser cookie's expiry and the
encrypted token's `exp` claim at issuance (three days by default). A successful
remembered sign-in issues a replacement and starts a fresh lifetime. An
authenticated keep-alive or mailbox refresh can also renew the cookie once the
token is 24 hours old or halfway through its lifetime, whichever comes first.
Sliding renewal requires an unexpired token for the same account and IMAP
endpoint. It happens only when an eligible request reaches Roundcube before
expiry; the plugin does not schedule requests or create a cookie for users who
did not opt in. Roundcube's `refresh_interval` is the browser's mailbox
refresh interval in seconds, not the plugin's lifetime or renewal threshold.
When `plogin_debug_enable` is `true`, renewal eligibility starts after one
minute or half the token's lifetime, whichever comes first. Debug mode does
not shorten the lifetime or change how often the browser sends requests.

`plogin_max_lifetime_days` sets an absolute maximum age (30 days by default),
independent of the sliding expiry. The UUIDv7 `client_id` is created when the
persistent login is first issued; its embedded creation timestamp is the
authentication-time baseline. Remembered sign-ins, scheduled renewals, and IP
changes preserve that ID. A new token's expiry is capped at the earlier of its
sliding expiry and the absolute deadline, and every token use checks the
absolute deadline. The absolute limit is strict and does not use JWT's 60-second
clock-skew leeway.

Tokens without a valid UUIDv7 `client_id`, including older tokens that lack
one, cannot establish a trustworthy baseline and are rejected. The user must
sign in manually and opt in again to issue a new persistent login. Once the
absolute deadline is reached, remembered sign-in clears the cookie; background
requests do not renew it.

**At expiry, the browser normally discards the cookie and stops sending it.**
Roundcube's current web session is unaffected. If that session later expires
too, the user must sign in manually and select "Keep me logged in" again to
get a new persistent cookie. The plugin cannot renew a missing cookie or log
its browser-side expiry, because no token arrives.

If a client still sends the cookie, the plugin checks the token on the server.
Background renewal never extends it at or after `exp`. Remembered sign-in
allows up to 60 seconds of clock skew when validating the token; once the
token fails that expiry check during sign-in, the plugin clears the cookie
and lets Roundcube handle normal sign-in.

For example, a two-minute cookie is eligible for sliding renewal from 60
seconds after issuance until just before 120 seconds. A tab that is closed
or suspended, or a refresh interval that misses that window, can leave the
cookie to expire even if the Roundcube session is still active.

### Roaming between networks

Remembered logins support switching networks by default. If the User-Agent is
unchanged, a successful remembered login from a different IP moves the old IP
into the previous-IP field and generates a new roaming refresh token. On the
same IP, the roaming fields stay unchanged while the cookie expiry is renewed.
A changed or missing User-Agent, or a missing or invalid IP, requires a normal
login. This does not change how Roundcube handles already-active sessions.

Roaming reads `REMOTE_ADDR` and ignores raw forwarding headers. Behind a
reverse proxy, configure trusted infrastructure to set `REMOTE_ADDR` to the
client address if you want roaming to detect client network changes.

The refresh token is part of the encrypted cookie, not a second credential.
The User-Agent can be copied, and neither an IP change nor the previous IP
proves browser identity. With no server-side state, rotating the cookie does
not invalidate an older copy that is still valid.

## Configuration

Copy `config.inc.php.dist` to `config.inc.php` in the plugin directory, or set
the keys in Roundcube's main `config/config.inc.php`.

| Key | Default | Unit | Description |
|-----|---------|------|-------------|
| `session_lifetime` | 10 | minutes | Roundcube's own web session lifetime. It does not need to match `plogin_expire_time_min`. |
| `plogin_expire_time_min` | `4320` (3 days) | minutes | Sliding lifetime of the persistent login cookie and token, separate from Roundcube's `session_lifetime`. Must be a positive integer; invalid values fall back to the default and an error is logged. |
| `plogin_max_lifetime_days` | `30` | days | Absolute maximum age from the UUIDv7 `client_id` timestamp. Must be between 1 and 36500; invalid values fall back to the default and an error is logged. |
| `plogin_cookie_name` | `'plogin'` | | Optional. The plugin always adds the `__Host-` prefix, so the browser cookie is `__Host-<name>` (`__Host-plogin` by default); a configured `__Host-` prefix is stripped first. The name must be nonempty, use only letters, digits, dots, underscores or hyphens and not start with `__`. Invalid names log a warning and fall back to the default. |
| `plogin_secret` | `''` | | Required secret the token encryption key is derived from; at least 32 bytes. See [Secret](#secret-and-revoke-issued-tokens). |
| `plogin_audit_log` | `''` | | Optional local JSON Lines file path and/or HTTPS webhook URL (string or list array; HTTP is allowed only in debug mode). See [Audit log](#audit-log). |
| `plogin_debug_enable` | `false` | | Set to `true` to enable the Persistent Login preferences section, cap the renewal threshold at one minute, and include `ev_session_used` and `ev_session_renewed` when an audit destination is configured. |

The persistent login cookie is always `Secure` and `HttpOnly`,
with `Path=/`, no `Domain`, and Roundcube's session `SameSite` policy. This also
applies when Roundcube is installed under a subpath. On upgrade, old cookie
names such as `_pt` are ignored; users must sign in and opt in again.

### Secret and revoke issued tokens

The token encryption key is derived (HKDF-SHA256) from the required
`plogin_secret`. It must be a string of at least 32 bytes. If it is missing or
invalid, the plugin disables itself and reports the error to PHP's error log;
it never falls back to Roundcube's `des_key`. Generate a dedicated random secret:

```sh
openssl rand -base64 64
```

```php
$config['plogin_secret'] = '<output of the command above>';
```

> [!WARNING]
> Changing the secret invalidates all
> persistent login browser cookies. This is the only way to revoke issued tokens because the plugin is server-side stateless (no database session information is stored).

Installations previously using the `des_key` fallback must now configure
`plogin_secret`. A newly generated secret invalidates their existing persistent
cookies. To retain those cookies during migration, explicitly set
`plogin_secret` to the previous `des_key` if it is at least 32 bytes; a
separate random secret is recommended when token invalidation is acceptable.

### Audit log

Set `$config['plogin_audit_log']` to a string or a list array of strings to
enable auditing, or leave it empty (`''` or `array()`) to disable it. Each
destination is automatically treated as either a local JSON Lines file or a
webhook URL:

- **Local file:** an absolute path on a local filesystem (for example
  `'/var/log/roundcube/persistent-login.jsonl'`). Use a trusted,
  access-restricted directory outside the web root that PHP-FPM can write to.
- **Webhook URL:** an HTTPS URL (or HTTP only when `plogin_debug_enable` is
  the boolean `true`). Each event is sent synchronously as a separate HTTP POST
  with a JSON body containing the same fields as a local record and
  `Content-Type: application/json`. Any 2xx response indicates success. Delivery
  uses a three-second stream timeout, does not follow redirects or retry, and
  verifies TLS certificates and hostnames. URL credentials and fragments are
  not supported. Use a trusted endpoint because events contain usernames and
  client identifiers; debug HTTP sends them unencrypted.

A local file and a webhook (or multiple destinations) can be enabled
independently or together:

```php
$config['plogin_audit_log'] = array(
    '/var/log/roundcube/persistent-login.jsonl',
    'https://audit.example.org/events',
);
```

The log records usernames; never put passwords, cookies, or tokens in audit
context. Audit write or delivery failures are reported to PHP's error log
without changing login behavior or blocking other configured destinations.

| Event ID | Recorded when |
|----------|---------------|
| `ev_session_created` | An opt-in login schedules a new persistent cookie without using a valid remembered session, including after an expired token is rejected, or a roaming cookie replacement is scheduled. The top-level `expires_at` field gives the cookie and token expiry in Unix seconds, not the Roundcube web session expiry. |
| `ev_session_renewed` | With debug enabled, an authenticated keep-alive or refresh successfully schedules a persistent cookie with a new expiry. The `ip_changed` context field indicates whether roaming claims rotated; in that case, `ev_session_created` also records the replacement. |
| `ev_session_used` | With debug enabled, remembered credentials lead to a successful sign-in, or a full mailbox page load (including a browser reload) validates a persistent token for the signed-in user. |
| `ev_session_expired` | An authenticated, correctly scoped token fails its expiration check. |
| `ev_session_rejected` | A remembered token is rejected for sign-in: alongside `ev_session_expired` when expired, with context `imap host not allowed` if its IMAP host does not match configured `imap_host`, or with context `imap credentials rejected` when IMAP authentication fails. |
| `ev_session_error` | A persistent login operation fails and the username is known. |
| `ev_session_destroy` | Explicit logout schedules removal of an existing persistent cookie. This does not revoke copies of the token. |

Events without a trustworthy username are skipped. Each JSON line contains
`event_id`, `username`, and `timestamp` (integer Unix seconds), plus an
optional `context` string or object. Older records remain readable without
migration.

Events associated with a verified remembered browser can also contain
`client_id`, a lowercase [UUIDv7](https://www.rfc-editor.org/rfc/rfc9562#name-uuid-version-7)
(e.g. `017f22e2-79b0-7cc3-98c4-dc0c0c07398f`). It is generated with 74 random
bits when the persistent cookie is first issued and stored in the encrypted
token. The log contains neither the raw IP nor the User-Agent. This field
does not require debug mode; the existing rules for which events are logged
still apply. Older log records with a 32-character hex `client_id` remain
readable.

The ID stays the same through remembered sign-ins, renewals, and IP changes.
Separate browser sessions get different IDs, even with the same username and
User-Agent. Logging out, clearing the cookie, or letting it expire means the
next opt-in gets a new ID. An older valid copy of the cookie still carries the
same ID and cannot extend the absolute lifetime. Tokens without a valid UUIDv7
`client_id` (including tokens issued by earlier versions) are rejected and
require manual sign-in and opt-in; events without a verified identifier simply
omit the field. This is a pseudonymous cookie identifier, not a physical device
ID or anonymous data. The UUIDv7 timestamp reveals when the ID was created, to
the millisecond, and is used as the absolute-lifetime baseline.

When `plogin_debug_enable` is the boolean `true`, find your current browser's
ID under **Settings → Preferences →
Persistent Login**. This read-only section shows the same `client_id` as the
audit log, and **Client created** shows when it was created (from the UUIDv7
timestamp, with day and month names in the user's Roundcube language via
PHP's `intl` extension; English when `intl` is unavailable), even when audit
logging is off. The section is unavailable and does not decrypt the cookie
when debug mode is off. It requires a valid, unexpired remembered
cookie for the signed-in account and IMAP server. If there is no usable ID, the
section says it is unavailable. Viewing the section
does not renew the cookie or write an audit event.

When a validated token is used from a different IP address, an additional
`ev_session_used` event has the context `ip address changed` (with debug
enabled). The plugin replaces the old cookie with one containing updated
roaming claims. During mailbox checks the replacement retains the original
token's credentials and expiry.

Remembered sign-ins still renew the cookie. Debug checks on active mailbox
page loads replace the cookie only when its IP has changed; they do not change
the Roundcube session. Background requests such as keep-alives are not checked.
Replacing the cookie does not revoke copies of the old token.

If `ev_session_used` is missing, verify that `plogin_debug_enable` is the PHP
boolean `true`, not the string `'true'`. Reload the main mailbox page over
HTTPS with a valid persistent cookie for the signed-in user. Check the PHP
error log if an audit destination is configured but no record is delivered.

If the browser discards an expired cookie, there is no rejection to audit.
If the browser still sends it and it fails the expiry check during remembered
sign-in, the plugin clears it and records `ev_session_expired` and
`ev_session_rejected` when auditing is configured. A background renewal
attempt does not produce those sign-in events.

The logger can also be used without Roundcube. Pass an optional second
argument to `log_fetch_last_entries()`, such as `'alice@example.org'`, to
fetch the newest entries for that exact, case-sensitive username. The limit
counts matching entries, not all entries scanned.

```php
require_once 'lib/persistent_login_audit_logger.php';

$logger = new persistent_login_audit_logger('/var/log/roundcube/persistent-login.jsonl');
$logger->log(new persistent_login_audit_log_entry(
    persistent_login_audit_log_event_id::ev_session_created, 'alice@example.org', time()
));

foreach ($logger->log_fetch_last_entries(10) as $entry) {
    echo $entry->format_datetime(), ' (', $entry->format_relative_time(), ')', PHP_EOL;
}
```

Reads return up to the requested number of typed entries, newest first, or
an empty array for zero or a missing or empty file. Negative limits,
invalid selected records, and I/O failures throw exceptions. The display
helpers leave the stored timestamp unchanged: `format_datetime()` defaults
to UTC and accepts a `DateTimeZone`; `format_relative_time()` uses elapsed
24-hour days and accepts an optional Unix reference time.

File locking is advisory and requires all readers and writers to cooperate.
It is not a crash-durability or tamper-resistance guarantee. No rotation
or retention is built in.

## Upgrading from `github.com/mfreiholz/persistent_login` (v5.x and older)

Version 6 is a breaking release:

1. **Plugin rename:** the plugin is now `rc_persistent_login`. Remove
   `plugins/persistent_login`, install as described above and replace
   `persistent_login` with `rc_persistent_login` in `$config['plugins']`.
2. **Config prefix `ifpl_` → `plogin_`.** Old keys are silently ignored:

   | Old key | New key |
   |---------|---------|
   | `ifpl_login_expire` (seconds) | `plogin_expire_time_min` (**minutes**, divide the old value by 60) |
   | `ifpl_cookie_name` | `plogin_cookie_name` (the `__Host-` prefix is always added, e.g. `_pt` becomes `__Host-_pt`) |
   | (new) | `plogin_secret`, required and at least 32 bytes |
   | `ifpl_use_auth_tokens`, `db_table_auth_tokens` | removed (no database) |

   The `auth_tokens` database table is no longer used and can be dropped.
3. **Logins:** existing persistent login cookies are invalid, so users must log in once again.
4. **Custom skins/CSS:** the login form field `_ifpl` is now `_plogin`. The
   localization labels are now `plogin_rememberme` and `plogin_rememberme_hint`,
   and the CSS ids/classes are now `plogin-hint` and `plogin-container`.

## Development

Requires PHP 8.4+, Composer and GNU make.

```sh
make install   # install PHPUnit without installing Roundcube
make check     # composer validate, php -l, phpunit
make help      # list all targets
```

CI (`.github/workflows/ci.yml`) runs `make check` on PHP 8.4 and 8.5.
`make audit` checks the standalone PHPUnit dependencies. Audit the runtime
dependencies separately from the host Roundcube installation.

Run `make coverage` with Xdebug enabled in your CLI PHP installation. The
target runs the existing PHPUnit suite, including stubbed Roundcube hooks; it
does not start Docker, Roundcube, or IMAP services. It prints a coverage
summary and writes `coverage/summary.txt`, `coverage/html/index.html`, and
`coverage/clover.xml`.

If your CLI PHP does not load Xdebug, run `make coverage-local`. It builds
and caches a pinned Xdebug module under `.phpunit.cache/xdebug/` without
changing `php.ini` or installing anything globally. The first run needs
network access, `curl`, `shasum`, a C compiler, Autoconf, and `phpize` and
`php-config` matching your selected PHP. Later runs reuse the module.
`make clean` clears the cache.

In GitHub Actions, the coverage job shows the result in the run summary and
attaches the HTML and Clover reports as the `phpunit-coverage` artifact.
There is no minimum coverage threshold.

For pull requests from a branch in this repository, CI also updates one
coverage comment with line coverage for the tested merge commit, the change
from the exact base commit in percentage points, and a link to the reports.
If the base commit has no `make coverage` target or otherwise cannot be
measured, the comment shows current coverage and marks the comparison
unavailable. Forked pull requests still get the workflow summary and
artifacts, but no coverage comment.


## Releasing

Packagist does not take uploads: it reads `composer.json` from the GitHub
repository and creates a version for every git tag `vX.Y.Z[-rc.N]`.

### One-time Packagist setup

1. Log in to <https://packagist.org> with your GitHub account.
2. Click **Submit** and enter `https://github.com/xor-gate/rc_persistent_login`.
3. Confirm that the package page doesn't report the auto-update hook as missing.
   With the Packagist GitHub app integration this happens automatically. Otherwise,
   add a GitHub webhook (repository **Settings → Webhooks**):
   - Payload URL: `https://packagist.org/api/github?username=<packagist-user>`
   - Content type: `application/json`
   - Secret: your Packagist API token (from your Packagist profile)

### Making a release

Prerequisites: the [GitHub CLI](https://cli.github.com/) is logged in (`gh auth login`),
and you are on a clean `master` that is in sync with `origin`.

```sh
make release VERSION=6.0.0-rc.1
```

This checks the version format, branch, working tree and remote, and that the tag
doesn't already exist. It then:

1. Runs `make check`.
2. Creates and pushes the annotated tag `v6.0.0-rc.1`.
3. Builds `dist/rc_persistent_login-v6.0.0-rc.1.zip` with `git archive`. Files
   marked `export-ignore` in `.gitattributes` are excluded.
4. Creates a GitHub release with that zip and generated notes. `-alpha`, `-beta`
   and `-rc` versions are marked as prereleases.

Packagist picks up the tag through the webhook. If the webhook isn't set up,
trigger the update manually (keep the token out of shell history, e.g. in a password manager):

```sh
PACKAGIST_USERNAME=<user> PACKAGIST_API_TOKEN=<token> make packagist-update
```

## Security

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the security review.

## Docs

- <https://auth0.com/resources/ebooks/jwt-handbook>

# License

This project is licensed under the GNU General Public License, version 3 or
later (`GPL-3.0-or-later`). See [LICENSE.md](LICENSE.md).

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
- Audit log webgui with button when username == is_admin via `plogin_admin_userlist` where usename is full valid email address
- Audit log webhook (e.g to have another plugin to send email on rejected/expired)

[roundcube]: http://roundcube.net/
[github-release]: https://github.com/xor-gate/rc_persistent_login/releases