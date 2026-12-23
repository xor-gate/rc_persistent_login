# Information for `github.com/xor-gate/rc_persistent_login` PHP Roundcube plugin for AI Agents

This project contains a Roundcube webmail PHP plugin to support persistent login functionality.
It is written in the PHP programming language. It stores an encrypted
JSON Web Token (JWT) in a cookie to sign the user in again automatically,
with only a single secret in the configuration file. It is stateless by
default; the optional stateful mode (`plogin_stateful_enable`) stores
per-client state in Roundcube's database to prevent refresh-token replay.

`rc_persistent_login.php` only connects Roundcube hooks; logic lives in
standalone, unit-tested classes in `lib/` (config, cookie, IMAP endpoint,
session and stateful session, session stores, manager, preferences, audit).

The project is a git fork of github.com/mfreiholz/persistent_login@v5.2.0 (renamed to the `rc_persistent_login` plugin, config prefix `plogin_`) but database
access has been removed and the original cookie mechanism has been replaced by an encrypted JWT.

The JWT expires at an absolute time: the UUIDv7 `client_id` creation time plus
`plogin_expire_time_min`. Refreshes (after `plogin_refresh_time_min`) and roaming never extend it.

Roaming (switching IP address and network, e.g. 5G, WiFi, Ethernet) is supported through the following JWT claims:
- `roam_ipcurrent`: Internet Protocol (IP) current session address (loaded via `REMOTE_ADDR`)
- `roam_ipprevious`: Internet Protocol (IP) previous session address
- `roam_rtok`: Roaming session refresh token (32 bytes of cryptographically random data encoded as a hex string)

In stateless mode there is no server-side state for roaming, which allows replay attacks. The roaming refresh
token is only rotated when the IP address changes.

The JWT-based HTTP session cookie is encrypted (JWE `dir` with `A256GCM`) to prevent token information disclosure.

# Development

See `Makefile` for the available development and continuous integration targets to run the unit-tests, and code coverage. Run `make check` to verify changes.

# Testing

Tests are written using PHPUnit framework and can be executed with `make test`.

# Security auditing ruleset

For security auditing follow at least the rules from the following websites:
- <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html>
- <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>