# Information for `github.com/xor-gate/rc_persistent_login` PHP Roundcube plugin for AI Agents

This project contains a Roundcube webmail PHP plugin to support persistent login functionality.
It is written in the PHP programming language. It uses an encrypted 
Json Web Tokens (JWT) security protocol as a cookie for refreshing automatically the session.
Without the use of a database. Only with a single secret in the configuration file.

The project is a git fork of github.com/mfreiholz/persistent_login@v5.2.0 (renamed to the `rc_persistent_login` plugin, config prefix `plogin_`) but database
access has been removed and JWT mechanism has been replaced by the original implementation.

Optionally the JWT can contain the current IP address for extra enhanced security. This will
not work when roaming using cellular networking.

Roaming (switching from IP and network, e.g 5G, WiFi, Ethernet) is supported through adding the following JWT claims:
- `roam_ipcurrent`: Internet Protocol (IP) current session address (loaded via `REMOTE_ADDR`)
- `roam_ipprevious`: Internet Protocol (IP) previous session address
- `roam_ua_hash`: Browser User Agent SHA256 hash
- `roam_rtok`: Roaming session refresh token (32byte crypto random data encoded as hex string)

No-server state of roaming session refreshing: This allows replay attacks. The session is only
refreshed when the IP address rotates.

The JWT based HTTP session cookie is encrypted (using JWT algorithm ID `A256GCM`) to prevent token information disclosure (see TODO).

# Development 

See `Makefile` for the available development and continuous integration targets to run the unit-tests, code coverage.

# Testing

Tests are written using PHPUnit framework and can be executed with `make test`.

# Security auditing ruleset

For security auditing follow at least the rules from the following websites:
- <https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html>
- <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>