# Security audit: rc_persistent_login

Information of the preformed security audit:

| | |
|---|---|
| Scope | `rc_persistent_login.php` (formerly `persistent_login.php`), `rc_persistent_login.js`, `config.inc.php.dist`, `composer.json`, `sql/` (removed) |
| Baseline | Upstream `mfreiholz/persistent_login` v5.2.0 (commit `bde7b68`) |
| Audited against | [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html), [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) |
| Date | 2026-12-13 |

Status legend: **Fixed** = resolved by this change, **Open** = still present, **Accepted** = inherent to the design, documented.

This change removes the database mode and replaces the cookie format with an
encrypted JWT. Every other finding is reported only and intentionally left
unchanged.

## Summary

| ID | Severity | Title | Status |
|----|----------|-------|--------|
| PL-01 | High | Cookie protected by unauthenticated (malleable) CBC encryption | Fixed |
| PL-02 | High | Database "auth token" mode: predictable tokens, credentials stored in DB | Fixed (removed) |
| PL-03 | High | Password-equivalent credential stored client-side | Accepted |
| PL-04 | Medium | IP whitelist bypass via spoofed `X-Forwarded-For` | Open |
| PL-05 | Medium | No absolute lifetime: sliding expiry allows indefinite login | Open |
| PL-06 | Medium | No server-side revocation of individual tokens | Accepted |
| PL-07 | Medium | Stale cookie is not removed after a failed IMAP login | Open |
| PL-08 | Low | Cookie not bound to host (`__Host-` prefix), cookie tossing / login CSRF | Open |
| PL-09 | Low | IMAP `host` from cookie not checked against configured hosts | Open |
| PL-10 | Low | Cookie removal silently skipped when headers are already sent | Fixed |
| PL-11 | Low | Username written to error log | Fixed |
| PL-12 | Low | IP range check is IPv4-only and fails open for `0.0.0.0/x` on malformed input | Open |
| PL-13 | Info | Composer metadata: plain-HTTP repository, upstream package name | Fixed |
| PL-14 | Info | Client-side HTML built by string concatenation | Accepted |

---

## PL-01: Cookie protected by unauthenticated encryption (High, Fixed)

**Before:** the cookie was `rcmail::encrypt("<uid>|<user>|<enc-pass>|<host>|<exp>")`.
Roundcube's `encrypt()` uses `des_key` with a CBC cipher (`cipher_method`,
default `DES-EDE3-CBC`) and has **no integrity protection (MAC)**:

- The ciphertext is malleable. Flipping bits in the IV/previous block changes
  the plaintext predictably, for example the `host` or `exp` fields.
- Success and failure of decryption/parsing are observable (the cookie is
  cleared or a login is attempted), which gives a potential padding/format
  oracle.
- The ad-hoc pipe-delimited format has no versioning, issuer, or audience.

**Fix:** the cookie is now a JWE compact token (`lib/persistent_login_jwt.php`):

- `alg: dir`, `enc: A256GCM` (AEAD). The protected header is the AAD, so header,
  IV, ciphertext and tag are all integrity protected.
- Hard-coded algorithm allow-list. Every other `alg`/`enc` is rejected, as are
  unsigned JWS (`alg: none`), extra header members (`crit`, `zip`, ...) and a
  non-empty encrypted-key part (OWASP: "None hashing algorithm").
- The key is derived with HKDF-SHA256 (with a purpose-specific `info`) from
  `plogin_secret`, falling back to `des_key`. Secrets shorter than 24 bytes and
  Roundcube's well-known default `des_key` are refused, and the plugin disables
  itself.
- `kid` (key fingerprint) is checked in constant time.
- Strict BASE64URL decoding, 5-part structure, and a 4096-byte size limit.
- JSON must be an object with nesting depth ≤ 4.
- Claims are validated: `iss`, `aud`, `sub`, `jti` must be non-empty strings;
  `iat`, `nbf`, `exp` must be integers. Expiry, not-before and issued-in-the-future
  checks use a 60 s leeway, and `exp > iat` is required.
- Claims are encrypted, so username and host are no longer readable
  (OWASP: "Token information disclosure").

Existing cookies in the old format are rejected and cleared (users log in once).

## PL-02: Database "auth token" mode (High, Fixed/removed)

The optional `ifpl_use_auth_tokens` mode had these problems:

- Tokens were generated with `mt_rand()`, which is not a CSPRNG, so tokens are predictable.
- Tokens were stored in plaintext. A DB read gives immediate account takeover,
  and the user's password was stored next to them with reversible encryption.
- Every authentication triggered an unbounded `DELETE ... WHERE expires < now`.
- The "theft detection" deleted all tokens for the attacker-supplied `user_id`.
- `SELECT *` was used, and expiry was enforced only by a timestamp string in the
  DB's local timezone.

**Fix:** all `get_dbh()` paths, the `ifpl_use_auth_tokens`/`db_table_auth_tokens`
options and the `sql/` scripts were removed. A test stub makes
`rcmail::get_dbh()` throw, so any reintroduced DB access fails the test suite.

## PL-03: Password-equivalent credential stored client-side (High, Accepted)

The plugin has to log in to IMAP again without user interaction, so the
password must be recoverable. It is stored in the token (`pwd` claim) in
Roundcube's session encryption (with `des_key`) and additionally wrapped in
the JWE.

- Anyone holding the cookie (XSS is mitigated by `HttpOnly`; malware, a shared
  computer, or backups are not) has account access until `exp`.
- Anyone who also has the secret(s) can recover the plaintext password.
  If `plogin_secret` is unset, a single key (`des_key`) protects both layers.

**Recommendation:** set a dedicated `plogin_secret` (32+ random bytes), keep
`plogin_expire_time_min` short, enforce HTTPS (`force_https`), and keep the
"not on public computers" hint. Long term, IMAP auth via OAuth refresh tokens
or app passwords would avoid storing the primary password.

## PL-04: IP whitelist bypass via `X-Forwarded-For` (Medium, Open)

`remote_addr()` (rc_persistent_login.php:362) prefers the client-controlled
`X-Forwarded-For` header over `REMOTE_ADDR`. Any client can send
`X-Forwarded-For: 10.0.0.1` and satisfy `plogin_netmask_whitelist`. The header
can also be a comma-separated list, which the code doesn't handle.

**Recommendation:** use `rcube_utils::remote_addr()`, which honours Roundcube's
`proxy_whitelist`, or use `REMOTE_ADDR` only.

## PL-05: No absolute lifetime (Medium, Open)

`login_after()` (rc_persistent_login.php:170) issues a fresh token with a new
`exp` on every cookie-based login. A token that's used at least once every
`plogin_expire_time_min` minutes never expires, which goes against the OWASP
recommendation of an absolute timeout. A stolen token can be kept alive
indefinitely in the same way.

**Recommendation:** carry the original authentication time in a claim (for
example `auth_time`), copy it on refresh, and reject tokens older than a
configured maximum such as 30 days.

## PL-06: No server-side revocation (Medium, Accepted)

Without server-side state, a token stays valid until `exp`:

- Logout only deletes the cookie client-side (`logout_after`, rc_persistent_login.php:189).
- A copied token stays usable after logout.
- `jti` is not tracked, so replay within the lifetime is possible.
- Roaming rotation does not change this: `roam_rtok` is not tracked either.

Mitigations: a password change makes the stored password stop working at
IMAP. Rotating `plogin_secret` (or `des_key`) revokes all tokens. Both are
documented in README.md.

**Recommendation (optional):** a small deny-list of `jti` values or a per-user
"tokens valid after" timestamp in Roundcube user preferences (no extra table)
would allow per-user revocation on logout.

## Follow-up audit: Persistent-login roaming

Scope: the roaming claim helper and the persistent-cookie authentication and
reissue paths. Reviewed against the [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html)
and [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
This does not supersede findings outside the roaming flow.

| Check | Result |
|-------|--------|
| Claim validation and cookie lifecycle | JWE integrity and standard claims are checked before using roaming claims. Missing or malformed roaming claims, invalid request metadata, and a User-Agent mismatch reject remembered credentials and request cookie expiry. Merely presenting a cookie cannot trigger renewal. Roundcube's `login_after` hook writes a replacement only after a successful login. |
| Client address trust | Roaming validates and normalizes both IPv4 and IPv6 and reads only `REMOTE_ADDR`. A proxy must set it using trusted client-address handling. This does not address the separate whitelist behavior in PL-04 or PL-12. |
| Token generation and disclosure | Each rotation generates 32 random bytes with PHP's `random_bytes`. Current and previous IPs, the User-Agent hash, and the refresh token are stored inside the authenticated encrypted cookie. Roaming rejection logs report only the reason, not those values or the login credentials. |
| Browser binding and replay (Accepted) | The User-Agent is not a secret or proof of possession. The previous IP is informational and does not restrict which new IPs are accepted. The server stores no latest refresh token, so a valid copy with a matching User-Agent can still be used after rotation or logout; PL-03 and PL-06 still apply. |
| Lifetime (Open; PL-05) | Successful remembered logins still renew expiry even on the same IP. Roaming adds no absolute lifetime, so expiry limits the unused life of a particular cookie, not the lifetime of a chain of renewed cookies. |

Mitigations remain HTTPS, a dedicated random encryption secret, and a short
persistent-cookie lifetime. Single-use rotation or individual revocation would
require server-side state. Neither is provided by roaming.

## PL-07: Stale cookie not cleared after failed login (Medium, Open)

The cookie is only cleared when token validation fails. If the token is valid
but the IMAP login fails (password changed, account locked, wrong host),
nothing happens: there is no `login_failed` hook. `startup()` then turns every
GET request into another login attempt with the stale credentials. This can
trip IMAP/fail2ban lockouts for the user or their IP and adds load.

**Recommendation:** register the `login_failed` hook and call
`unset_persistent_cookie()` when the attempt came from the cookie.

## PL-08: Cookie not host-bound / cookie tossing (Low, Open)

The cookie is set through `rcube_utils::setcookie()`, which sets `HttpOnly`,
sets `Secure` under HTTPS, and applies Roundcube's `session_samesite` setting.
The cookie name `_pt` has no `__Host-` prefix. An attacker controlling a
sibling subdomain can set `_pt` for the parent domain with a valid token for
the attacker's own account. The victim is then silently logged into the
attacker's mailbox (login CSRF), and mail the victim composes ends up there.

**Recommendation:** default the cookie name to `__Host-pt` (requires `Secure`,
`Path=/`, no `Domain`) when Roundcube is served over HTTPS at the root path,
and document `force_https`.

## PL-09: IMAP host from cookie not validated (Low, Open)

`authenticate()` passes the `host` claim to Roundcube unchanged. Since PL-01 is
fixed, the claim can't be altered without the key. The fallback path in
`set_persistent_cookie()` builds the host from session data and logs a warning.

**Recommendation:** before using the token, check `host` against the
configured `imap_host` list, as the login form does.

## PL-10: Cookie removal silently skipped when headers are sent (Low, Fixed)

When headers were already sent, cookie removal could fail without a log.
Cookie writes and removals now check for that condition and log when they
cannot send the header. The browser may keep the old cookie in that case, but
this does not cause the plugin to accept a rejected cookie.

## PL-11: Username in error log (Low, Fixed)

The old code logged `unable to set persistent login cookie for user "<username>"`.
The new code logs neither usernames nor token contents.

## PL-12: IP range check limitations (Low, Open)

`ip_in_range()` (rc_persistent_login.php:348) uses `ip2long()`, so it is
IPv4-only. For IPv6 or malformed input `ip2long()` returns `false`, which is
treated as `0` and matches ranges such as `0.0.0.0/8`. A non-numeric netmask
isn't validated either.

**Recommendation:** validate with `filter_var(..., FILTER_VALIDATE_IP)`, return
`false` for invalid input, and add IPv6 CIDR support (for example
`rcube_utils::check_ip()`-style logic or `inet_pton` comparisons).

## PL-13: Composer metadata (Info, Fixed)

- The `repositories` entry pointed to the retired, plain-HTTP
  `http://plugins.roundcube.net`, which modern Composer refuses (`secure-http`)
  and which is a supply-chain risk. **Removed**; `roundcube/plugin-installer`
  resolves from Packagist.
- The package used the upstream name `mfreiholz/persistent_login` and a
  hard-coded `version` that didn't match the tags. **Fixed:** it's published as
  `xor-gate/rc_persistent_login`, and the plugin is renamed to `rc_persistent_login`
  to match the installer's directory. `version` is removed (git tags are the
  source of truth). The license is the valid SPDX ID `GPL-3.0-or-later`.
  `roundcube/plugin-installer` is pinned to `>=0.3.12` (latest and newer).

## PL-14: HTML built by string concatenation in JS (Info, Accepted)

`rc_persistent_login.js` concatenates `rcmail.gettext()` output into HTML.
Localization strings are server-controlled, not user input, so the risk is
accepted. Building elements with `$('<label>').text(...)` would remove the
pattern entirely.

---

## OWASP checklist (JWT)

| Item | Result |
|------|--------|
| `none` algorithm rejected | Yes, fixed allow-list (`dir`/`A256GCM`) |
| Token sidejacking | Token lives only in an `HttpOnly` cookie and is never exposed to JS. The fingerprint pattern adds nothing because the token itself is the cookie. See PL-08. |
| Token revocation | No per-token revocation (PL-06); global via secret rotation |
| Token information disclosure | Claims encrypted (JWE) |
| Token storage on client | `HttpOnly`, `Secure` (HTTPS), `SameSite` per Roundcube config |
| Weak secret | < 24 bytes or Roundcube's default `des_key` refused; 32+ bytes recommended |
| Expiry / `nbf` / `iat` / `iss` / `aud` | All required and validated |

## Testing

Run the test suite with:

```sh
composer install
vendor/bin/phpunit
```

`tests/PersistentLoginJwtTest.php` covers:

- round-trip, tampering of each token part, a wrong key and a wrong `kid`
- algorithm confusion, unsigned JWS, and malformed or oversized tokens
- time-claim validation, missing or mistyped claims, and weak secrets

`tests/PersistentLoginPluginTest.php` covers:

- hook registration, the secret fallback and the IP whitelist
- cookie issuance, refresh and logout
- rejection of legacy, expired, foreign-key and malformed cookies
- startup redirect behaviour, with no database access
