# Security audit: rc_persistent_login

This is a historical audit; finding statuses include subsequent fixes. The
current plugin requires `plogin_secret` (at least 32 bytes) and no longer falls
back to Roundcube's `des_key`; see the
[configuration reference](./docs/design-details.md#configuration).

Information about the performed security audit:

| | |
|---|---|
| Scope | `rc_persistent_login.php` (formerly `persistent_login.php`), `rc_persistent_login.js`, `config.inc.php.dist`, `composer.json`, `sql/` (removed) |
| Baseline | Upstream `mfreiholz/persistent_login` v5.2.0 (commit `bde7b68`) |
| Audited against | [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html), [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) |
| Date | 2026-12-19 |

Status legend: **Fixed** = resolved by this change, **Open** = still present, **Accepted** = inherent to the design, documented.

The database mode was removed and the cookie format replaced with an encrypted
JWT.

## Summary

| ID | Severity | Title | Status |
|----|----------|-------|--------|
| PL-01 | High | Cookie protected by unauthenticated (malleable) CBC encryption | Fixed |
| PL-02 | High | Database "auth token" mode: predictable tokens, credentials stored in DB | Fixed (removed) |
| PL-03 | High | Password-equivalent credential stored client-side | Accepted |
| PL-04 | Medium | IP whitelist bypass via spoofed `X-Forwarded-For` | Fixed (option removed) |
| PL-05 | Medium | No absolute lifetime: sliding expiry allows indefinite login | Fixed |
| PL-06 | Medium | No server-side revocation of individual tokens | Accepted (stateless) / Fixed (stateful, opt-in) |
| PL-07 | Medium | Stale cookie is not removed after a failed IMAP login | Fixed |
| PL-08 | Low | Cookie not bound to host (`__Host-` prefix), cookie tossing / login CSRF | Fixed |
| PL-09 | Low | IMAP `host` from cookie not checked against configured hosts | Fixed |
| PL-10 | Low | Cookie removal silently skipped when headers are already sent | Fixed |
| PL-11 | Low | Username written to error log | Fixed |
| PL-12 | Low | IPv4-only IP range check fails open on malformed input | Fixed (option removed) |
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
  `plogin_secret`. At the time of the audit it fell back to `des_key` and
  refused secrets shorter than 24 bytes; it now requires `plogin_secret` of at
  least 32 bytes and the plugin disables itself otherwise.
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
`rcmail::get_dbh()` throw, so any database access in the default stateless
mode fails the test suite.

**Note:** database use returned later only as the opt-in stateful mode
(`plogin_stateful_enable`, see PL-06), without the problems above: tokens come
from `random_bytes()`, only SHA-256 hashes are stored (never the password or a
raw token), all queries are prepared statements through `rcube_db`, rotation
uses a compare-and-swap, and expiry cleanup is limited to the user's rows
(plus an indexed global cleanup on about 1% of new sessions).

## PL-03: Password-equivalent credential stored client-side (High, Accepted)

The plugin has to log in to IMAP again without user interaction, so the
password must be recoverable. It is stored in the token (`pwd` claim) in
Roundcube's session encryption (with `des_key`) and additionally wrapped in
the JWE.

- Anyone holding the cookie (XSS is mitigated by `HttpOnly`; malware, a shared
  computer, or backups are not) has account access until `exp`.
- Anyone who also has both `plogin_secret` and `des_key` can recover the
  plaintext password.

**Recommendation:** set a dedicated `plogin_secret` (32+ random bytes), keep
`plogin_expire_time_min` short, enforce HTTPS (`force_https`), and keep the
"not on public computers" hint. Long term, IMAP auth via OAuth refresh tokens
or app passwords would avoid storing the primary password.

## PL-04: IP whitelist bypass via `X-Forwarded-For` (Medium, Fixed)

The former IP restriction trusted the client-controlled `X-Forwarded-For`
header, allowing clients to spoof an allowed address.

**Fix:** `plogin_netmask_whitelist` and its address check were removed. The
plugin no longer restricts availability by client network; enforce any required
network restrictions in trusted infrastructure.

## PL-05: No absolute lifetime (Medium, Fixed)

The sliding `exp` alone allowed a persistent login to be renewed indefinitely.
The UUIDv7 `client_id`, generated when a persistent login is first issued,
provides a stable authentication-time boundary: its embedded timestamp is
preserved through remembered sign-ins, renewals, and IP changes.

**Fix:** every token use requires a valid UUIDv7 `client_id` and rejects a
client ID whose creation time is in the future or at least
`plogin_expire_time_min` old (30 days by default). Sliding expiry was removed:
the token `exp` and cookie expiry are always the `client_id` creation time plus
`plogin_expire_time_min`, and remembered sign-ins, refreshes and IP changes
never extend them. `plogin_refresh_time_min` (24 hours by default) only
controls when a fresh token is reissued, based on its `iat`. Missing or invalid
IDs are rejected rather than being replaced during refresh, so older cookies
without a UUIDv7 timestamp require a manual sign-in and opt-in again. No
additional `auth_time` claim is needed.

**Accepted:** there is no inactivity (idle) timeout. The server keeps no state,
so an unused or copied cookie stays valid until its absolute expiry (see PL-03
and PL-06). Mitigation: keep `plogin_expire_time_min` short; logout clears the
cookie in the browser.

## PL-06: No server-side revocation (Medium, Accepted)

Without server-side state, a token stays valid until `exp`:

- Logout only deletes the cookie client-side (`logout_after()` in `rc_persistent_login.php`).
- A copied token stays usable after logout.
- `jti` is not tracked, so replay within the lifetime is possible.
- Roaming rotation does not change this: `roam_rtok` is not tracked either.

Mitigations: a password change makes the stored password stop working at
IMAP. Rotating `plogin_secret` revokes all tokens. Both are documented in
[docs/design-details.md](./docs/design-details.md#secret-and-revoke-issued-tokens).

**Fix (opt-in):** with `plogin_stateful_enable`, each remembered client has
server-side state in Roundcube's database. Logout deletes it, "Sign out all
devices" (only with `plogin_debug_enable`) deletes all of the user's clients, and refresh-token rotation with
reuse detection signs a client out when an already rotated token is replayed
after a 60 second grace window (`ev_session_replay`). The default stateless
mode keeps the accepted risk above. Neither mode has an idle timeout; see
[design details](./docs/design-details.md#stateless-and-stateful-mode).

## Follow-up audit: Persistent-login roaming

Scope: the roaming claim helper and the persistent-cookie authentication and
reissue paths. Reviewed against the [OWASP JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html)
and [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
This does not supersede findings outside the roaming flow.

| Check | Result |
|-------|--------|
| Claim validation and cookie lifecycle | JWE integrity and standard claims are checked before using roaming claims. Missing or malformed roaming claims and an invalid request IP reject remembered credentials and request cookie expiry. Merely presenting a cookie cannot trigger renewal. Roundcube's `login_after` hook writes a replacement only after a successful login. |
| Client address trust | Roaming validates and normalizes both IPv4 and IPv6 and reads only `REMOTE_ADDR`. A proxy must set it using trusted client-address handling. |
| Token generation and disclosure | Each rotation generates 32 random bytes with PHP's `random_bytes`. Current and previous IPs and the refresh token are stored inside the authenticated encrypted cookie. Roaming rejection logs report only the reason, not those values or the login credentials. |
| Browser binding and replay (Accepted in stateless mode; mitigated in stateful mode) | The cookie is not bound to the browser: the User-Agent check was removed because it was not a secret or proof of possession and signed users out after browser updates. The previous IP is informational and does not restrict which new IPs are accepted. The server stores no latest refresh token, so a valid copy can be used from any client after rotation or logout until `exp`; PL-03 and PL-06 still apply. Stateful mode rotates the refresh token on every reissue, detects reuse, revokes on logout and binds the cookie to a version-independent browser and OS family. |
| Lifetime (Fixed; PL-05) | The UUIDv7 `client_id` timestamp is preserved across remembered sign-ins, refresh and roaming. `exp` is always that timestamp plus `plogin_expire_time_min` and is never extended; missing or invalid UUIDv7 IDs are rejected. |
| Inactivity timeout (Accepted) | None. An unused or copied cookie stays valid until the absolute expiry; keep `plogin_expire_time_min` short. |

Mitigations remain HTTPS, a dedicated random encryption secret, and a short
persistent-cookie lifetime. Single-use rotation or individual revocation would
require server-side state. Neither is provided by roaming.

## PL-07: Stale cookie not cleared after failed login (Medium, Fixed)

Previously, an otherwise valid cookie survived a failed IMAP login. Later
requests could retry the stale credentials automatically and trigger lockouts.

**Fix:** the `login_failed` hook expires the persistent cookie if the plugin
supplied the login credentials from that cookie, and emits `ev_session_rejected`
with context `imap credentials rejected`. Failed form logins do not trigger
this cleanup.

## PL-08: Cookie not host-bound / cookie tossing (Low, Fixed)

Previously, a sibling subdomain could set a parent-domain cookie under the
unprefixed name used by the plugin.

**Fix:** persistent login runs only over HTTPS and the plugin always prefixes
the configured cookie name (default `plogin`) with `__Host-`, so the browser
cookie is `__Host-plogin` by default. The login cookie always uses
`Secure`, `HttpOnly`, `Path=/`, and no `Domain`, retaining
Roundcube's `SameSite` policy. Legacy unprefixed cookies are ignored. Configure
Roundcube's `force_https` to redirect HTTP requests.

## PL-09: IMAP host from cookie not validated (Low, Fixed)

Previously, `authenticate()` passed the `host` claim to Roundcube unchanged.
Since PL-01 is fixed, the claim couldn't be altered without the key, and the
fallback path in `set_persistent_cookie()` builds the host from session data
and logs a warning.

**Fix:** `authenticate()` and `renew_persistent_cookie()` now normalize the
cookie's `host` claim using `rcube_utils::parse_host()` and
`rcube_utils::parse_host_uri()` and verify it against Roundcube's configured
`imap_host` (falling back to legacy `default_host` only when `imap_host` is
unset; blank values preserve Roundcube's free-host mode). Tokens with
disallowed or unparsable IMAP hosts are rejected during sign-in, clearing the
cookie and emitting `ev_session_rejected` with context `imap host not allowed`.

## PL-10: Cookie removal silently skipped when headers are sent (Low, Fixed)

When headers were already sent, cookie removal could fail without a log.
Cookie writes and removals now check for that condition and log when they
cannot send the header. The browser may keep the old cookie in that case, but
this does not cause the plugin to accept a rejected cookie.

## PL-11: Username in error log (Low, Fixed)

The old code logged `unable to set persistent login cookie for user "<username>"`.
The new code logs neither usernames nor token contents.

## PL-12: IP range check limitations (Low, Fixed)

The former IPv4-only range check treated invalid addresses as zero and could
match them against an allowed range.

**Fix:** removing `plogin_netmask_whitelist` also removed the range check.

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
| Weak secret | `plogin_secret` is required; secrets shorter than 32 bytes disable the plugin |
| Expiry / `nbf` / `iat` / `iss` / `aud` | All required and validated |

## Testing

Run the test suite with:

```sh
make test
```

`tests/PersistentLoginJwtTest.php` covers:

- round-trip, tampering of each token part, a wrong key and a wrong `kid`
- algorithm confusion, unsigned JWS, and malformed or oversized tokens
- time-claim validation, missing or mistyped claims, and weak secrets

`tests/PersistentLoginSessionTest.php` covers:

- absolute expiry from the UUIDv7 `client_id`, which reissuing never extends
- rejection of invalid, future or expired client IDs

`tests/PersistentLoginPluginTest.php` covers:

- hook registration and required secret validation
- cookie issuance, refresh and logout
- refresh and expiry configuration, including fallbacks and debug mode
- rejection of legacy, expired, foreign-key and malformed cookies
- startup redirect behavior, with no database access in stateless mode

`tests/PersistentLoginStatefulSessionTest.php`, `tests/PersistentLoginDbStoreTest.php`
and `tests/PersistentLoginPluginStatefulTest.php` cover stateful mode: rotation,
the grace window, replay detection, browser family binding, fail-closed store
errors, logout and "Sign out all devices" revocation, and the SQLite schema.
