# Plan: stateful sessions, User-Agent family binding and refactoring

Status: implemented. This document records the agreed design; the user-facing
documentation is in [design-details.md](./design-details.md).

## Goals

- **Opt-in stateful mode** (`plogin_stateful_enable`, default `false`): enhanced
  security that prevents replay of the refresh token, at the cost of the server
  storing per-client state in Roundcube's database. With it off, the plugin
  stays database-less.
- **Browser binding without update logouts** (stateful mode only): parse the
  User-Agent into a browser family and OS family, ignoring versions.
- **"Sign out all devices"** in the preferences pane (debug and stateful mode).
- **Refactor** `rc_persistent_login.php` so that it contains Roundcube hook
  wiring, with the logic in standalone, unit-tested classes in `lib/`.

## Decisions

| Topic | Decision |
|---|---|
| Config key | `plogin_stateful_enable` (boolean, default `false`) |
| Existing cookies when stateful mode is switched on | Rejected (no database row); users sign in again |
| User-Agent family check | Stateful mode only; stateless mode has no User-Agent binding |
| Grace window for the previous refresh token | 60 seconds, constant |
| Idle timeout | Documented as not implemented (adds complexity) |
| Database failure in stateful mode | Fail closed: reject the remembered sign-in, never fall back to stateless |
| Timestamps in the database | Integer Unix seconds, portable across MySQL, PostgreSQL and SQLite |

## 1. Refactor

| Class in `lib/` | Responsibility |
|---|---|
| `persistent_login_config` | Read-only configuration: refresh/expire minutes and their checks, debug override, cookie name, secret, stateful flag, audit target |
| `persistent_login_cookie` | Reading, setting and removing the `__Host-` cookie through an injectable sender |
| `persistent_login_imap_endpoint` | IMAP endpoint normalization, allowed-host check and active-login comparison |
| `persistent_login_remembered` | Read-only result of resuming a token (replaces the untyped array) |
| `persistent_login_issued` | Read-only result of issuing a token: token, client ID, expiry |
| `persistent_login_audit` | Extended with `record()`, which skips disabled auditing and empty usernames |
| `persistent_login_preferences` | Builds the Persistent Login preferences block |
| `persistent_login_manager` | Resumes the current cookie and issues/writes replacement cookies |

## 2. User-Agent family (stateful mode only)

`persistent_login_user_agent::family()` returns `<browser>/<os>`, for example
`firefox/windows`, ignoring version numbers. The family is stored in the
database row and compared on every resume; a mismatch revokes the row. Known
false positives: iPad "Request Desktop Website" (ios ↔ macos) and switching
between different Chromium-based browsers.

## 3. Stateful sessions

- `persistent_login_session_interface`: `resume()`, `issue()`, `revoke()`,
  `revoke_user()`, `is_stateful()`.
- `persistent_login_session`: stateless implementation (unchanged behavior).
- `persistent_login_stateful_session`: wraps the stateless session and a
  `persistent_login_session_store` (`persistent_login_db_store` for Roundcube's
  `rcube_db`, `persistent_login_memory_store` for tests).

### Refresh-token rotation and reuse detection

- JWT claim `st_tok`: 32 random bytes; the database stores only its SHA-256.
- Every issue for an existing client rotates `st_tok` with a compare-and-swap
  (`UPDATE … WHERE client_id = ? AND token_hash = ? AND (rotated_at IS NULL OR
  rotated_at < now - 60)`), so a client is rotated at most once per grace window.
- The previous hash is kept with `rotated_at`. Within 60 seconds both the
  previous and the current token are accepted without issuing a new cookie
  (parallel tabs, keep-alives, retries); this gives every superseded token its
  full grace window.
- Any other token for a known client ID is a replay: the row is deleted, the
  cookie cleared and `ev_session_replay` emitted.
- References: RFC 9700 (OAuth 2.0 Security Best Current Practice, refresh token
  rotation), RFC 6819 §5.2.2.3, Okta
  [refresh token reuse grace period](https://developer.okta.com/docs/guides/refresh-tokens/main/),
  Ory [OAuth token lifecycle management](https://www.ory.com/blog/oauth-token-lifecycle-management).

### Idle timeout (not implemented)

An idle timeout needs a write on every request plus its own configuration and
tests. Rotation with reuse detection already ends a stolen-cookie session after
the legitimate browser's next use, and `plogin_expire_time_min` caps the rest.

### Schema

`SQL/{mysql,postgres,sqlite}.initial.sql`, installed with Roundcube's
`bin/initdb.sh --dir=plugins/rc_persistent_login/SQL` (runs `<driver>.initial.sql`).

```
persistent_login_sessions(
  client_id           CHAR(36) PRIMARY KEY,
  user_id             INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  token_hash          CHAR(64) NOT NULL,
  previous_token_hash CHAR(64) NULL,
  rotated_at          INTEGER NULL,
  ua_family           VARCHAR(64) NOT NULL,
  created             INTEGER NOT NULL,
  expires             INTEGER NOT NULL,
  INDEX (user_id), INDEX (expires))
```

Expired rows of the same user are deleted on each new session; a global cleanup
runs on about 1% of new sessions, using the `expires` index.

## 4. Plugin wiring

`init()` builds a `persistent_login_config`. With `plogin_stateful_enable`, the
session is a `persistent_login_stateful_session` backed by
`persistent_login_db_store($rcmail->get_dbh())`.

## 5. "Sign out all devices"

- The Persistent Login preferences section is shown only in debug mode.
- The button is only available when both debug and stateful mode are enabled;
  otherwise the action is not registered. It posts to `plugin.plogin-revoke-all` with
  `rcmail.http_post()`, which sends Roundcube's request token. The handler
  requires POST, a signed-in user and a valid request token, deletes all of the
  user's rows, clears this browser's cookie and emits `ev_session_revoke_all`.

## 6. Tests

Unit tests per new class, stateful rotation/grace/replay, database store
against SQLite using the shipped schema, plugin tests in both modes, and
"Sign out all devices".

## 7. Documentation

Stateless mode is the default. `plogin_stateful_enable = true` is an opt-in
for enhanced security that prevents refresh-token replay, but the server then
stores state about each remembered client. Documented in
`config.inc.php.dist`, `README.md`, `docs/design-details.md`,
`SECURITY_AUDIT.md` and `AGENTS.md`.
