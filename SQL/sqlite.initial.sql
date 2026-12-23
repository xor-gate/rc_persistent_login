-- rc_persistent_login: stateful sessions (plogin_stateful_enable).
-- Timestamps are Unix seconds.

CREATE TABLE IF NOT EXISTS persistent_login_sessions (
  client_id char(36) NOT NULL PRIMARY KEY,
  user_id integer NOT NULL
    REFERENCES users (user_id) ON DELETE CASCADE ON UPDATE CASCADE,
  token_hash char(64) NOT NULL,
  previous_token_hash char(64) DEFAULT NULL,
  rotated_at integer DEFAULT NULL,
  ua_family varchar(64) NOT NULL,
  created integer NOT NULL,
  expires integer NOT NULL
);

CREATE INDEX IF NOT EXISTS persistent_login_sessions_user_id_idx ON persistent_login_sessions (user_id);
CREATE INDEX IF NOT EXISTS persistent_login_sessions_expires_idx ON persistent_login_sessions (expires);
