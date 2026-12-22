-- rc_persistent_login: stateful sessions (plogin_stateful_enable).
-- Timestamps are Unix seconds.

CREATE TABLE IF NOT EXISTS `persistent_login_sessions` (
  `client_id` char(36) NOT NULL,
  `user_id` int(10) UNSIGNED NOT NULL,
  `token_hash` char(64) NOT NULL,
  `previous_token_hash` char(64) DEFAULT NULL,
  `rotated_at` bigint DEFAULT NULL,
  `ua_family` varchar(64) NOT NULL,
  `created` bigint NOT NULL,
  `expires` bigint NOT NULL,
  PRIMARY KEY (`client_id`),
  INDEX `persistent_login_sessions_user_id_idx` (`user_id`),
  INDEX `persistent_login_sessions_expires_idx` (`expires`),
  CONSTRAINT `persistent_login_sessions_user_id_fk` FOREIGN KEY (`user_id`)
    REFERENCES `users` (`user_id`) ON DELETE CASCADE ON UPDATE CASCADE
) ROW_FORMAT=DYNAMIC ENGINE=INNODB CHARSET=ascii COLLATE=ascii_bin;
