<?php

require_once __DIR__ . '/persistent_login_session_interface.php';
require_once __DIR__ . '/persistent_login_cookie.php';
require_once __DIR__ . '/persistent_login_roaming.php';

/**
 * Connects a session implementation with the persistent login cookie of the
 * current request.
 */
final class persistent_login_manager
{
	public function __construct(
		public readonly persistent_login_session_interface $session,
		public readonly persistent_login_cookie $cookie
	) {
	}

	/**
	 * Resumes the token from the current cookie.
	 *
	 * @throws persistent_login_jwt_exception
	 * @throws persistent_login_session_roaming_exception
	 */
	public function resume(): persistent_login_remembered
	{
		$token = $this->cookie->value();
		if ($token === null) {
			throw new persistent_login_jwt_exception('no persistent login cookie');
		}
		return $this->session->resume($token, $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
	}

	/**
	 * Issues a token and sets it as the cookie, expiring at the token's absolute expiry.
	 *
	 * @throws persistent_login_jwt_exception
	 * @throws persistent_login_roaming_exception
	 * @throws persistent_login_cookie_exception
	 * @throws \Random\RandomException
	 */
	public function write(
		string $username,
		string $host,
		string $encrypted_password,
		?int $user_id,
		?persistent_login_remembered $previous
	): persistent_login_issued {
		// the password is kept in Roundcube's session encryption format.
		$issued = $this->session->issue($username, $host, $encrypted_password,
			$_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null, $user_id, $previous);
		if (!$this->cookie->set($issued->token, $issued->expires)) {
			throw new persistent_login_cookie_exception('unable to set persistent login cookie');
		}
		return $issued;
	}

	/**
	 * Whether a keep-alive or refresh should reissue the token.
	 */
	public static function is_refresh_due(persistent_login_remembered $remembered, int $refresh_time_min, ?int $now = null): bool
	{
		$now ??= time();
		return !$remembered->grace && $remembered->expires > $now
			&& $now - $remembered->issued_at >= $refresh_time_min * 60;
	}
}
