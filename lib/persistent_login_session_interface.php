<?php

require_once __DIR__ . '/persistent_login_remembered.php';

/**
 * A persistent login session implementation (stateless or stateful).
 */
interface persistent_login_session_interface
{
	/**
	 * Decrypts and validates a token.
	 *
	 * @throws persistent_login_jwt_exception
	 * @throws persistent_login_session_roaming_exception
	 */
	public function resume(string $token, mixed $ip, mixed $user_agent = null): persistent_login_remembered;

	/**
	 * Issues a token for a new login, or a replacement for $previous.
	 *
	 * @param int|null $user_id Roundcube user ID (required in stateful mode)
	 * @throws persistent_login_jwt_exception
	 * @throws persistent_login_roaming_exception
	 */
	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		mixed $ip,
		mixed $user_agent = null,
		?int $user_id = null,
		?persistent_login_remembered $previous = null
	): persistent_login_issued;

	public function absolute_expiration(UUIDv7 $client_id): DateTimeImmutable;

	/** Revokes one remembered client; a no-op in stateless mode. */
	public function revoke(UUIDv7 $client_id): void;

	/** Revokes all remembered clients of a user; returns the number revoked (always 0 in stateless mode). */
	public function revoke_user(int $user_id): int;

	public function is_stateful(): bool;
}
