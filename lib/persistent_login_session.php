<?php
/**
 * Stateless persistent login session: all state lives in the encrypted token.
 */

require_once __DIR__ . '/persistent_login_jwt.php';
require_once __DIR__ . '/persistent_login_roaming.php';
require_once __DIR__ . '/persistent_login_uuid_v7.php';
require_once __DIR__ . '/persistent_login_remembered.php';
require_once __DIR__ . '/persistent_login_session_interface.php';

class persistent_login_session_roaming_exception extends persistent_login_roaming_exception
{
	public function __construct(public readonly string $username, Throwable $previous)
	{
		parent::__construct($previous->getMessage(), 0, $previous);
	}
}

class persistent_login_session implements persistent_login_session_interface
{
	public const DEFAULT_EXPIRE_TIME_MIN = 30 * 24 * 60;
	public const MAX_EXPIRE_TIME_MIN = 36500 * 24 * 60;

	public function __construct(
		private persistent_login_jwt $jwt,
		private int $expire_time_min = self::DEFAULT_EXPIRE_TIME_MIN
	)
	{
		if ($this->expire_time_min < 1 || $this->expire_time_min > self::MAX_EXPIRE_TIME_MIN) {
			throw new InvalidArgumentException('expire time must be between 1 and ' . self::MAX_EXPIRE_TIME_MIN . ' minutes');
		}
	}

	public function resume(string $token, mixed $ip, mixed $user_agent = null): persistent_login_remembered
	{
		$claims = $this->jwt->decode($token);
		if (!isset($claims['host'], $claims['pwd']) || !is_string($claims['host']) || !is_string($claims['pwd'])) {
			throw new persistent_login_jwt_subject_exception('missing or invalid credential claims', $claims['sub']);
		}

		$client_id = new UUIDv7();
		if (!$client_id->decode($claims['client_id'] ?? null)) {
			throw new persistent_login_jwt_subject_exception('missing or invalid claim "client_id"', $claims['sub']);
		}
		$client_created_at = $client_id->time();
		if ($client_created_at === null) {
			throw new persistent_login_jwt_subject_exception('invalid claim "client_id" timestamp', $claims['sub']);
		}
		$now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
		$client_created_ms = (int) $client_created_at->format('Uv');
		$now_ms = (int) $now->format('Uv');
		if ($client_created_ms > $now_ms) {
			throw new persistent_login_jwt_subject_exception('client ID timestamp is in the future', $claims['sub']);
		}
		if ($this->absolute_expiration($client_id) <= $now) {
			throw new persistent_login_jwt_expired_exception('absolute token lifetime exceeded', $claims['sub']);
		}

		try {
			$roaming = persistent_login_roaming::advance($claims, $ip);
		}
		catch (persistent_login_roaming_exception | \Random\RandomException $e) {
			throw new persistent_login_session_roaming_exception($claims['sub'], $e);
		}

		return new persistent_login_remembered(
			$claims['sub'],
			$claims['host'],
			$claims['pwd'],
			$claims['iat'],
			$claims['exp'],
			$roaming,
			$roaming['roam_rtok'] !== $claims['roam_rtok'],
			$client_id,
			is_string($claims['st_tok'] ?? null) ? $claims['st_tok'] : null
		);
	}

	public function absolute_expiration(UUIDv7 $client_id): DateTimeImmutable
	{
		$created_at = $client_id->time();
		if ($created_at === null) {
			throw new InvalidArgumentException('client ID must be a valid UUIDv7');
		}
		return $created_at->modify('+' . $this->expire_time_min . ' minutes');
	}

	/**
	 * The "exp" claim is always the absolute expiration of the client ID; reissuing never extends it.
	 *
	 * @param array $extra_claims additional claims, used by the stateful session
	 */
	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		mixed $ip,
		mixed $user_agent = null,
		?int $user_id = null,
		?persistent_login_remembered $previous = null,
		array $extra_claims = array()
	): persistent_login_issued {
		$client_id = $previous?->client_id ?? (new UUIDv7())->create();
		$client_id_value = $client_id->toString();
		if ($client_id_value === null) {
			throw new InvalidArgumentException('client ID must be a valid UUIDv7');
		}
		$expires = $this->absolute_expiration($client_id)->getTimestamp();
		if ($expires <= time()) {
			throw new persistent_login_jwt_exception('absolute token lifetime exceeded');
		}

		$token = $this->jwt->encode(array(
			'sub' => $user,
			'host' => $host,
			'pwd' => $encrypted_password,
			'exp' => $expires,
			'client_id' => $client_id_value,
		) + $extra_claims + ($previous?->roaming ?? persistent_login_roaming::initialize($ip)));
		return new persistent_login_issued($token, $client_id, $expires);
	}

	public function revoke(UUIDv7 $client_id): void
	{
	}

	public function revoke_user(int $user_id): int
	{
		return 0;
	}

	public function is_stateful(): bool
	{
		return false;
	}
}
