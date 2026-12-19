<?php

require_once __DIR__ . '/persistent_login_jwt.php';
require_once __DIR__ . '/persistent_login_roaming.php';
require_once __DIR__ . '/persistent_login_uuid_v7.php';

class persistent_login_session_roaming_exception extends persistent_login_roaming_exception
{
	public function __construct(public readonly string $username, Throwable $previous)
	{
		parent::__construct($previous->getMessage(), 0, $previous);
	}
}

class persistent_login_session
{
	public const DEFAULT_MAX_LIFETIME_DAYS = 30;
	public const MAX_LIFETIME_DAYS = 36500;

	public function __construct(
		private persistent_login_jwt $jwt,
		private int $max_lifetime_days = self::DEFAULT_MAX_LIFETIME_DAYS
	)
	{
		if ($this->max_lifetime_days < 1 || $this->max_lifetime_days > self::MAX_LIFETIME_DAYS) {
			throw new InvalidArgumentException('maximum lifetime must be between 1 and ' . self::MAX_LIFETIME_DAYS . ' days');
		}
	}

	/** @return array{user: string, host: string, encrypted_password: string, issued_at: int, expires: int, roaming: array, rotated: bool, client_id: UUIDv7} */
	public function resume(string $token, mixed $ip, mixed $user_agent): array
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
			$roaming = persistent_login_roaming::advance($claims, $ip, $user_agent);
		}
		catch (persistent_login_roaming_exception | \Random\RandomException $e) {
			throw new persistent_login_session_roaming_exception($claims['sub'], $e);
		}

		return array(
			'user' => $claims['sub'],
			'host' => $claims['host'],
			'encrypted_password' => $claims['pwd'],
			'issued_at' => $claims['iat'],
			'expires' => $claims['exp'],
			'roaming' => $roaming,
			'rotated' => $roaming['roam_rtok'] !== $claims['roam_rtok'],
			'client_id' => $client_id,
		);
	}

	public function absolute_expiration(UUIDv7 $client_id): DateTimeImmutable
	{
		$created_at = $client_id->time();
		if ($created_at === null) {
			throw new InvalidArgumentException('client ID must be a valid UUIDv7');
		}
		return $created_at->modify('+' . $this->max_lifetime_days . ' days');
	}

	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		int $expires,
		mixed $ip,
		mixed $user_agent,
		?array $roaming = null,
		?UUIDv7 $client_id = null
	): string {
		$client_id ??= (new UUIDv7())->create();
		$client_id_value = $client_id->toString();
		if ($client_id_value === null) {
			throw new InvalidArgumentException('client ID must be a valid UUIDv7');
		}
		$expires = min($expires, $this->absolute_expiration($client_id)->getTimestamp());

		return $this->jwt->encode(array(
			'sub' => $user,
			'host' => $host,
			'pwd' => $encrypted_password,
			'exp' => $expires,
			'client_id' => $client_id_value,
		) + ($roaming ?? persistent_login_roaming::initialize($ip, $user_agent)));
	}
}
