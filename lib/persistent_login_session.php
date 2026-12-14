<?php

require_once __DIR__ . '/persistent_login_jwt.php';
require_once __DIR__ . '/persistent_login_roaming.php';

class persistent_login_session_roaming_exception extends persistent_login_roaming_exception
{
	public function __construct(public readonly string $username, Throwable $previous)
	{
		parent::__construct($previous->getMessage(), 0, $previous);
	}
}

class persistent_login_session
{
	public function __construct(private persistent_login_jwt $jwt)
	{
	}

	/** @return array{user: string, host: string, encrypted_password: string, issued_at: int, expires: int, roaming: array, rotated: bool, audit_salt: ?string} */
	public function resume(string $token, mixed $ip, mixed $user_agent): array
	{
		$claims = $this->jwt->decode($token);
		if (!isset($claims['host'], $claims['pwd']) || !is_string($claims['host']) || !is_string($claims['pwd'])) {
			throw new persistent_login_jwt_subject_exception('missing or invalid credential claims', $claims['sub']);
		}

		try {
			$roaming = persistent_login_roaming::advance($claims, $ip, $user_agent);
		}
		catch (persistent_login_roaming_exception | \Random\RandomException $e) {
			throw new persistent_login_session_roaming_exception($claims['sub'], $e);
		}

		$salt = $claims['audit_salt'] ?? null;
		return array(
			'user' => $claims['sub'],
			'host' => $claims['host'],
			'encrypted_password' => $claims['pwd'],
			'issued_at' => $claims['iat'],
			'expires' => $claims['exp'],
			'roaming' => $roaming,
			'rotated' => $roaming['roam_rtok'] !== $claims['roam_rtok'],
			'audit_salt' => is_string($salt) && preg_match('/\A[0-9a-f]{64}\z/', $salt) ? $salt : null,
		);
	}

	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		int $expires,
		mixed $ip,
		mixed $user_agent,
		?array $roaming = null,
		?string $audit_salt = null
	): string {
		return $this->jwt->encode(array(
			'sub' => $user,
			'host' => $host,
			'pwd' => $encrypted_password,
			'exp' => $expires,
		) + ($audit_salt === null ? array() : array('audit_salt' => $audit_salt))
			+ ($roaming ?? persistent_login_roaming::initialize($ip, $user_agent)));
	}
}
