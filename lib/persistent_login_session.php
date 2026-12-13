<?php

require_once __DIR__ . '/persistent_login_jwt.php';
require_once __DIR__ . '/persistent_login_roaming.php';

class persistent_login_session
{
	public function __construct(private persistent_login_jwt $jwt)
	{
	}

	/** @return array{user: string, host: string, encrypted_password: string, roaming: array} */
	public function resume(string $token, mixed $ip, mixed $user_agent): array
	{
		$claims = $this->jwt->decode($token);
		if (!isset($claims['host'], $claims['pwd']) || !is_string($claims['host']) || !is_string($claims['pwd'])) {
			throw new persistent_login_jwt_exception('missing or invalid credential claims');
		}

		return array(
			'user' => $claims['sub'],
			'host' => $claims['host'],
			'encrypted_password' => $claims['pwd'],
			'roaming' => persistent_login_roaming::advance($claims, $ip, $user_agent),
		);
	}

	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		int $expires,
		mixed $ip,
		mixed $user_agent,
		?array $roaming = null
	): string {
		return $this->jwt->encode(array(
			'sub' => $user,
			'host' => $host,
			'pwd' => $encrypted_password,
			'exp' => $expires,
		) + ($roaming ?? persistent_login_roaming::initialize($ip, $user_agent)));
	}
}
