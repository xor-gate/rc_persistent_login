<?php

class persistent_login_roaming_exception extends RuntimeException
{
}

class persistent_login_roaming
{
	public static function initialize(mixed $ip, mixed $user_agent): array
	{
		return array(
			'roam_ipcurrent' => self::normalize_ip($ip),
			'roam_ipprevious' => null,
			'roam_ua_hash' => self::user_agent_hash($user_agent),
			'roam_rtok' => self::new_token(),
		);
	}

	public static function advance(array $claims, mixed $ip, mixed $user_agent): array
	{
		if (!isset($claims['roam_ipcurrent'], $claims['roam_ua_hash'], $claims['roam_rtok'])
			|| !array_key_exists('roam_ipprevious', $claims)
			|| !self::is_hex_digest($claims['roam_ua_hash'])
			|| !self::is_hex_digest($claims['roam_rtok'])
		) {
			throw new persistent_login_roaming_exception('missing or invalid roaming claims');
		}

		$current = self::normalize_ip($claims['roam_ipcurrent']);
		$previous = $claims['roam_ipprevious'] === null ? null : self::normalize_ip($claims['roam_ipprevious']);
		if ($current === $previous) {
			throw new persistent_login_roaming_exception('roaming addresses must differ');
		}
		if (!hash_equals($claims['roam_ua_hash'], self::user_agent_hash($user_agent))) {
			throw new persistent_login_roaming_exception('roaming User-Agent mismatch');
		}
		$ip = self::normalize_ip($ip);
		$changed = $ip !== $current;

		return array(
			'roam_ipcurrent' => $ip,
			'roam_ipprevious' => $changed ? $current : $previous,
			'roam_ua_hash' => $claims['roam_ua_hash'],
			'roam_rtok' => $changed ? self::new_token() : $claims['roam_rtok'],
		);
	}

	private static function normalize_ip(mixed $ip): string
	{
		if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
			throw new persistent_login_roaming_exception('invalid roaming IP address');
		}
		return inet_ntop(inet_pton($ip));
	}

	private static function user_agent_hash(mixed $user_agent): string
	{
		if (!is_string($user_agent) || trim($user_agent) === '') {
			throw new persistent_login_roaming_exception('missing roaming User-Agent');
		}
		return hash('sha256', $user_agent);
	}

	private static function is_hex_digest(mixed $value): bool
	{
		return is_string($value) && preg_match('/\A[0-9a-f]{64}\z/', $value) === 1;
	}

	private static function new_token(): string
	{
		return bin2hex(random_bytes(32));
	}
}
