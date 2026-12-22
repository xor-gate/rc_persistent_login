<?php

/**
 * IMAP endpoint normalization and checks, using the same normalization as
 * Roundcube's login (rcube_utils::parse_host() and parse_host_uri()).
 */
final class persistent_login_imap_endpoint
{
	/** @return array{host: string, ssl: string|false, port: int}|null */
	public static function normalize(string $endpoint): ?array
	{
		if ($endpoint === '' || strpbrk($endpoint, "\r\n\0") !== false) {
			return null;
		}

		$uri = rcube_utils::parse_host($endpoint);
		if (!$uri) {
			return null;
		}

		[$host, $scheme, $port] = rcube_utils::parse_host_uri($uri, 143, 993);
		if (!is_string($host) || $host === '' || strpbrk($host, "/@\r\n\0") !== false) {
			return null;
		}
		$scheme = is_string($scheme) ? strtolower($scheme) : null;
		if ($scheme !== null && !in_array($scheme, array('ssl', 'imaps', 'tls', 'tcp'), true)) {
			return null;
		}
		$ssl = in_array($scheme, array('ssl', 'imaps', 'tls'), true) ? $scheme : false;
		return array(
			'host' => strtolower(rcube_utils::idn_to_ascii($host)),
			'ssl' => $ssl,
			'port' => (int) $port,
		);
	}

	/**
	 * Whether the endpoint matches Roundcube's configured "imap_host" (string,
	 * list or host => label map). An empty configuration allows any host.
	 */
	public static function is_allowed(string $endpoint, mixed $configured): bool
	{
		$target = self::normalize($endpoint);
		if ($target === null) {
			return false;
		}
		if ($configured === null || $configured === '' || $configured === array()) {
			return true;
		}

		$candidates = array();
		if (is_string($configured)) {
			$candidates[] = $configured;
		}
		elseif (is_array($configured)) {
			foreach ($configured as $key => $value) {
				$candidate = is_string($key) ? $key : $value;
				if (is_string($candidate) && $candidate !== '') {
					$candidates[] = $candidate;
				}
			}
		}

		foreach ($candidates as $candidate) {
			if ($target === self::normalize($candidate)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Compares a remembered login with the active Roundcube session.
	 *
	 * @param array $session Roundcube session values (username, storage_host, storage_ssl, storage_port)
	 * @return string|null the mismatch reason, or null when the login matches
	 */
	public static function active_login_mismatch(string $username, string $endpoint, array $session): ?string
	{
		$target = self::normalize($endpoint);
		if ($target === null) {
			return 'invalid IMAP host';
		}

		$session_host = $session['storage_host'] ?? null;
		if ($username !== ($session['username'] ?? null)
			|| !is_string($session_host)
			|| $target['host'] !== strtolower(rcube_utils::idn_to_ascii($session_host))
			|| $target['ssl'] !== ($session['storage_ssl'] ?? null)
			|| $target['port'] !== ($session['storage_port'] ?? null)
		) {
			return 'active login does not match';
		}
		return null;
	}
}
