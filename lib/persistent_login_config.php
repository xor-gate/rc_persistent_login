<?php

require_once __DIR__ . '/persistent_login_jwt.php';
require_once __DIR__ . '/persistent_login_session.php';

/**
 * Validated, read-only plugin configuration.
 *
 * Invalid values are logged and replaced by their defaults.
 */
final readonly class persistent_login_config
{
	// minimum token age (in minutes; 24 hours) before a keep-alive or refresh reissues it.
	public const DEFAULT_REFRESH_TIME_MIN = 1440;
	// absolute lifetime (in minutes; 30 days) from the UUIDv7 client ID creation time.
	public const DEFAULT_EXPIRE_TIME_MIN = persistent_login_session::DEFAULT_EXPIRE_TIME_MIN;
	public const MAX_EXPIRE_TIME_MIN = persistent_login_session::MAX_EXPIRE_TIME_MIN;
	// debug mode overrides the configured refresh time.
	public const DEBUG_REFRESH_TIME_MIN = 1;
	public const COOKIE_PREFIX = '__Host-';
	public const COOKIE_DEFAULT_NAME = 'plogin';

	public function __construct(
		public int $refresh_time_min,
		public int $expire_time_min,
		public string $cookie_name,
		public ?string $secret,
		public bool $debug_enabled,
		public bool $stateful_enabled,
		public mixed $audit_log
	) {
	}

	/**
	 * @param object $config any object with a Roundcube style get($name, $default) method
	 */
	public static function from_rcube_config(object $config): self
	{
		$get = fn (string $name, mixed $default = null): mixed => $config->get($name, $default);

		$debug = $get('plogin_debug_enable', false) === true;
		$refresh = self::minutes($get, 'plogin_refresh_time_min', self::DEFAULT_REFRESH_TIME_MIN, PHP_INT_MAX);
		$expire = self::minutes($get, 'plogin_expire_time_min', self::DEFAULT_EXPIRE_TIME_MIN, self::MAX_EXPIRE_TIME_MIN);
		if ($refresh >= $expire) {
			error_log('rc_persistent_login: "plogin_refresh_time_min" (' . $refresh
				. ') must be less than "plogin_expire_time_min" (' . $expire
				. '), using defaults of ' . self::DEFAULT_REFRESH_TIME_MIN . ' and '
				. self::DEFAULT_EXPIRE_TIME_MIN . ' minutes');
			$refresh = self::DEFAULT_REFRESH_TIME_MIN;
			$expire = self::DEFAULT_EXPIRE_TIME_MIN;
		}
		if ($debug) {
			$refresh = self::DEBUG_REFRESH_TIME_MIN;
		}

		$secret = $get('plogin_secret', '');
		if (!is_string($secret) || strlen($secret) < persistent_login_jwt::MIN_SECRET_LEN) {
			$secret = null;
		}

		return new self(
			$refresh,
			$expire,
			self::cookie_name($get('plogin_cookie_name', self::COOKIE_DEFAULT_NAME)),
			$secret,
			$debug,
			$get('plogin_stateful_enable', false) === true,
			$get('plogin_audit_log', '')
		);
	}

	private static function minutes(Closure $get, string $name, int $default, int $max): int
	{
		$value = filter_var($get($name, $default), FILTER_VALIDATE_INT,
			array('options' => array('min_range' => 1, 'max_range' => $max)));
		if ($value === false) {
			error_log('rc_persistent_login: invalid "' . $name . '", using default of ' . $default . ' minutes');
			return $default;
		}
		return $value;
	}

	private static function cookie_name(mixed $name): string
	{
		// Accept legacy full names such as "__Host-plogin"; the prefix is always added below.
		if (is_string($name) && stripos($name, self::COOKIE_PREFIX) === 0) {
			$name = substr($name, strlen(self::COOKIE_PREFIX));
		}
		if (!is_string($name) || !preg_match('/\A(?!__)[A-Za-z0-9_.-]+\z/', $name)) {
			error_log('rc_persistent_login: invalid "plogin_cookie_name", using ' . self::COOKIE_DEFAULT_NAME);
			$name = self::COOKIE_DEFAULT_NAME;
		}
		return self::COOKIE_PREFIX . $name;
	}
}
