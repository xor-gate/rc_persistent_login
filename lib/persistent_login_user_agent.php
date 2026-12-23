<?php

/**
 * Reduces a User-Agent string to a version-independent "<browser>/<os>"
 * family, so browser updates do not change it.
 */
final class persistent_login_user_agent
{
	public const UNKNOWN = 'other';

	public static function family(mixed $user_agent): string
	{
		if (!is_string($user_agent) || trim($user_agent) === '') {
			return self::UNKNOWN . '/' . self::UNKNOWN;
		}
		return self::browser($user_agent) . '/' . self::os($user_agent);
	}

	public static function os(string $user_agent): string
	{
		return match (true) {
			preg_match('/iPhone|iPad|iPod/', $user_agent) === 1 => 'ios',
			str_contains($user_agent, 'Android') => 'android',
			str_contains($user_agent, 'CrOS') => 'chromeos',
			str_contains($user_agent, 'Windows') => 'windows',
			preg_match('/Macintosh|Mac OS X/', $user_agent) === 1 => 'macos',
			str_contains($user_agent, 'Linux') => 'linux',
			default => self::UNKNOWN,
		};
	}

	// Order matters: Chromium-based browsers also contain "Chrome/" and "Safari/".
	public static function browser(string $user_agent): string
	{
		return match (true) {
			preg_match('/\bEdg(?:e|A|iOS)?\//', $user_agent) === 1 => 'edge',
			preg_match('/\bOPR\/|\bOPT\//', $user_agent) === 1 => 'opera',
			str_contains($user_agent, 'SamsungBrowser/') => 'samsung',
			preg_match('/\bFirefox\/|\bFxiOS\//', $user_agent) === 1 => 'firefox',
			preg_match('/\bChrome\/|\bCriOS\//', $user_agent) === 1 => 'chrome',
			str_contains($user_agent, 'Safari/') && str_contains($user_agent, 'Version/') => 'safari',
			default => self::UNKNOWN,
		};
	}
}
