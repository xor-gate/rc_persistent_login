<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginConfigTest extends TestCase
{
	private const SECRET = 'config-secret-0123456789abcdefghijklmn';

	private function config(array $values): persistent_login_config
	{
		$config = new rcube_config_stub();
		$config->values = $values;
		return persistent_login_config::from_rcube_config($config);
	}

	public function testDefaults(): void
	{
		$config = $this->config(array('plogin_secret' => self::SECRET));
		$this->assertSame(1440, $config->refresh_time_min);
		$this->assertSame(43200, $config->expire_time_min);
		$this->assertSame('__Host-plogin', $config->cookie_name);
		$this->assertSame(self::SECRET, $config->secret);
		$this->assertFalse($config->debug_enabled);
		$this->assertFalse($config->stateful_enabled);
		$this->assertSame('', $config->audit_log);
	}

	public function testConfiguredValues(): void
	{
		$config = $this->config(array(
			'plogin_secret' => self::SECRET,
			'plogin_refresh_time_min' => '30',
			'plogin_expire_time_min' => 120,
			'plogin_cookie_name' => '__Host-remember',
			'plogin_stateful_enable' => true,
			'plogin_audit_log' => array('/var/log/a.jsonl'),
		));
		$this->assertSame(30, $config->refresh_time_min);
		$this->assertSame(120, $config->expire_time_min);
		$this->assertSame('__Host-remember', $config->cookie_name);
		$this->assertTrue($config->stateful_enabled);
		$this->assertSame(array('/var/log/a.jsonl'), $config->audit_log);
	}

	#[DataProvider('invalidMinutes')]
	public function testInvalidMinutesFallBackToDefaults(mixed $refresh, mixed $expire, int $expected_refresh, int $expected_expire): void
	{
		$config = $this->config(array('plogin_refresh_time_min' => $refresh, 'plogin_expire_time_min' => $expire));
		$this->assertSame($expected_refresh, $config->refresh_time_min);
		$this->assertSame($expected_expire, $config->expire_time_min);
	}

	public static function invalidMinutes(): array
	{
		return array(
			'invalid refresh' => array('abc', 2000, 1440, 2000),
			'invalid refresh below expire default' => array('abc', 120, 1440, 43200),
			'invalid expire' => array(30, 0, 30, 43200),
			'expire above maximum' => array(30, persistent_login_config::MAX_EXPIRE_TIME_MIN + 1, 30, 43200),
			'refresh equals expire' => array(60, 60, 1440, 43200),
			'refresh above expire' => array(61, 60, 1440, 43200),
		);
	}

	public function testDebugOverridesOnlyTheRefreshTime(): void
	{
		$config = $this->config(array(
			'plogin_debug_enable' => true, 'plogin_refresh_time_min' => 30, 'plogin_expire_time_min' => 90,
		));
		$this->assertTrue($config->debug_enabled);
		$this->assertSame(1, $config->refresh_time_min);
		$this->assertSame(90, $config->expire_time_min);
	}

	#[DataProvider('nonBooleanTrue')]
	public function testFlagsRequireBooleanTrue(mixed $value): void
	{
		$config = $this->config(array('plogin_debug_enable' => $value, 'plogin_stateful_enable' => $value));
		$this->assertFalse($config->debug_enabled);
		$this->assertFalse($config->stateful_enabled);
	}

	public static function nonBooleanTrue(): array
	{
		return array('string' => array('true'), 'integer' => array(1), 'null' => array(null));
	}

	#[DataProvider('invalidCookieNames')]
	public function testInvalidCookieNameFallsBackToDefault(mixed $name): void
	{
		$this->assertSame('__Host-plogin', $this->config(array('plogin_cookie_name' => $name))->cookie_name);
	}

	public static function invalidCookieNames(): array
	{
		return array(
			'empty' => array(''), 'double underscore' => array('__secure'), 'space' => array('a b'),
			'array' => array(array('x')), 'only prefix' => array('__Host-'),
		);
	}

	#[DataProvider('invalidSecrets')]
	public function testInvalidSecretIsNull(mixed $secret): void
	{
		$this->assertNull($this->config(array('plogin_secret' => $secret))->secret);
	}

	public static function invalidSecrets(): array
	{
		return array('missing' => array(''), 'too short' => array(str_repeat('x', 31)), 'not a string' => array(array()));
	}
}
