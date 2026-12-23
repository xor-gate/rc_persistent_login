<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginManagerTest extends TestCase
{
	private array $sent = array();
	private persistent_login_jwt $jwt;

	protected function setUp(): void
	{
		$_COOKIE = array();
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/1';
		$this->sent = array();
		$this->jwt = new persistent_login_jwt('manager-secret-0123456789abcdefghijklm', 'rc_persistent_login', 'rc_persistent_login/auth');
	}

	private function manager(bool $cookie_result = true): persistent_login_manager
	{
		return new persistent_login_manager(new persistent_login_session($this->jwt),
			new persistent_login_cookie('__Host-plogin', function (string $name, string $value, array $options) use ($cookie_result) {
				$this->sent[] = array($value, $options['expires']);
				return $cookie_result;
			}));
	}

	public function testWriteSetsCookieAtAbsoluteExpiryAndResumeReadsIt(): void
	{
		$manager = $this->manager();
		$issued = $manager->write('alice', 'imap.example.org', 'enc:password', 42, null);
		$this->assertSame(array(array($issued->token, $issued->expires)), $this->sent);

		$_COOKIE['__Host-plogin'] = $issued->token;
		$remembered = $manager->resume();
		$this->assertSame('alice', $remembered->user);
		$this->assertEquals($issued->client_id, $remembered->client_id);
	}

	public function testResumeWithoutCookieThrows(): void
	{
		$this->expectException(persistent_login_jwt_exception::class);
		$this->manager()->resume();
	}

	public function testWriteReportsCookieFailure(): void
	{
		$this->expectException(persistent_login_cookie_exception::class);
		$this->manager(false)->write('alice', 'imap.example.org', 'enc:password', 42, null);
	}

	public function testIsRefreshDue(): void
	{
		$now = 10000;
		$remembered = new persistent_login_remembered('alice', 'h', 'p', $now - 3600, $now + 60,
			array(), false, (new UUIDv7())->create());
		$this->assertTrue(persistent_login_manager::is_refresh_due($remembered, 60, $now));
		$this->assertFalse(persistent_login_manager::is_refresh_due($remembered, 61, $now));
		$this->assertFalse(persistent_login_manager::is_refresh_due($remembered->with_grace(), 60, $now));
		$this->assertFalse(persistent_login_manager::is_refresh_due($remembered, 60, $now + 60), 'expired');
	}
}
