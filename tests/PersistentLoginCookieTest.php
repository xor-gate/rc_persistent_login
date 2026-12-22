<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginCookieTest extends TestCase
{
	private array $sent = array();

	protected function setUp(): void
	{
		$_COOKIE = array();
		$this->sent = array();
	}

	private function cookie(bool $result = true): persistent_login_cookie
	{
		return new persistent_login_cookie('__Host-plogin', function (string $name, string $value, array $options) use ($result) {
			$this->sent[] = array($name, $value, $options);
			return $result;
		});
	}

	public function testValueRequiresNonEmptyString(): void
	{
		$cookie = $this->cookie();
		$this->assertNull($cookie->value());
		$this->assertFalse($cookie->is_available());

		foreach (array('', array('x')) as $invalid) {
			$_COOKIE['__Host-plogin'] = $invalid;
			$this->assertNull($cookie->value());
		}

		$_COOKIE['__Host-plogin'] = 'token';
		$this->assertSame('token', $cookie->value());
		$this->assertTrue($cookie->is_available());
	}

	public function testSetUsesHostPrefixCompatibleOptions(): void
	{
		$this->assertTrue($this->cookie()->set('token', 1234));
		$this->assertSame(array(array('__Host-plogin', 'token', array(
			'expires' => 1234, 'path' => '/', 'secure' => true, 'httponly' => true,
			'samesite' => session_get_cookie_params()['samesite'],
		))), $this->sent);
	}

	public function testRemoveExpiresTheCookieAndReportsFailure(): void
	{
		$this->assertTrue($this->cookie()->remove());
		$this->assertSame('', $this->sent[0][1]);
		$this->assertLessThan(time(), $this->sent[0][2]['expires']);
		$this->assertFalse($this->cookie(false)->remove());
	}
}
