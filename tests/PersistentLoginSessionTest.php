<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_session.php';

class PersistentLoginSessionTest extends TestCase
{
	private int $now = 1700000000;

	private function jwt(): persistent_login_jwt
	{
		return new persistent_login_jwt(
			'test-session-secret-0123456789abcdef', 'rc_persistent_login', 'rc_persistent_login/auth',
			0, fn () => $this->now);
	}

	public function testResumesExistingCookieAndReissuesWithRotatedState(): void
	{
		$jwt = $this->jwt();
		$session = new persistent_login_session($jwt);
		$roaming = persistent_login_roaming::initialize('192.0.2.10', 'Browser/1');
		$token = $jwt->encode(array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org', 'pwd' => 'enc:password',
			'exp' => $this->now + 60,
		) + $roaming);

		$remembered = $session->resume($token, '2001:db8::10', 'Browser/1');
		$this->assertSame('alice@example.org', $remembered['user']);
		$this->assertSame('imap.example.org', $remembered['host']);
		$this->assertSame('enc:password', $remembered['encrypted_password']);
		$this->assertSame($this->now + 60, $remembered['expires']);
		$this->assertTrue($remembered['rotated']);

		$expires = $this->now + 120;
		$renewed = $session->issue($remembered['user'], $remembered['host'], $remembered['encrypted_password'],
			$expires, '2001:db8::10', 'Browser/1', $remembered['roaming']);
		$claims = $jwt->decode($renewed);
		$this->assertSame($expires, $claims['exp']);
		$this->assertSame('192.0.2.10', $claims['roam_ipprevious']);
		$this->assertSame('2001:db8::10', $claims['roam_ipcurrent']);
		$this->assertNotSame($roaming['roam_rtok'], $claims['roam_rtok']);
		$remembered['rotated'] = false;
		$remembered['expires'] = $expires;
		$this->assertSame($remembered, $session->resume($renewed, '2001:db8::10', 'Browser/1'));
	}

	public function testFreshCookieExpiresBeforeRoamingValidation(): void
	{
		$session = new persistent_login_session($this->jwt());
		$token = $session->issue('alice', 'imap.example.org', 'enc:password',
			$this->now + 60, '192.0.2.10', 'Browser/1');
		$this->assertNull($session->resume($token, '192.0.2.10', 'Browser/1')['roaming']['roam_ipprevious']);

		$this->now += 60;
		$this->expectException(persistent_login_jwt_exception::class);
		$this->expectExceptionMessage('token expired');
		$session->resume($token, '192.0.2.20', 'Browser/2');
	}

	#[DataProvider('invalidCredentialClaims')]
	public function testRejectsInvalidCredentialClaims(array $claims): void
	{
		$jwt = $this->jwt();
		$token = $jwt->encode(array('sub' => 'alice', 'exp' => $this->now + 60) + $claims);
		$this->expectException(persistent_login_jwt_exception::class);
		(new persistent_login_session($jwt))->resume($token, '192.0.2.10', 'Browser/1');
	}

	public static function invalidCredentialClaims(): array
	{
		return array(
			'missing host' => array(array('pwd' => 'enc:password')),
			'non-string password' => array(array('host' => 'imap.example.org', 'pwd' => array())),
		);
	}
}
