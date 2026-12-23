<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_session.php';

class PersistentLoginSessionTest extends TestCase
{
	private int $now;

	protected function setUp(): void
	{
		$this->now = time();
	}

	private function jwt(): persistent_login_jwt
	{
		return new persistent_login_jwt(
			'test-session-secret-0123456789abcdef', 'rc_persistent_login', 'rc_persistent_login/auth',
			0, fn () => $this->now);
	}

	public function testResumesExistingCookieAndReissuesWithRotatedState(): void
	{
		$jwt = $this->jwt();
		$session = new persistent_login_session($jwt, 2);
		$roaming = persistent_login_roaming::initialize('192.0.2.10');
		$token = $jwt->encode(array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org', 'pwd' => 'enc:password',
			'exp' => $this->now + 120,
			'client_id' => (new UUIDv7())->create(new DateTimeImmutable('@' . $this->now))->toString(),
		) + $roaming);

		$remembered = $session->resume($token, '2001:db8::10');
		$this->assertSame('alice@example.org', $remembered->user);
		$this->assertSame('imap.example.org', $remembered->host);
		$this->assertSame('enc:password', $remembered->encrypted_password);
		$this->assertSame($this->now + 120, $remembered->expires);
		$this->assertTrue($remembered->rotated);
		$this->assertNull($remembered->state_token);
		$this->assertFalse($remembered->grace);

		$this->now += 60;
		$renewed = $session->issue($remembered->user, $remembered->host, $remembered->encrypted_password,
			'2001:db8::10', previous: $remembered);
		$this->assertSame($remembered->client_id, $renewed->client_id);
		$this->assertSame($remembered->expires, $renewed->expires);
		$claims = $jwt->decode($renewed->token);
		$this->assertSame($remembered->expires, $claims['exp']);
		$this->assertSame($this->now, $claims['iat']);
		$this->assertSame($remembered->client_id->toString(), $claims['client_id']);
		$this->assertSame('192.0.2.10', $claims['roam_ipprevious']);
		$this->assertSame('2001:db8::10', $claims['roam_ipcurrent']);
		$this->assertNotSame($roaming['roam_rtok'], $claims['roam_rtok']);
		$this->assertEquals(new persistent_login_remembered($remembered->user, $remembered->host,
			$remembered->encrypted_password, $this->now, $remembered->expires, $remembered->roaming, false,
			$remembered->client_id), $session->resume($renewed->token, '2001:db8::10'));
	}

	public function testIssueAddsExtraClaimsAndExposesStateToken(): void
	{
		$jwt = $this->jwt();
		$session = new persistent_login_session($jwt);
		$issued = $session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10',
			extra_claims: array('st_tok' => str_repeat('ab', 32)));
		$this->assertSame(str_repeat('ab', 32), $session->resume($issued->token, '192.0.2.10')->state_token);
		$this->assertFalse($session->is_stateful());
		$this->assertSame(0, $session->revoke_user(42));
	}

	public function testFreshCookieExpiresBeforeRoamingValidation(): void
	{
		$session = new persistent_login_session($this->jwt(), 1);
		$token = $session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10',
			previous: $this->previous((new UUIDv7())->create(new DateTimeImmutable('@' . $this->now))))->token;
		$this->assertNull($session->resume($token, '192.0.2.10')->roaming['roam_ipprevious']);

		$this->now += 60;
		$this->expectException(persistent_login_jwt_exception::class);
		$this->expectExceptionMessage('token expired');
		$session->resume($token, '192.0.2.20');
	}

	#[DataProvider('invalidCredentialClaims')]
	public function testRejectsInvalidCredentialClaims(array $claims): void
	{
		$jwt = $this->jwt();
		$token = $jwt->encode(array(
			'sub' => 'alice', 'exp' => $this->now + 60,
			'client_id' => (new UUIDv7())->create(new DateTimeImmutable('@' . $this->now))->toString(),
		) + $claims);
		$this->expectException(persistent_login_jwt_exception::class);
		(new persistent_login_session($jwt))->resume($token, '192.0.2.10');
	}

	public function testRejectsCookieWithoutValidClientId(): void
	{
		$jwt = $this->jwt();
		$token = $jwt->encode(array(
			'sub' => 'alice', 'host' => 'imap.example.org', 'pwd' => 'enc:password',
			'exp' => $this->now + 60, 'client_id' => 'invalid',
		) + persistent_login_roaming::initialize('192.0.2.10'));
		$this->expectException(persistent_login_jwt_subject_exception::class);
		(new persistent_login_session($jwt))->resume($token, '192.0.2.10');
	}

	public function testRejectsClientIdTimestampInTheFuture(): void
	{
		$jwt = $this->jwt();
		$token = $jwt->encode(array(
			'sub' => 'alice', 'host' => 'imap.example.org', 'pwd' => 'enc:password',
			'exp' => $this->now + 60,
			'client_id' => (new UUIDv7())->create(new DateTimeImmutable('@' . ($this->now + 60)))->toString(),
		) + persistent_login_roaming::initialize('192.0.2.10'));
		$this->expectException(persistent_login_jwt_subject_exception::class);
		$this->expectExceptionMessage('client ID timestamp is in the future');
		(new persistent_login_session($jwt))->resume($token, '192.0.2.10');
	}

	public function testRejectsCookiePastAbsoluteLifetime(): void
	{
		$expire_time_min = 1440;
		$created_at = new DateTimeImmutable('@' . ($this->now - $expire_time_min * 60 - 1));
		$jwt = $this->jwt();
		$token = $jwt->encode(array(
			'sub' => 'alice', 'host' => 'imap.example.org', 'pwd' => 'enc:password',
			'exp' => $this->now + 60,
			'client_id' => (new UUIDv7())->create($created_at)->toString(),
		) + persistent_login_roaming::initialize('192.0.2.10'));
		$this->expectException(persistent_login_jwt_expired_exception::class);
		$this->expectExceptionMessage('absolute token lifetime exceeded');
		(new persistent_login_session($jwt, $expire_time_min))->resume($token, '192.0.2.10');
	}

	public function testIssueRejectsClientIdPastAbsoluteLifetime(): void
	{
		$client_id = (new UUIDv7())->create(new DateTimeImmutable('@' . (time() - 61)));
		$this->expectException(persistent_login_jwt_exception::class);
		$this->expectExceptionMessage('absolute token lifetime exceeded');
		(new persistent_login_session($this->jwt(), 1))->issue(
			'alice', 'imap.example.org', 'enc:password', '192.0.2.10', previous: $this->previous($client_id));
	}

	private function previous(UUIDv7 $client_id): persistent_login_remembered
	{
		return new persistent_login_remembered('alice', 'imap.example.org', 'enc:password', $this->now, $this->now,
			persistent_login_roaming::initialize('192.0.2.10'), false, $client_id);
	}

	public static function invalidCredentialClaims(): array
	{
		return array(
			'missing host' => array(array('pwd' => 'enc:password')),
			'non-string password' => array(array('host' => 'imap.example.org', 'pwd' => array())),
		);
	}
}
