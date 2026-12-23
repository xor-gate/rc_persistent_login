<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_stateful_session.php';

class PersistentLoginStatefulSessionTest extends TestCase
{
	private const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0';
	private const FIREFOX_UPDATED = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0';
	private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

	private int $now;
	private persistent_login_memory_store $store;
	private persistent_login_stateful_session $session;

	protected function setUp(): void
	{
		$this->now = time();
		$this->store = new persistent_login_memory_store();
		$jwt = new persistent_login_jwt('stateful-secret-0123456789abcdefghijklm', 'rc_persistent_login',
			'rc_persistent_login/auth', 60, fn () => $this->now);
		$this->session = new persistent_login_stateful_session(new persistent_login_session($jwt), $this->store,
			fn () => $this->now);
	}

	private function login(string $user_agent = self::FIREFOX): persistent_login_issued
	{
		return $this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', $user_agent, 42);
	}

	private function rotate(persistent_login_issued $issued, string $user_agent = self::FIREFOX): persistent_login_issued
	{
		$remembered = $this->session->resume($issued->token, '192.0.2.10', $user_agent);
		return $this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', $user_agent, 42, $remembered);
	}

	public function testIssueStoresOnlyHashesAndBrowserFamily(): void
	{
		$issued = $this->login();
		$row = $this->store->rows[$issued->client_id->toString()];
		$state_token = $this->session->resume($issued->token, '192.0.2.10', self::FIREFOX)->state_token;

		$this->assertTrue($this->session->is_stateful());
		$this->assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $state_token);
		$this->assertSame(hash('sha256', $state_token), $row['token_hash']);
		$this->assertNull($row['previous_token_hash']);
		$this->assertSame(42, $row['user_id']);
		$this->assertSame('firefox/windows', $row['ua_family']);
		$this->assertSame($this->now, $row['created']);
		$this->assertSame($issued->expires, $row['expires']);
		$this->assertStringNotContainsString($state_token, serialize($this->store->rows));
	}

	public function testRotationKeepsClientAndExpiry(): void
	{
		$first = $this->login();
		$second = $this->rotate($first);

		$this->assertEquals($first->client_id, $second->client_id);
		$this->assertSame($first->expires, $second->expires);
		$row = $this->store->rows[$first->client_id->toString()];
		$this->assertSame($this->now, $row['rotated_at']);
		$this->assertNotNull($row['previous_token_hash']);
		$this->assertTrue($this->session->resume($second->token, '192.0.2.10', self::FIREFOX)->grace,
			'no second rotation inside the grace window');
		$this->now += persistent_login_stateful_session::GRACE_SECONDS + 1;
		$this->assertFalse($this->session->resume($second->token, '192.0.2.10', self::FIREFOX)->grace);
	}

	public function testPreviousTokenKeepsItsFullGraceWindowDuringRapidSignIns(): void
	{
		$first = $this->login();
		$second = $this->rotate($first);
		$this->now += 5;

		$current = $this->session->resume($second->token, '192.0.2.10', self::FIREFOX);
		$this->assertTrue($current->grace);
		$this->now += 1;
		$this->assertSame('alice', $this->session->resume($first->token, '192.0.2.10', self::FIREFOX)->user);
		$this->assertCount(1, $this->store->rows);

		$this->expectException(persistent_login_jwt_exception::class);
		$this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', self::FIREFOX, 42, $current);
	}

	public function testBrowserUpdateKeepsTheSession(): void
	{
		$issued = $this->login();
		$this->assertSame('alice', $this->session->resume($issued->token, '192.0.2.10', self::FIREFOX_UPDATED)->user);
	}

	public function testPreviousTokenIsAcceptedInsideTheGraceWindowWithoutRotation(): void
	{
		$first = $this->login();
		$this->rotate($first);
		$this->now += persistent_login_stateful_session::GRACE_SECONDS;

		$remembered = $this->session->resume($first->token, '192.0.2.10', self::FIREFOX);
		$this->assertTrue($remembered->grace);
		$this->expectException(persistent_login_jwt_exception::class);
		$this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', self::FIREFOX, 42, $remembered);
	}

	public function testPreviousTokenAfterTheGraceWindowIsAReplayAndRevokesTheClient(): void
	{
		$first = $this->login();
		$second = $this->rotate($first);
		$this->now += persistent_login_stateful_session::GRACE_SECONDS + 1;

		try {
			$this->session->resume($first->token, '192.0.2.10', self::FIREFOX);
			$this->fail('replay was not detected');
		}
		catch (persistent_login_replay_exception $e) {
			$this->assertSame('alice', $e->username);
			$this->assertEquals($first->client_id, $e->client_id);
		}
		$this->assertSame(array(), $this->store->rows);

		$this->expectException(persistent_login_stateful_exception::class);
		$this->expectExceptionMessage('unknown persistent login');
		$this->session->resume($second->token, '192.0.2.10', self::FIREFOX);
	}

	public function testOlderTokenIsAReplayEvenInsideTheGraceWindow(): void
	{
		$first = $this->login();
		$second = $this->rotate($first);
		$this->now += persistent_login_stateful_session::GRACE_SECONDS + 1;
		$this->rotate($second);

		$this->expectException(persistent_login_replay_exception::class);
		$this->session->resume($first->token, '192.0.2.10', self::FIREFOX);
	}

	public function testConcurrentRotationOfTheSameTokenFails(): void
	{
		$first = $this->login();
		$remembered = $this->session->resume($first->token, '192.0.2.10', self::FIREFOX);
		$this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', self::FIREFOX, 42, $remembered);

		$this->expectException(persistent_login_jwt_exception::class);
		$this->expectExceptionMessage('refresh token was already rotated');
		$this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', self::FIREFOX, 42, $remembered);
	}

	public function testBrowserFamilyMismatchRevokesTheClient(): void
	{
		$issued = $this->login();
		try {
			$this->session->resume($issued->token, '192.0.2.10', self::CHROME);
			$this->fail('browser mismatch was not detected');
		}
		catch (persistent_login_stateful_exception $e) {
			$this->assertNotInstanceOf(persistent_login_replay_exception::class, $e);
			$this->assertSame('browser mismatch', $e->getMessage());
		}
		$this->assertSame(array(), $this->store->rows);
	}

	public function testStatelessTokenIsRejected(): void
	{
		$stateless = new persistent_login_session(new persistent_login_jwt('stateful-secret-0123456789abcdefghijklm',
			'rc_persistent_login', 'rc_persistent_login/auth', 60, fn () => $this->now));
		$issued = $stateless->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10');

		$this->expectException(persistent_login_stateful_exception::class);
		$this->expectExceptionMessage('unknown persistent login');
		$this->session->resume($issued->token, '192.0.2.10', self::FIREFOX);
	}

	public function testNewSessionRequiresUserId(): void
	{
		$this->expectException(persistent_login_jwt_exception::class);
		$this->session->issue('alice', 'imap.example.org', 'enc:password', '192.0.2.10', self::FIREFOX);
	}

	public function testStoreFailureFailsClosed(): void
	{
		$issued = $this->login();
		$this->store->fail = true;

		$this->expectException(persistent_login_store_unavailable_exception::class);
		$this->session->resume($issued->token, '192.0.2.10', self::FIREFOX);
	}

	public function testNewSessionRemovesTheUsersExpiredRows(): void
	{
		$this->store->insert('expired', 42, str_repeat('a', 64), 'firefox/windows', $this->now - 10, $this->now - 1);
		$this->store->insert('other-user', 7, str_repeat('b', 64), 'firefox/windows', $this->now - 10, $this->now - 1);
		$this->login();

		$this->assertArrayNotHasKey('expired', $this->store->rows);
		$this->assertCount(2, $this->store->rows);
	}

	public function testRevokeAndRevokeUser(): void
	{
		$first = $this->login();
		$second = $this->login(self::CHROME);
		$this->store->insert('other-user', 7, str_repeat('b', 64), 'firefox/windows', $this->now, $this->now + 60);

		$this->session->revoke($first->client_id);
		$this->assertArrayNotHasKey($first->client_id->toString(), $this->store->rows);
		$this->assertSame(1, $this->session->revoke_user(42));
		$this->assertArrayNotHasKey($second->client_id->toString(), $this->store->rows);
		$this->assertArrayHasKey('other-user', $this->store->rows);
	}
}
