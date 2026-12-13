<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_roaming.php';

class PersistentLoginRoamingTest extends TestCase
{
	public function testOnlyAnIpChangeRotatesTheToken(): void
	{
		$initial = persistent_login_roaming::initialize('2001:0DB8:0:0::1', 'Browser/1');
		$this->assertSame('2001:db8::1', $initial['roam_ipcurrent']);
		$this->assertNull($initial['roam_ipprevious']);
		$this->assertSame(hash('sha256', 'Browser/1'), $initial['roam_ua_hash']);
		$this->assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $initial['roam_rtok']);
		$this->assertSame($initial, persistent_login_roaming::advance($initial, '2001:db8::1', 'Browser/1'));

		$changed = persistent_login_roaming::advance($initial, '192.0.2.10', 'Browser/1');
		$this->assertSame('192.0.2.10', $changed['roam_ipcurrent']);
		$this->assertSame('2001:db8::1', $changed['roam_ipprevious']);
		$this->assertSame($initial['roam_ua_hash'], $changed['roam_ua_hash']);
		$this->assertNotSame($initial['roam_rtok'], $changed['roam_rtok']);
		$this->assertSame($changed, persistent_login_roaming::advance($changed, '192.0.2.10', 'Browser/1'));

		$returned = persistent_login_roaming::advance($changed, '2001:db8::1', 'Browser/1');
		$this->assertSame('2001:db8::1', $returned['roam_ipcurrent']);
		$this->assertSame('192.0.2.10', $returned['roam_ipprevious']);
		$this->assertNotSame($changed['roam_rtok'], $returned['roam_rtok']);
	}

	#[DataProvider('invalidTransitions')]
	public function testRejectsInvalidTransitions(array $overrides, ?string $missing_claim, mixed $ip, mixed $user_agent): void
	{
		$claims = $overrides + persistent_login_roaming::initialize('192.0.2.10', 'Browser/1');
		if ($missing_claim !== null) {
			unset($claims[$missing_claim]);
		}

		$this->expectException(persistent_login_roaming_exception::class);
		persistent_login_roaming::advance($claims, $ip, $user_agent);
	}

	public static function invalidTransitions(): array
	{
		return array(
			'changed agent on same network' => array(array(), null, '192.0.2.10', 'Browser/2'),
			'changed agent on new network' => array(array(), null, '192.0.2.20', 'Browser/2'),
			'missing agent' => array(array(), null, '192.0.2.10', null),
			'invalid request IP' => array(array(), null, '192.0.2.10, 192.0.2.20', 'Browser/1'),
			'missing previous IP claim' => array(array(), 'roam_ipprevious', '192.0.2.10', 'Browser/1'),
			'invalid previous IP claim' => array(array('roam_ipprevious' => array()), null, '192.0.2.10', 'Browser/1'),
			'invalid current IP claim' => array(array('roam_ipcurrent' => 'bad'), null, '192.0.2.10', 'Browser/1'),
			'invalid User-Agent hash' => array(array('roam_ua_hash' => array()), null, '192.0.2.10', 'Browser/1'),
			'invalid refresh token' => array(array('roam_rtok' => str_repeat('z', 64)), null, '192.0.2.10', 'Browser/1'),
		);
	}
}
