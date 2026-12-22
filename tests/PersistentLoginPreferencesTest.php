<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_preferences.php';

class PersistentLoginPreferencesTest extends TestCase
{
	private function preferences(bool $debug, bool $stateful): persistent_login_preferences
	{
		return new persistent_login_preferences(fn (string $name) => "<$name>", $debug, $stateful);
	}

	public function testSectionRequiresDebugAndRevokeAllAlsoStateful(): void
	{
		foreach (array(array(false, false, false, false), array(false, true, false, false),
			array(true, false, true, false), array(true, true, true, true)) as [$debug, $stateful, $enabled, $revoke_all]
		) {
			$preferences = $this->preferences($debug, $stateful);
			$this->assertSame($enabled, $preferences->is_enabled());
			$this->assertSame($revoke_all, $preferences->shows_revoke_all());
		}
		$this->assertSame(array('id' => 'plogin_persistent_login', 'section' => '<plogin_preferences>'),
			$this->preferences(true, true)->section());
	}

	public function testDebugShowsEscapedDetails(): void
	{
		$client_id = (new UUIDv7())->create(new DateTimeImmutable('@1700000000'));
		$remembered = new persistent_login_remembered('alice', 'h', 'p', 1700000100, 1700000200,
			array(), false, $client_id);
		$preferences = $this->preferences(true, false);
		$this->assertTrue($preferences->shows_details());
		$block = $preferences->block($remembered);
		$this->assertArrayNotHasKey('plogin_revoke_all', $block['options']);

		$this->assertSame('&lt;plogin_preferences&gt;', $block['name']);
		$this->assertSame(array('plogin_client_id', 'plogin_client_created', 'plogin_renewed_time', 'plogin_expire_time'),
			array_keys($block['options']));
		$this->assertSame($client_id->toString(), $block['options']['plogin_client_id']['content']);
		$this->assertSame(UUIDv7::format_time(new DateTimeImmutable('@1700000100')),
			$block['options']['plogin_renewed_time']['content']);
		$this->assertSame(UUIDv7::format_time(new DateTimeImmutable('@1700000200')),
			$block['options']['plogin_expire_time']['content']);

		$unavailable = $preferences->block(null)['options'];
		$this->assertSame('&lt;plogin_client_id_unavailable&gt;', $unavailable['plogin_client_id']['content']);
		$this->assertSame('&lt;plogin_expire_time_unavailable&gt;', $unavailable['plogin_expire_time']['content']);
	}

	public function testDebugAndStatefulAddTheRevokeAllButton(): void
	{
		$this->assertSame(array(), $this->preferences(false, true)->block(null)['options']);
		$options = $this->preferences(true, true)->block(null)['options'];
		$this->assertSame(array('plogin_client_id', 'plogin_client_created', 'plogin_renewed_time',
			'plogin_expire_time', 'plogin_revoke_all'), array_keys($options));
		$this->assertSame('<button type="button" class="button" id="plogin-revoke-all">&lt;plogin_revoke_all&gt;</button>',
			$options['plogin_revoke_all']['content']);
	}
}
