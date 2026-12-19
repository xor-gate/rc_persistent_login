<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_uuid_v7.php';

class PersistentLoginUuidV7Test extends TestCase
{
	// Test vector from RFC 9562, appendix A.6.
	private const RFC_VECTOR = '017f22e2-79b0-7cc3-98c4-dc0c0c07398f';

	public function testCreateReturnsSelfWithTimestampVersionAndVariant(): void
	{
		$time = new DateTimeImmutable('2022-02-22 19:22:22.123', new DateTimeZone('UTC'));
		$uuid = new UUIDv7();

		$this->assertSame($uuid, $uuid->create($time));
		$this->assertMatchesRegularExpression(
			'/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', $uuid->toString());
		$this->assertStringStartsWith('017f22e2-7a2b-7', $uuid->toString());
		$this->assertSame($uuid->toString(), (string) $uuid);
		$this->assertEquals($time, $uuid->time());
		$this->assertNotSame($uuid->toString(), (new UUIDv7())->create($time)->toString());

		$decoded = new UUIDv7();
		$this->assertTrue($decoded->decode($uuid->toString()));
		$this->assertEquals($time, $decoded->time());
	}

	public function testDecodeCachesLowercaseUuidAndUtcTime(): void
	{
		$uuid = new UUIDv7();

		$this->assertTrue($uuid->decode(strtoupper(self::RFC_VECTOR)));
		$this->assertSame(self::RFC_VECTOR, $uuid->toString());
		$this->assertSame('2022-02-22T19:22:22.000+00:00', $uuid->time()->format('Y-m-d\TH:i:s.vP'));
	}

	public function testFormatUsesCachedOrGivenUuidAndTimezone(): void
	{
		$uuid = new UUIDv7();
		$this->assertNull($uuid->format());
		$this->assertSame('Tuesday, 22 February, 19:22:22', $uuid->format(self::RFC_VECTOR, new DateTimeZone('UTC')));
		$this->assertSame('Tuesday, 22 February, 20:22:22', $uuid->format(timezone: new DateTimeZone('Europe/Amsterdam')));

		$default = date_default_timezone_get();
		try {
			date_default_timezone_set('Asia/Tokyo');
			$this->assertSame('Wednesday, 23 February, 04:22:22', $uuid->format());
		}
		finally {
			date_default_timezone_set($default);
		}

		$this->assertNull($uuid->format('not-a-uuid'));
		$this->assertNull($uuid->format());
	}

	#[RequiresPhpExtension('intl')]
	public function testFormatLocalizesDayAndMonthNames(): void
	{
		$uuid = new UUIDv7();
		$utc = new DateTimeZone('UTC');

		$this->assertSame('dinsdag, 22 februari, 19:22:22', $uuid->format(self::RFC_VECTOR, $utc, 'nl_NL'));
		$this->assertSame('Tuesday, 22 February, 19:22:22', $uuid->format(timezone: $utc, locale: 'en_US'));
		$this->assertSame('Tuesday, 22 February, 19:22:22', $uuid->format(timezone: $utc, locale: ''));
		$this->assertNull($uuid->format('not-a-uuid', $utc, 'nl_NL'));
	}

	public static function invalidUuids(): array
	{
		return array(
			'version 4' => array('017f22e2-79b0-4cc3-98c4-dc0c0c07398f'),
			'wrong variant' => array('017f22e2-79b0-7cc3-08c4-dc0c0c07398f'),
			'no hyphens' => array('017f22e279b07cc398c4dc0c0c07398f'),
			'trailing newline' => array(self::RFC_VECTOR . "\n"),
			'empty' => array(''),
			'not a string' => array(array(self::RFC_VECTOR)),
			'null' => array(null),
		);
	}

	#[DataProvider('invalidUuids')]
	public function testDecodeReturnsFalseAndClearsCacheForInvalidUuid(mixed $invalid): void
	{
		$uuid = new UUIDv7();
		$this->assertTrue($uuid->decode(self::RFC_VECTOR));

		$this->assertFalse($uuid->decode($invalid));
		$this->assertNull($uuid->toString());
		$this->assertNull($uuid->time());
		$this->assertSame('', (string) $uuid);
	}

	public function testCreateRejectsTimeBeforeEpoch(): void
	{
		$this->expectException(InvalidArgumentException::class);
		(new UUIDv7())->create(new DateTimeImmutable('1969-12-31 23:59:59', new DateTimeZone('UTC')));
	}
}
