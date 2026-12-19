<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_uuid_v7.php';

class PersistentLoginUuidV7Test extends TestCase
{
	// Test vector from RFC 9562, appendix A.6.
	private const RFC_VECTOR = '017f22e2-79b0-7cc3-98c4-dc0c0c07398f';

	public function testCreateEncodesTimestampVersionAndVariant(): void
	{
		$time = new DateTimeImmutable('2022-02-22 19:22:22.123', new DateTimeZone('UTC'));
		$uuid = UUIDv7::create($time);

		$this->assertMatchesRegularExpression(
			'/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', $uuid);
		$this->assertStringStartsWith('017f22e2-7a2b-7', $uuid);
		$this->assertEquals($time, UUIDv7::decode($uuid));
		$this->assertNotSame($uuid, UUIDv7::create($time));
	}

	public function testDecodeRfcVectorAsUtcDateTime(): void
	{
		$time = UUIDv7::decode(strtoupper(self::RFC_VECTOR));

		$this->assertSame('2022-02-22T19:22:22.000+00:00', $time->format('Y-m-d\TH:i:s.vP'));
	}

	public function testFormatUsesRequestedOrDefaultTimezone(): void
	{
		$this->assertSame('Tuesday, 22 February, 19:22:22',
			UUIDv7::format(self::RFC_VECTOR, new DateTimeZone('UTC')));
		$this->assertSame('Tuesday, 22 February, 20:22:22',
			UUIDv7::format(self::RFC_VECTOR, new DateTimeZone('Europe/Amsterdam')));

		$default = date_default_timezone_get();
		try {
			date_default_timezone_set('Asia/Tokyo');
			$this->assertSame('Wednesday, 23 February, 04:22:22', UUIDv7::format(self::RFC_VECTOR));
		}
		finally {
			date_default_timezone_set($default);
		}
	}

	public static function invalidUuids(): array
	{
		return array(
			'version 4' => array('017f22e2-79b0-4cc3-98c4-dc0c0c07398f'),
			'wrong variant' => array('017f22e2-79b0-7cc3-08c4-dc0c0c07398f'),
			'no hyphens' => array('017f22e279b07cc398c4dc0c0c07398f'),
			'trailing newline' => array(self::RFC_VECTOR . "\n"),
			'empty' => array(''),
		);
	}

	#[DataProvider('invalidUuids')]
	public function testDecodeRejectsInvalidUuid(string $uuid): void
	{
		$this->expectException(InvalidArgumentException::class);
		UUIDv7::decode($uuid);
	}

	public function testCreateRejectsTimeBeforeEpoch(): void
	{
		$this->expectException(InvalidArgumentException::class);
		UUIDv7::create(new DateTimeImmutable('1969-12-31 23:59:59', new DateTimeZone('UTC')));
	}
}
