<?php

// UUID version 7 (RFC 9562): 48-bit big-endian Unix timestamp in milliseconds,
// 4-bit version, 12 random bits, 2-bit variant and 62 random bits.
class UUIDv7
{
	private const MAX_UNIX_MS = 0xFFFFFFFFFFFF;
	private const PATTERN = '/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/i';
	private const DISPLAY_FORMAT = 'l, j F, H:i:s';

	public static function create(?DateTimeInterface $time = null): string
	{
		$unix_ms = (int) ($time ?? new DateTimeImmutable('now'))->format('Uv');
		if ($unix_ms < 0 || $unix_ms > self::MAX_UNIX_MS) {
			throw new InvalidArgumentException('UUIDv7 timestamp out of range');
		}

		$bytes = substr(pack('J', $unix_ms), 2) . random_bytes(10);
		$bytes[6] = chr((ord($bytes[6]) & 0x0F) | 0x70);
		$bytes[8] = chr((ord($bytes[8]) & 0x3F) | 0x80);

		$hex = bin2hex($bytes);

		return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-'
			. substr($hex, 16, 4) . '-' . substr($hex, 20, 12);
	}

	// Returns the creation time in UTC with millisecond precision.
	public static function decode(string $uuid): DateTimeImmutable
	{
		if (!preg_match(self::PATTERN, $uuid)) {
			throw new InvalidArgumentException('invalid UUIDv7');
		}

		$unix_ms = hexdec(substr($uuid, 0, 8) . substr($uuid, 9, 4));
		$time = DateTimeImmutable::createFromFormat('U.v',
			sprintf('%d.%03d', intdiv($unix_ms, 1000), $unix_ms % 1000));

		return $time->setTimezone(new DateTimeZone('UTC'));
	}

	// Formats the creation time as e.g. "Tuesday, 22 February, 19:22:22",
	// in the given timezone or PHP's default timezone.
	public static function format(string $uuid, ?DateTimeZone $timezone = null): string
	{
		$timezone ??= new DateTimeZone(date_default_timezone_get());

		return self::decode($uuid)->setTimezone($timezone)->format(self::DISPLAY_FORMAT);
	}
}
