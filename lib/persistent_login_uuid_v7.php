<?php

// UUID version 7 (RFC 9562): 48-bit big-endian Unix timestamp in milliseconds,
// 4-bit version, 12 random bits, 2-bit variant and 62 random bits.
// An instance caches the last created or successfully decoded UUID and its time.
class UUIDv7 implements Stringable
{
	private const MAX_UNIX_MS = 0xFFFFFFFFFFFF;
	private const PATTERN = '/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/i';
	private const DISPLAY_FORMAT = 'l, j F, H:i:s';
	// ICU equivalent of DISPLAY_FORMAT.
	private const INTL_DISPLAY_PATTERN = 'EEEE, d MMMM, HH:mm:ss';

	private ?string $uuid = null;
	private ?DateTimeImmutable $time = null;

	public function create(?DateTimeInterface $time = null): static
	{
		$unix_ms = (int) ($time ?? new DateTimeImmutable('now'))->format('Uv');
		if ($unix_ms < 0 || $unix_ms > self::MAX_UNIX_MS) {
			throw new InvalidArgumentException('UUIDv7 timestamp out of range');
		}

		$bytes = substr(pack('J', $unix_ms), 2) . random_bytes(10);
		$bytes[6] = chr((ord($bytes[6]) & 0x0F) | 0x70);
		$bytes[8] = chr((ord($bytes[8]) & 0x3F) | 0x80);
		$hex = bin2hex($bytes);

		$this->uuid = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-'
			. substr($hex, 16, 4) . '-' . substr($hex, 20, 12);
		$this->time = self::time_from_unix_ms($unix_ms);
		return $this;
	}

	// On failure the cached UUID and time are cleared.
	public function decode(mixed $uuid): bool
	{
		if (!is_string($uuid) || !preg_match(self::PATTERN, $uuid)) {
			$this->uuid = null;
			$this->time = null;
			return false;
		}

		$this->uuid = strtolower($uuid);
		$this->time = self::time_from_unix_ms(hexdec(substr($uuid, 0, 8) . substr($uuid, 9, 4)));
		return true;
	}

	// Creation time in UTC with millisecond precision.
	public function time(): ?DateTimeImmutable
	{
		return $this->time;
	}

	// Formats the creation time as e.g. "Tuesday, 22 February, 19:22:22" in the
	// given timezone or PHP's default timezone. When $uuid is given it is decoded
	// first; returns null when there is no valid UUID. An optional $locale such as
	// Roundcube's "nl_NL" localizes day and month names via ext-intl, e.g.
	// "dinsdag, 22 februari, 19:22:22"; without ext-intl English is used.
	public function format(?string $uuid = null, ?DateTimeZone $timezone = null, ?string $locale = null): ?string
	{
		if ($uuid !== null && !$this->decode($uuid)) {
			return null;
		}
		return $this->time === null ? null : self::format_time($this->time, $timezone, $locale);
	}

	public static function format_time(DateTimeInterface $time, ?DateTimeZone $timezone = null, ?string $locale = null): string
	{
		$timezone ??= new DateTimeZone(date_default_timezone_get());
		if ($locale !== null && $locale !== '' && class_exists(IntlDateFormatter::class)) {
			try {
				$formatter = new IntlDateFormatter($locale, IntlDateFormatter::NONE, IntlDateFormatter::NONE,
					$timezone, IntlDateFormatter::GREGORIAN, self::INTL_DISPLAY_PATTERN);
				$formatted = $formatter->format($time);
				if (is_string($formatted)) {
					return $formatted;
				}
			}
			catch (ValueError | IntlException $e) {
				// Fall back to the English format below.
			}
		}

		return DateTimeImmutable::createFromInterface($time)->setTimezone($timezone)->format(self::DISPLAY_FORMAT);
	}

	// Lowercase canonical form, or null when there is no valid UUID.
	public function toString(): ?string
	{
		return $this->uuid;
	}

	public function __toString(): string
	{
		return $this->uuid ?? '';
	}

	private static function time_from_unix_ms(int $unix_ms): DateTimeImmutable
	{
		return DateTimeImmutable::createFromFormat('U.v', sprintf('%d.%03d', intdiv($unix_ms, 1000), $unix_ms % 1000))
			->setTimezone(new DateTimeZone('UTC'));
	}
}
