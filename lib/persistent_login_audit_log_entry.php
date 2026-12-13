<?php

enum persistent_login_audit_log_event_id: string
{
	case ev_session_created = 'ev_session_created';
	case ev_session_expired = 'ev_session_expired';
	case ev_session_error = 'ev_session_error';
	case ev_session_refresh = 'ev_session_refresh';
	case ev_session_used = 'ev_session_used';
	case ev_session_destroy = 'ev_session_destroy';
}

final readonly class persistent_login_audit_log_entry implements JsonSerializable
{
	public function __construct(
		public persistent_login_audit_log_event_id $event_id,
		public string $username,
		public int $timestamp,
		public array $context = array()
	) {
	}

	public function jsonSerialize(): array
	{
		$entry = array(
			'event_id' => $this->event_id->value,
			'username' => $this->username,
			'timestamp' => $this->timestamp,
		);
		if ($this->context !== array()) {
			$entry['context'] = (object) $this->context;
		}
		return $entry;
	}

	public static function fromJson(string $json): self
	{
		$entry = json_decode($json, flags: JSON_THROW_ON_ERROR);
		if (!$entry instanceof stdClass
			|| !is_string($entry->event_id ?? null)
			|| !is_string($entry->username ?? null)
			|| !is_int($entry->timestamp ?? null)
			|| (property_exists($entry, 'context') && !$entry->context instanceof stdClass)
		) {
			throw new UnexpectedValueException('Invalid audit entry fields');
		}
		$event_id = persistent_login_audit_log_event_id::tryFrom($entry->event_id);
		if ($event_id === null) {
			throw new UnexpectedValueException('Unknown audit event ID');
		}
		$context = isset($entry->context) ? json_decode($json, true, flags: JSON_THROW_ON_ERROR)['context'] : array();
		return new self($event_id, $entry->username, $entry->timestamp, $context);
	}

	public function format_relative_time(?int $now = null): string
	{
		$age = ($now ?? time()) - $this->timestamp;
		return match (true) {
			$age < 0 => 'in the future',
			$age < 86400 => 'today',
			$age < 7 * 86400 => 'last day',
			$age < 30 * 86400 => 'last week',
			$age < 365 * 86400 => 'last month',
			default => 'over a year ago',
		};
	}

	public function format_datetime(?DateTimeZone $timezone = null): string
	{
		return new DateTimeImmutable('@' . $this->timestamp)
			->setTimezone($timezone ?? new DateTimeZone('UTC'))
			->format('l, j F, H:i:s T');
	}
}
