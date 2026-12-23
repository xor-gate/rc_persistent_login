<?php

enum persistent_login_audit_log_event_id: string
{
	case ev_session_created = 'ev_session_created';
	case ev_session_renewed = 'ev_session_renewed';
	case ev_session_expired = 'ev_session_expired';
	case ev_session_rejected = 'ev_session_rejected';
	case ev_session_error = 'ev_session_error';
	case ev_session_used = 'ev_session_used';
	case ev_session_destroy = 'ev_session_destroy';
	case ev_session_replay = 'ev_session_replay';
	case ev_session_revoke_all = 'ev_session_revoke_all';
}

final readonly class persistent_login_audit_log_entry implements JsonSerializable
{
	public function __construct(
		public persistent_login_audit_log_event_id $event_id,
		public string $username,
		public int $timestamp,
		public array|string $context = array(),
		public ?string $client_id = null,
		public ?int $expires_at = null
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
			$entry['context'] = is_array($this->context) ? (object) $this->context : $this->context;
		}
		if ($this->client_id !== null) {
			$entry['client_id'] = $this->client_id;
		}
		if ($this->expires_at !== null) {
			$entry['expires_at'] = $this->expires_at;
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
			|| (property_exists($entry, 'context') && !is_string($entry->context) && !$entry->context instanceof stdClass)
			|| (property_exists($entry, 'client_id')
				&& (!is_string($entry->client_id) || !preg_match('/\A(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\z/', $entry->client_id)))
			|| (property_exists($entry, 'expires_at') && !is_int($entry->expires_at))
		) {
			throw new UnexpectedValueException('Invalid audit entry fields');
		}
		$event_id = persistent_login_audit_log_event_id::tryFrom($entry->event_id);
		if ($event_id === null) {
			throw new UnexpectedValueException('Unknown audit event ID');
		}
		$context = $entry->context ?? array();
		if ($context instanceof stdClass) {
			$context = json_decode($json, true, flags: JSON_THROW_ON_ERROR)['context'];
		}
		return new self(
			$event_id, $entry->username, $entry->timestamp, $context, $entry->client_id ?? null, $entry->expires_at ?? null
		);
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
