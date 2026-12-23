<?php

require_once __DIR__ . '/persistent_login_audit_logger.php';
require_once __DIR__ . '/persistent_login_audit_webhook.php';
require_once __DIR__ . '/persistent_login_uuid_v7.php';

/**
 * Dispatches persistent login audit events to configured local files and webhooks.
 */
final class persistent_login_audit implements persistent_login_audit_destination
{
	/** @var list<persistent_login_audit_destination> */
	private readonly array $destinations;

	public function __construct(persistent_login_audit_destination ...$destinations)
	{
		$this->destinations = array_values($destinations);
	}

	/**
	 * Build an audit dispatcher from a single destination or a list of destinations.
	 */
	public static function from_config(mixed $config, bool $debug_enabled = false): self
	{
		if ($config === '' || $config === array()) {
			return new self();
		}
		if (is_string($config)) {
			$targets = array($config);
		}
		elseif (is_array($config) && array_is_list($config)) {
			$targets = $config;
		}
		else {
			error_log('rc_persistent_login: invalid "plogin_audit_log"');
			return new self();
		}

		$destinations = array();
		$seen = array();
		foreach ($targets as $target) {
			if (!is_string($target) || trim($target) === '') {
				error_log('rc_persistent_login: invalid "plogin_audit_log"');
				continue;
			}
			if (isset($seen[$target])) {
				continue;
			}
			try {
				$destinations[] = self::create_destination($target, $debug_enabled);
				$seen[$target] = true;
			}
			catch (InvalidArgumentException $e) {
				error_log('rc_persistent_login: invalid "plogin_audit_log": ' . $e->getMessage());
			}
		}

		return new self(...$destinations);
	}

	public function destination_type(): string
	{
		return 'audit';
	}

	public function is_enabled(): bool
	{
		return $this->destinations !== array();
	}

	/** @return list<persistent_login_audit_destination> */
	public function destinations(): array
	{
		return $this->destinations;
	}

	public function log(persistent_login_audit_log_entry $entry): void
	{
		foreach ($this->destinations as $destination) {
			try {
				$destination->log($entry);
			}
			catch (RuntimeException | JsonException $e) {
				error_log('rc_persistent_login: unable to write persistent login audit event ('
					. $entry->event_id->value . ') to ' . $destination->destination_type() . ': ' . $e->getMessage());
			}
		}
	}

	/**
	 * Records an event when auditing is enabled; events without a username are skipped.
	 */
	public function record(
		persistent_login_audit_log_event_id $event,
		mixed $username,
		array|string $context = array(),
		?UUIDv7 $client_id = null,
		?int $expires_at = null
	): void {
		if (!$this->is_enabled() || !is_string($username) || $username === '') {
			return;
		}
		$this->log(new persistent_login_audit_log_entry(
			$event, $username, time(), $context, $client_id?->toString(), $expires_at
		));
	}

	private static function create_destination(string $target, bool $debug_enabled): persistent_login_audit_destination
	{
		if (self::is_url_target($target)) {
			return new persistent_login_audit_webhook($target, $debug_enabled);
		}
		if (!self::is_absolute_local_path($target)) {
			throw new InvalidArgumentException('Audit log requires an absolute local path');
		}
		return new persistent_login_audit_logger($target);
	}

	private static function is_url_target(string $target): bool
	{
		return str_contains($target, '://') || preg_match('/\A[a-z][a-z0-9+.-]+:/i', $target) === 1;
	}

	private static function is_absolute_local_path(string $target): bool
	{
		if (preg_match('/[\x00-\x1f\x7f]/', $target) === 1 || str_starts_with($target, '//')) {
			return false;
		}
		if (DIRECTORY_SEPARATOR === '\\') {
			return preg_match('/\A(?:[\\\\\/]|[A-Za-z]:[\\\\\/])/', $target) === 1;
		}
		return str_starts_with($target, '/');
	}
}
