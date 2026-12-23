<?php

require_once __DIR__ . '/persistent_login_remembered.php';

/**
 * Builds the read-only "Persistent Login" preferences block.
 *
 * Only shown in debug mode: the current client's details, plus the
 * "Sign out all devices" button when stateful mode is also enabled.
 */
final class persistent_login_preferences
{
	public const SECTION = 'plogin_persistent_login';
	public const REVOKE_ALL_ACTION = 'plugin.plogin-revoke-all';
	public const REVOKE_ALL_BUTTON_ID = 'plogin-revoke-all';

	/** @var Closure(string): string */
	private readonly Closure $gettext;

	/**
	 * @param callable(string): string $gettext localization lookup
	 */
	public function __construct(callable $gettext, private readonly bool $debug, private readonly bool $stateful)
	{
		$this->gettext = Closure::fromCallable($gettext);
	}

	public function is_enabled(): bool
	{
		return $this->debug;
	}

	/** "Sign out all devices" requires both debug and stateful mode. */
	public function shows_revoke_all(): bool
	{
		return $this->debug && $this->stateful;
	}

	public function shows_details(): bool
	{
		return $this->debug;
	}

	public function section(): array
	{
		return array('id' => self::SECTION, 'section' => $this->text('plogin_preferences'));
	}

	public function block(?persistent_login_remembered $remembered, ?string $locale = null): array
	{
		$options = array();
		if ($this->debug) {
			$options += $this->details($remembered, $locale);
		}
		if ($this->shows_revoke_all()) {
			$options['plogin_revoke_all'] = array(
				'title' => htmlspecialchars($this->text('plogin_revoke_all_title')),
				'content' => '<button type="button" class="button" id="' . self::REVOKE_ALL_BUTTON_ID . '">'
					. htmlspecialchars($this->text('plogin_revoke_all')) . '</button>',
			);
		}
		return array('name' => htmlspecialchars($this->text('plogin_preferences')), 'options' => $options);
	}

	private function details(?persistent_login_remembered $remembered, ?string $locale): array
	{
		$unavailable = htmlspecialchars($this->text('plogin_expire_time_unavailable'));
		$format = fn (int $timestamp) => htmlspecialchars(
			UUIDv7::format_time(new DateTimeImmutable('@' . $timestamp), locale: $locale));
		$client_id = $remembered?->client_id;
		return array(
			'plogin_client_id' => array(
				'title' => htmlspecialchars($this->text('plogin_client_id')),
				'content' => htmlspecialchars($client_id?->toString() ?? $this->text('plogin_client_id_unavailable')),
			),
			'plogin_client_created' => array(
				'title' => htmlspecialchars($this->text('plogin_client_created')),
				'content' => htmlspecialchars($client_id?->format(locale: $locale)
					?? $this->text('plogin_client_id_unavailable')),
			),
			'plogin_renewed_time' => array(
				'title' => htmlspecialchars($this->text('plogin_renewed_time')),
				'content' => $remembered === null ? $unavailable : $format($remembered->issued_at),
			),
			'plogin_expire_time' => array(
				'title' => htmlspecialchars($this->text('plogin_expire_time')),
				'content' => $remembered === null ? $unavailable : $format($remembered->expires),
			),
		);
	}

	private function text(string $name): string
	{
		return ($this->gettext)($name);
	}
}
