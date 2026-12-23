<?php

require_once __DIR__ . '/persistent_login_uuid_v7.php';

/**
 * Result of resuming a persistent login token.
 */
final readonly class persistent_login_remembered
{
	public function __construct(
		public string $user,
		public string $host,
		public string $encrypted_password,
		public int $issued_at,
		public int $expires,
		public array $roaming,
		public bool $rotated,
		public UUIDv7 $client_id,
		public ?string $state_token = null,
		// Stateful mode: inside the grace window after a rotation; the token
		// signs in but must not be rotated (reissued) again.
		public bool $grace = false
	) {
	}

	public function with_grace(): self
	{
		return new self($this->user, $this->host, $this->encrypted_password, $this->issued_at, $this->expires,
			$this->roaming, $this->rotated, $this->client_id, $this->state_token, true);
	}
}

/**
 * Result of issuing a persistent login token.
 */
final readonly class persistent_login_issued
{
	public function __construct(
		public string $token,
		public UUIDv7 $client_id,
		public int $expires
	) {
	}
}
