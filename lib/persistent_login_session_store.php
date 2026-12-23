<?php

class persistent_login_session_store_exception extends RuntimeException
{
}

/**
 * Server-side state of stateful persistent login sessions.
 *
 * A row has the keys: client_id, user_id, token_hash, previous_token_hash,
 * rotated_at, ua_family, created, expires. Timestamps are Unix seconds.
 * Implementations throw persistent_login_session_store_exception on failure.
 */
interface persistent_login_session_store
{
	/** @return array{client_id: string, user_id: int, token_hash: string, previous_token_hash: ?string, rotated_at: ?int, ua_family: string, created: int, expires: int}|null */
	public function find(string $client_id): ?array;

	public function insert(string $client_id, int $user_id, string $token_hash, string $ua_family, int $created, int $expires): void;

	/**
	 * Compare-and-swap rotation: only succeeds when the stored token hash is still
	 * $old_hash and the row was not rotated after $rotated_before.
	 */
	public function rotate(string $client_id, string $old_hash, string $new_hash, int $now, int $rotated_before): bool;

	public function delete(string $client_id): void;

	/** @return int number of deleted rows */
	public function delete_user(int $user_id): int;

	/** @return int number of deleted rows */
	public function delete_expired(int $now, ?int $user_id = null): int;
}

/**
 * In-memory store, used by tests.
 */
final class persistent_login_memory_store implements persistent_login_session_store
{
	/** @var array<string, array> */
	public array $rows = array();
	public bool $fail = false;

	public function find(string $client_id): ?array
	{
		$this->check();
		return $this->rows[$client_id] ?? null;
	}

	public function insert(string $client_id, int $user_id, string $token_hash, string $ua_family, int $created, int $expires): void
	{
		$this->check();
		if (isset($this->rows[$client_id])) {
			throw new persistent_login_session_store_exception('duplicate client ID');
		}
		$this->rows[$client_id] = array(
			'client_id' => $client_id, 'user_id' => $user_id, 'token_hash' => $token_hash,
			'previous_token_hash' => null, 'rotated_at' => null, 'ua_family' => $ua_family,
			'created' => $created, 'expires' => $expires,
		);
	}

	public function rotate(string $client_id, string $old_hash, string $new_hash, int $now, int $rotated_before): bool
	{
		$this->check();
		$row = $this->rows[$client_id] ?? null;
		if ($row === null || $row['token_hash'] !== $old_hash
			|| ($row['rotated_at'] !== null && $row['rotated_at'] >= $rotated_before)
		) {
			return false;
		}
		$this->rows[$client_id]['previous_token_hash'] = $old_hash;
		$this->rows[$client_id]['token_hash'] = $new_hash;
		$this->rows[$client_id]['rotated_at'] = $now;
		return true;
	}

	public function delete(string $client_id): void
	{
		$this->check();
		unset($this->rows[$client_id]);
	}

	public function delete_user(int $user_id): int
	{
		$this->check();
		return $this->delete_where(fn (array $row) => $row['user_id'] === $user_id);
	}

	public function delete_expired(int $now, ?int $user_id = null): int
	{
		$this->check();
		return $this->delete_where(fn (array $row) => $row['expires'] <= $now && ($user_id === null || $row['user_id'] === $user_id));
	}

	private function delete_where(Closure $match): int
	{
		$before = count($this->rows);
		$this->rows = array_filter($this->rows, fn (array $row) => !$match($row));
		return $before - count($this->rows);
	}

	private function check(): void
	{
		if ($this->fail) {
			throw new persistent_login_session_store_exception('store unavailable');
		}
	}
}
