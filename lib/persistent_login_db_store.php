<?php

require_once __DIR__ . '/persistent_login_session_store.php';

/**
 * Session store using Roundcube's database (rcube_db), with prepared statements.
 * The schema is in SQL/<driver>.initial.sql.
 */
final class persistent_login_db_store implements persistent_login_session_store
{
	public const TABLE = 'persistent_login_sessions';

	/**
	 * @param object $db rcube_db (or a compatible object)
	 */
	public function __construct(private readonly object $db)
	{
	}

	public function find(string $client_id): ?array
	{
		$result = $this->query('SELECT * FROM ' . $this->table() . ' WHERE client_id = ?', $client_id);
		$row = $this->db->fetch_assoc($result);
		if (!is_array($row)) {
			return null;
		}
		return array(
			'client_id' => (string) $row['client_id'],
			'user_id' => (int) $row['user_id'],
			'token_hash' => (string) $row['token_hash'],
			'previous_token_hash' => $row['previous_token_hash'] === null ? null : (string) $row['previous_token_hash'],
			'rotated_at' => $row['rotated_at'] === null ? null : (int) $row['rotated_at'],
			'ua_family' => (string) $row['ua_family'],
			'created' => (int) $row['created'],
			'expires' => (int) $row['expires'],
		);
	}

	public function insert(string $client_id, int $user_id, string $token_hash, string $ua_family, int $created, int $expires): void
	{
		$this->query('INSERT INTO ' . $this->table()
			. ' (client_id, user_id, token_hash, ua_family, created, expires) VALUES (?, ?, ?, ?, ?, ?)',
			$client_id, $user_id, $token_hash, $ua_family, $created, $expires);
	}

	public function rotate(string $client_id, string $old_hash, string $new_hash, int $now, int $rotated_before): bool
	{
		// MySQL assigns left to right; PostgreSQL and SQLite use the old values. Both keep the old hash.
		$result = $this->query('UPDATE ' . $this->table()
			. ' SET previous_token_hash = token_hash, token_hash = ?, rotated_at = ?'
			. ' WHERE client_id = ? AND token_hash = ? AND (rotated_at IS NULL OR rotated_at < ?)',
			$new_hash, $now, $client_id, $old_hash, $rotated_before);
		return $this->db->affected_rows($result) === 1;
	}

	public function delete(string $client_id): void
	{
		$this->query('DELETE FROM ' . $this->table() . ' WHERE client_id = ?', $client_id);
	}

	public function delete_user(int $user_id): int
	{
		return $this->db->affected_rows($this->query('DELETE FROM ' . $this->table() . ' WHERE user_id = ?', $user_id));
	}

	public function delete_expired(int $now, ?int $user_id = null): int
	{
		$result = $user_id === null
			? $this->query('DELETE FROM ' . $this->table() . ' WHERE expires <= ?', $now)
			: $this->query('DELETE FROM ' . $this->table() . ' WHERE user_id = ? AND expires <= ?', $user_id, $now);
		return $this->db->affected_rows($result);
	}

	private function table(): string
	{
		return $this->db->table_name(self::TABLE, true);
	}

	private function query(string $sql, mixed ...$args): mixed
	{
		$result = $this->db->query($sql, ...$args);
		if ($result === false || $this->db->is_error($result)) {
			throw new persistent_login_session_store_exception('database query failed');
		}
		return $result;
	}
}
