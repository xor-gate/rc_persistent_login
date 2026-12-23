<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_db_store.php';

/**
 * Minimal rcube_db compatible wrapper around PDO SQLite.
 */
final class persistent_login_test_db
{
	public bool $fail = false;
	public array $queries = array();

	public function __construct(public readonly PDO $pdo)
	{
	}

	public function table_name(string $table, bool $quoted = false): string
	{
		return $quoted ? '"' . $table . '"' : $table;
	}

	public function query(string $sql, mixed ...$args): PDOStatement|false
	{
		$this->queries[] = $sql;
		if ($this->fail) {
			return false;
		}
		$statement = $this->pdo->prepare($sql);
		$statement->execute($args);
		return $statement;
	}

	public function fetch_assoc(PDOStatement $result): array|false
	{
		return $result->fetch(PDO::FETCH_ASSOC);
	}

	public function affected_rows(PDOStatement $result): int
	{
		return $result->rowCount();
	}

	public function is_error(mixed $result = null): bool
	{
		return false;
	}
}

class PersistentLoginDbStoreTest extends TestCase
{
	private persistent_login_test_db $db;
	private persistent_login_db_store $store;

	protected function setUp(): void
	{
		$pdo = new PDO('sqlite::memory:', options: array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION));
		$pdo->exec('PRAGMA foreign_keys = ON');
		$pdo->exec('CREATE TABLE users (user_id integer PRIMARY KEY)');
		$pdo->exec('INSERT INTO users (user_id) VALUES (42), (7)');
		$pdo->exec(file_get_contents(__DIR__ . '/../SQL/sqlite.initial.sql'));
		$this->db = new persistent_login_test_db($pdo);
		$this->store = new persistent_login_db_store($this->db);
	}

	public function testInsertFindAndRotate(): void
	{
		$this->assertNull($this->store->find('missing'));
		$this->store->insert('client-1', 42, str_repeat('a', 64), 'firefox/windows', 100, 200);
		$this->assertSame(array(
			'client_id' => 'client-1', 'user_id' => 42, 'token_hash' => str_repeat('a', 64),
			'previous_token_hash' => null, 'rotated_at' => null, 'ua_family' => 'firefox/windows',
			'created' => 100, 'expires' => 200,
		), $this->store->find('client-1'));

		$this->assertTrue($this->store->rotate('client-1', str_repeat('a', 64), str_repeat('b', 64), 150, 90));
		$row = $this->store->find('client-1');
		$this->assertSame(str_repeat('b', 64), $row['token_hash']);
		$this->assertSame(str_repeat('a', 64), $row['previous_token_hash']);
		$this->assertSame(150, $row['rotated_at']);

		$this->assertFalse($this->store->rotate('client-1', str_repeat('a', 64), str_repeat('c', 64), 160, 100),
			'compare-and-swap must fail for a stale hash');
		$this->assertFalse($this->store->rotate('client-1', str_repeat('b', 64), str_repeat('c', 64), 160, 150),
			'compare-and-swap must fail when rotated inside the grace window');
		$this->assertSame(str_repeat('b', 64), $this->store->find('client-1')['token_hash']);
		$this->assertTrue($this->store->rotate('client-1', str_repeat('b', 64), str_repeat('c', 64), 220, 160));
		$this->assertSame(str_repeat('b', 64), $this->store->find('client-1')['previous_token_hash']);
	}

	public function testDeletes(): void
	{
		$this->store->insert('alice-1', 42, str_repeat('a', 64), 'firefox/windows', 100, 200);
		$this->store->insert('alice-2', 42, str_repeat('b', 64), 'chrome/macos', 100, 900);
		$this->store->insert('bob-1', 7, str_repeat('c', 64), 'chrome/macos', 100, 200);

		$this->assertSame(1, $this->store->delete_expired(200, 42));
		$this->assertNull($this->store->find('alice-1'));
		$this->assertNotNull($this->store->find('bob-1'));
		$this->assertSame(1, $this->store->delete_expired(200));
		$this->assertNull($this->store->find('bob-1'));

		$this->store->delete('alice-2');
		$this->assertNull($this->store->find('alice-2'));
		$this->store->insert('alice-3', 42, str_repeat('d', 64), 'firefox/windows', 100, 900);
		$this->assertSame(1, $this->store->delete_user(42));
	}

	public function testRowsAreRemovedWithTheRoundcubeUser(): void
	{
		$this->store->insert('alice-1', 42, str_repeat('a', 64), 'firefox/windows', 100, 200);
		$this->db->pdo->exec('DELETE FROM users WHERE user_id = 42');
		$this->assertNull($this->store->find('alice-1'));
	}

	public function testQueriesUseQuotedTableAndPlaceholders(): void
	{
		$this->store->find("x' OR '1'='1");
		$this->assertSame('SELECT * FROM "persistent_login_sessions" WHERE client_id = ?', $this->db->queries[0]);
	}

	public function testQueryFailureThrows(): void
	{
		$this->db->fail = true;
		$this->expectException(persistent_login_session_store_exception::class);
		$this->store->find('client-1');
	}
}
