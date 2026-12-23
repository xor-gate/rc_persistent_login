<?php
/**
 * Stateful persistent login session (opt-in, "plogin_stateful_enable").
 *
 * Wraps the stateless session and stores per-client state server-side to
 * detect replay of the refresh token, following OAuth 2.0 refresh token
 * rotation with reuse detection (RFC 9700, RFC 6819 section 5.2.2.3):
 *
 * - The token carries a random refresh token ("st_tok"); only its SHA-256 hash
 *   is stored.
 * - A reissue rotates it with a compare-and-swap on the stored hash, at most
 *   once per GRACE_SECONDS.
 * - For GRACE_SECONDS after a rotation, both the previous and the current
 *   token are accepted without rotating again (parallel tabs and retries), so
 *   every superseded token gets its full grace window.
 * - Any other token for a known client ID is a replay: the client is revoked.
 */

require_once __DIR__ . '/persistent_login_session.php';
require_once __DIR__ . '/persistent_login_session_store.php';
require_once __DIR__ . '/persistent_login_user_agent.php';

class persistent_login_stateful_exception extends persistent_login_jwt_subject_exception
{
}

// The session store failed; the login is rejected (fail closed).
class persistent_login_store_unavailable_exception extends persistent_login_stateful_exception
{
}

class persistent_login_replay_exception extends persistent_login_stateful_exception
{
	public function __construct(string $username, public readonly UUIDv7 $client_id)
	{
		parent::__construct('refresh token reuse detected', $username);
	}
}

final class persistent_login_stateful_session implements persistent_login_session_interface
{
	public const GRACE_SECONDS = 60;
	private const STATE_CLAIM = 'st_tok';
	// Probability (1 in N) that a new session also removes expired rows of all users.
	private const GLOBAL_CLEANUP_ODDS = 100;

	/** @var Closure(): int */
	private readonly Closure $clock;

	public function __construct(
		private readonly persistent_login_session $session,
		private readonly persistent_login_session_store $store,
		?Closure $clock = null
	) {
		$this->clock = $clock ?? time(...);
	}

	public function resume(string $token, mixed $ip, mixed $user_agent = null): persistent_login_remembered
	{
		$remembered = $this->session->resume($token, $ip, $user_agent);
		$client_id = $remembered->client_id->toString();
		$row = $this->store_call(fn () => $this->store->find($client_id), $remembered->user);
		if ($row === null) {
			throw new persistent_login_stateful_exception('unknown persistent login', $remembered->user);
		}
		if ($remembered->state_token === null) {
			$this->store_call(fn () => $this->revoke($remembered->client_id), $remembered->user);
			throw new persistent_login_replay_exception($remembered->user, $remembered->client_id);
		}

		$hash = self::hash($remembered->state_token);
		$now = ($this->clock)();
		$grace = $row['rotated_at'] !== null && $now - $row['rotated_at'] <= self::GRACE_SECONDS;
		if (!hash_equals($row['token_hash'], $hash)) {
			$previous = $grace && $row['previous_token_hash'] !== null
				&& hash_equals($row['previous_token_hash'], $hash);
			if (!$previous) {
				$this->store_call(fn () => $this->revoke($remembered->client_id), $remembered->user);
				throw new persistent_login_replay_exception($remembered->user, $remembered->client_id);
			}
		}

		if (!hash_equals($row['ua_family'], persistent_login_user_agent::family($user_agent))) {
			$this->store_call(fn () => $this->revoke($remembered->client_id), $remembered->user);
			throw new persistent_login_stateful_exception('browser mismatch', $remembered->user);
		}

		return $grace ? $remembered->with_grace() : $remembered;
	}

	public function issue(
		string $user,
		string $host,
		string $encrypted_password,
		mixed $ip,
		mixed $user_agent = null,
		?int $user_id = null,
		?persistent_login_remembered $previous = null
	): persistent_login_issued {
		if ($previous?->grace) {
			throw new persistent_login_jwt_exception('previous refresh token can not be rotated again');
		}
		if ($previous === null && ($user_id === null || $user_id < 1)) {
			throw new persistent_login_jwt_exception('a Roundcube user ID is required for a stateful persistent login');
		}

		$state_token = bin2hex(random_bytes(32));
		$issued = $this->session->issue($user, $host, $encrypted_password, $ip, $user_agent, $user_id, $previous,
			array(self::STATE_CLAIM => $state_token));
		$client_id = $issued->client_id->toString();
		$now = ($this->clock)();

		if ($previous === null) {
			$this->store_call(function () use ($client_id, $user_id, $state_token, $user_agent, $now, $issued) {
				$this->store->delete_expired($now, $user_id);
				if (random_int(1, self::GLOBAL_CLEANUP_ODDS) === 1) {
					$this->store->delete_expired($now);
				}
				$this->store->insert($client_id, $user_id, self::hash($state_token),
					persistent_login_user_agent::family($user_agent), $now, $issued->expires);
			}, $user);
		}
		else {
			if ($previous->state_token === null) {
				throw new persistent_login_jwt_exception('missing previous refresh token');
			}
			$rotated = $this->store_call(fn () => $this->store->rotate(
				$client_id, self::hash($previous->state_token), self::hash($state_token), $now,
				$now - self::GRACE_SECONDS), $user);
			if (!$rotated) {
				throw new persistent_login_jwt_exception('refresh token was already rotated');
			}
		}
		return $issued;
	}

	public function absolute_expiration(UUIDv7 $client_id): DateTimeImmutable
	{
		return $this->session->absolute_expiration($client_id);
	}

	public function revoke(UUIDv7 $client_id): void
	{
		$id = $client_id->toString();
		if ($id !== null) {
			$this->store->delete($id);
		}
	}

	public function revoke_user(int $user_id): int
	{
		return $this->store->delete_user($user_id);
	}

	public function is_stateful(): bool
	{
		return true;
	}

	private static function hash(string $state_token): string
	{
		return hash('sha256', $state_token);
	}

	private function store_call(Closure $call, string $username): mixed
	{
		try {
			return $call();
		}
		catch (persistent_login_session_store_exception $e) {
			throw new persistent_login_store_unavailable_exception('session store unavailable: ' . $e->getMessage(), $username);
		}
	}
}
