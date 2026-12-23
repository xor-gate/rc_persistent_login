<?php

class persistent_login_cookie_exception extends RuntimeException
{
}

/**
 * The persistent login cookie: always Secure, HttpOnly, Path=/ and without a
 * Domain, so the "__Host-" prefix is accepted by browsers.
 */
final class persistent_login_cookie
{
	/** @var Closure(string, string, array): bool */
	private readonly Closure $sender;

	/**
	 * @param callable(string, string, array): bool|null $sender sends the Set-Cookie header (default: setcookie())
	 */
	public function __construct(public readonly string $name, ?callable $sender = null)
	{
		$this->sender = Closure::fromCallable($sender ?? 'setcookie');
	}

	public function value(): ?string
	{
		$value = $_COOKIE[$this->name] ?? null;
		return is_string($value) && $value !== '' ? $value : null;
	}

	public function is_available(): bool
	{
		return $this->value() !== null;
	}

	public function set(string $value, int $expires): bool
	{
		if (headers_sent()) {
			return false;
		}
		return ($this->sender)($this->name, $value, array(
			'expires' => $expires,
			'path' => '/',
			'secure' => true,
			'httponly' => true,
			'samesite' => session_get_cookie_params()['samesite'],
		));
	}

	public function remove(): bool
	{
		return $this->set('', time() - 60);
	}
}
