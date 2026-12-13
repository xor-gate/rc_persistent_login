<?php
/**
 * Minimal encrypted JSON Web Token (JWE compact serialization) implementation
 * used by the persistent_login plugin.
 *
 * Only a single, hard-coded algorithm combination is supported:
 *   alg = "dir"      (direct use of a shared symmetric key)
 *   enc = "A256GCM"  (AES-256-GCM authenticated encryption, RFC 7518 5.3)
 *
 * The BASE64URL encoded protected header is used as Additional Authenticated
 * Data, so the header can not be modified without breaking the GCM tag.
 * Tokens with any other algorithm (including "none") are rejected.
 */
class persistent_login_jwt_exception extends Exception
{
}

class persistent_login_jwt_subject_exception extends persistent_login_jwt_exception
{
	public function __construct(string $message, public readonly string $username)
	{
		parent::__construct($message);
	}
}

class persistent_login_jwt_expired_exception extends persistent_login_jwt_subject_exception
{
}

class persistent_login_jwt
{
	const ALG = 'dir';
	const ENC = 'A256GCM';
	const CIPHER = 'aes-256-gcm';
	const IV_LEN = 12;
	const TAG_LEN = 16;
	const KEY_LEN = 32;
	const MIN_SECRET_LEN = 32;
	const MAX_TOKEN_LEN = 4096;
	const HKDF_INFO = 'rc_persistent_login jwe v1';

	/** @var string */
	private $key;

	/** @var string */
	private $kid;

	/** @var string */
	private $issuer;

	/** @var string */
	private $audience;

	/** @var int allowed clock skew in seconds */
	private $leeway;

	/** @var callable|null returns the current unix timestamp */
	private $clock;

	/**
	 * @param string        $secret   shared secret, at least MIN_SECRET_LEN bytes
	 * @param string        $issuer   value for/expected "iss" claim
	 * @param string        $audience value for/expected "aud" claim
	 * @param int           $leeway   allowed clock skew in seconds
	 * @param callable|null $clock    returns current unix time (for testing)
	 * @throws persistent_login_jwt_exception if the secret is too weak
	 */
	public function __construct($secret, $issuer, $audience, $leeway = 60, $clock = null)
	{
		if (!is_string($secret) || strlen($secret) < self::MIN_SECRET_LEN) {
			throw new persistent_login_jwt_exception('secret must be at least ' . self::MIN_SECRET_LEN . ' bytes');
		}
		if (!in_array(self::CIPHER, openssl_get_cipher_methods(), true)) {
			throw new persistent_login_jwt_exception('openssl does not support ' . self::CIPHER);
		}
		$this->key = hash_hkdf('sha256', $secret, self::KEY_LEN, self::HKDF_INFO);
		$this->kid = self::b64url_encode(substr(hash('sha256', $this->key, true), 0, 8));
		$this->issuer = (string) $issuer;
		$this->audience = (string) $audience;
		$this->leeway = max(0, (int) $leeway);
		$this->clock = $clock;
	}

	/**
	 * Creates an encrypted token.
	 *
	 * "iss", "aud", "iat", "nbf" and "jti" are set automatically. "exp" and
	 * "sub" must be supplied by the caller.
	 *
	 * @param array $claims
	 * @return string JWE compact serialization
	 * @throws persistent_login_jwt_exception
	 */
	public function encode(array $claims)
	{
		if (!isset($claims['exp']) || !is_int($claims['exp'])) {
			throw new persistent_login_jwt_exception('claim "exp" is required');
		}
		if (!isset($claims['sub']) || !is_string($claims['sub']) || $claims['sub'] === '') {
			throw new persistent_login_jwt_exception('claim "sub" is required');
		}

		$now = $this->now();
		$claims = array_merge($claims, array(
			'iss' => $this->issuer,
			'aud' => $this->audience,
			'iat' => $now,
			'nbf' => $now,
			'jti' => self::b64url_encode(random_bytes(16)),
		));

		$header = self::b64url_encode(json_encode(array(
			'alg' => self::ALG,
			'enc' => self::ENC,
			'typ' => 'JWT',
			'kid' => $this->kid,
		), JSON_UNESCAPED_SLASHES));

		$plaintext = json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
		if ($plaintext === false) {
			throw new persistent_login_jwt_exception('unable to serialize claims');
		}

		$iv = random_bytes(self::IV_LEN);
		$tag = '';
		$ciphertext = openssl_encrypt($plaintext, self::CIPHER, $this->key,
			OPENSSL_RAW_DATA, $iv, $tag, $header, self::TAG_LEN);
		if ($ciphertext === false) {
			throw new persistent_login_jwt_exception('encryption failed');
		}

		$token = $header . '..' . self::b64url_encode($iv)
			. '.' . self::b64url_encode($ciphertext)
			. '.' . self::b64url_encode($tag);

		if (strlen($token) > self::MAX_TOKEN_LEN) {
			throw new persistent_login_jwt_exception('token too large');
		}
		return $token;
	}

	/**
	 * Decrypts and validates a token.
	 *
	 * @param string $token
	 * @return array the validated claims
	 * @throws persistent_login_jwt_exception on any validation failure
	 */
	public function decode($token)
	{
		if (!is_string($token) || $token === '' || strlen($token) > self::MAX_TOKEN_LEN) {
			throw new persistent_login_jwt_exception('invalid token size');
		}

		$parts = explode('.', $token);
		if (count($parts) !== 5) {
			throw new persistent_login_jwt_exception('invalid token format');
		}
		list($header_b64, $enc_key_b64, $iv_b64, $ct_b64, $tag_b64) = $parts;

		// "dir" key management: the encrypted key part must be empty.
		if ($enc_key_b64 !== '') {
			throw new persistent_login_jwt_exception('unexpected encrypted key');
		}

		$header = self::json_decode_object(self::b64url_decode($header_b64));
		if (count($header) !== 4
			|| !isset($header['alg'], $header['enc'], $header['typ'], $header['kid'])
			|| $header['alg'] !== self::ALG
			|| $header['enc'] !== self::ENC
			|| $header['typ'] !== 'JWT'
		) {
			throw new persistent_login_jwt_exception('unsupported header');
		}
		if (!is_string($header['kid']) || !hash_equals($this->kid, $header['kid'])) {
			throw new persistent_login_jwt_exception('unknown key id');
		}

		$iv = self::b64url_decode($iv_b64);
		$tag = self::b64url_decode($tag_b64);
		$ciphertext = self::b64url_decode($ct_b64);
		if (strlen($iv) !== self::IV_LEN || strlen($tag) !== self::TAG_LEN || $ciphertext === '') {
			throw new persistent_login_jwt_exception('invalid token components');
		}

		$plaintext = openssl_decrypt($ciphertext, self::CIPHER, $this->key,
			OPENSSL_RAW_DATA, $iv, $tag, $header_b64);
		if ($plaintext === false) {
			throw new persistent_login_jwt_exception('decryption failed');
		}

		$claims = self::json_decode_object($plaintext);
		$this->validate_claims($claims);
		return $claims;
	}

	/**
	 * @param array $claims
	 * @throws persistent_login_jwt_exception
	 */
	private function validate_claims(array $claims)
	{
		foreach (array('iss', 'aud', 'sub', 'jti') as $name) {
			if (!isset($claims[$name]) || !is_string($claims[$name]) || $claims[$name] === '') {
				throw new persistent_login_jwt_exception('missing or invalid claim "' . $name . '"');
			}
		}
		foreach (array('iat', 'nbf', 'exp') as $name) {
			if (!isset($claims[$name]) || !is_int($claims[$name])) {
				throw new persistent_login_jwt_exception('missing or invalid claim "' . $name . '"');
			}
		}
		if (!hash_equals($this->issuer, $claims['iss'])) {
			throw new persistent_login_jwt_exception('invalid issuer');
		}
		if (!hash_equals($this->audience, $claims['aud'])) {
			throw new persistent_login_jwt_exception('invalid audience');
		}

		$now = $this->now();
		if ($claims['exp'] <= $now - $this->leeway) {
			throw new persistent_login_jwt_expired_exception('token expired', $claims['sub']);
		}
		if ($claims['nbf'] > $now + $this->leeway) {
			throw new persistent_login_jwt_subject_exception('token not yet valid', $claims['sub']);
		}
		if ($claims['iat'] > $now + $this->leeway) {
			throw new persistent_login_jwt_subject_exception('token issued in the future', $claims['sub']);
		}
		if ($claims['exp'] <= $claims['iat']) {
			throw new persistent_login_jwt_subject_exception('invalid token lifetime', $claims['sub']);
		}
	}

	private function now()
	{
		return $this->clock ? (int) call_user_func($this->clock) : time();
	}

	public static function b64url_encode($data)
	{
		return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
	}

	/**
	 * Strict BASE64URL decoding (no padding, no foreign characters).
	 *
	 * @throws persistent_login_jwt_exception
	 */
	public static function b64url_decode($data)
	{
		if (!is_string($data) || !preg_match('/^[A-Za-z0-9_-]*$/D', $data) || strlen($data) % 4 === 1) {
			throw new persistent_login_jwt_exception('invalid base64url encoding');
		}
		$decoded = base64_decode(strtr($data, '-_', '+/'), true);
		if ($decoded === false) {
			throw new persistent_login_jwt_exception('invalid base64url encoding');
		}
		return $decoded;
	}

	/**
	 * Decodes a JSON object (not array/scalar) with a small nesting limit.
	 *
	 * @throws persistent_login_jwt_exception
	 */
	private static function json_decode_object($json)
	{
		$object = json_decode($json, false, 4);
		if (!($object instanceof stdClass)) {
			throw new persistent_login_jwt_exception('invalid json');
		}
		return json_decode($json, true, 4);
	}
}
