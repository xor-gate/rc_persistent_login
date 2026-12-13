<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_jwt.php';

class PersistentLoginJwtTest extends TestCase
{
	const SECRET = 'test-secret-0123456789abcdefghijklmnop';
	const ISS = 'iss-test';
	const AUD = 'aud-test';

	private $now = 1700000000;

	private function jwt($secret = self::SECRET, $iss = self::ISS, $aud = self::AUD)
	{
		$now = &$this->now;
		return new persistent_login_jwt($secret, $iss, $aud, 60, function () use (&$now) {
			return $now;
		});
	}

	private function claims(array $extra = array())
	{
		return array_merge(array(
			'sub' => 'alice@example.org',
			'host' => 'ssl://imap.example.org:993',
			'pwd' => 'enc:secret',
			'exp' => $this->now + 3600,
		), $extra);
	}

	/**
	 * Builds a correctly encrypted token with arbitrary header/claims, as an
	 * attacker who knows the key (or a buggy issuer) could, to test claim and
	 * header validation independent of encode().
	 */
	private function forge(array $header, $plaintext, $secret = self::SECRET)
	{
		$key = hash_hkdf('sha256', $secret, 32, persistent_login_jwt::HKDF_INFO);
		$h = persistent_login_jwt::b64url_encode(json_encode($header));
		$iv = random_bytes(12);
		$tag = '';
		$ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $h, 16);
		return $h . '..' . persistent_login_jwt::b64url_encode($iv) . '.'
			. persistent_login_jwt::b64url_encode($ct) . '.' . persistent_login_jwt::b64url_encode($tag);
	}

	private function valid_header()
	{
		$parts = explode('.', $this->jwt()->encode($this->claims()));
		return json_decode(persistent_login_jwt::b64url_decode($parts[0]), true);
	}

	private function full_claims(array $override = array())
	{
		return array_merge(array(
			'sub' => 'alice@example.org',
			'iss' => self::ISS,
			'aud' => self::AUD,
			'iat' => $this->now,
			'nbf' => $this->now,
			'exp' => $this->now + 3600,
			'jti' => 'abc',
		), $override);
	}

	private function assertRejected($token, $jwt = null)
	{
		try {
			($jwt ?: $this->jwt())->decode($token);
			$this->fail('token was accepted');
		}
		catch (persistent_login_jwt_exception $e) {
			$this->addToAssertionCount(1);
		}
	}

	public function testRoundTrip()
	{
		$token = $this->jwt()->encode($this->claims());
		$claims = $this->jwt()->decode($token);

		$this->assertSame('alice@example.org', $claims['sub']);
		$this->assertSame('ssl://imap.example.org:993', $claims['host']);
		$this->assertSame('enc:secret', $claims['pwd']);
		$this->assertSame(self::ISS, $claims['iss']);
		$this->assertSame(self::AUD, $claims['aud']);
		$this->assertSame($this->now, $claims['iat']);
		$this->assertSame($this->now, $claims['nbf']);
		$this->assertNotEmpty($claims['jti']);
	}

	public function testTokenIsCompactJweWithDirA256Gcm()
	{
		$token = $this->jwt()->encode($this->claims());
		$parts = explode('.', $token);

		$this->assertCount(5, $parts);
		$this->assertSame('', $parts[1]);
		$header = $this->valid_header();
		$this->assertSame('dir', $header['alg']);
		$this->assertSame('A256GCM', $header['enc']);
		$this->assertSame('JWT', $header['typ']);
		$this->assertStringNotContainsString('alice', $token);
		$this->assertStringNotContainsString('alice', persistent_login_jwt::b64url_decode($parts[3]));
	}

	public function testTokensAreUnique()
	{
		$a = $this->jwt()->encode($this->claims());
		$b = $this->jwt()->encode($this->claims());
		$this->assertNotSame($a, $b);
		$this->assertNotSame($this->jwt()->decode($a)['jti'], $this->jwt()->decode($b)['jti']);
	}

	public function testCallerCannotOverrideRegisteredClaims()
	{
		$token = $this->jwt()->encode($this->claims(array('iss' => 'evil', 'aud' => 'evil', 'iat' => 1, 'nbf' => 1)));
		$claims = $this->jwt()->decode($token);
		$this->assertSame(self::ISS, $claims['iss']);
		$this->assertSame(self::AUD, $claims['aud']);
		$this->assertSame($this->now, $claims['iat']);
	}

	public static function tamperedPartProvider()
	{
		return array('header' => array(0), 'iv' => array(2), 'ciphertext' => array(3), 'tag' => array(4));
	}

	#[DataProvider('tamperedPartProvider')]
	public function testTamperedPartIsRejected($index)
	{
		$parts = explode('.', $this->jwt()->encode($this->claims()));
		$raw = persistent_login_jwt::b64url_decode($parts[$index]);
		$raw[0] = chr(ord($raw[0]) ^ 0x01);
		$parts[$index] = persistent_login_jwt::b64url_encode($raw);
		$this->assertRejected(implode('.', $parts));
	}

	public function testNonEmptyEncryptedKeyIsRejected()
	{
		$parts = explode('.', $this->jwt()->encode($this->claims()));
		$parts[1] = 'AAAA';
		$this->assertRejected(implode('.', $parts));
	}

	public function testTruncatedTagIsRejected()
	{
		$parts = explode('.', $this->jwt()->encode($this->claims()));
		$parts[4] = persistent_login_jwt::b64url_encode(substr(persistent_login_jwt::b64url_decode($parts[4]), 0, 8));
		$this->assertRejected(implode('.', $parts));
	}

	public function testWrongSecretIsRejected()
	{
		$token = $this->jwt()->encode($this->claims());
		$this->assertRejected($token, $this->jwt('another-secret-0123456789abcdefghijkl'));
	}

	public function testWrongKeyIdWithCorrectKeyIsRejected()
	{
		$header = $this->valid_header();
		$header['kid'] = 'other';
		$this->assertRejected($this->forge($header, json_encode($this->full_claims())));
	}

	public function testForgedValidTokenIsAccepted()
	{
		// sanity check for forge(), so the rejection tests below are meaningful.
		$claims = $this->jwt()->decode($this->forge($this->valid_header(), json_encode($this->full_claims())));
		$this->assertSame('alice@example.org', $claims['sub']);
	}

	public static function badHeaderProvider()
	{
		return array(
			'alg none' => array(array('alg' => 'none')),
			'alg HS256' => array(array('alg' => 'HS256')),
			'alg RSA-OAEP' => array(array('alg' => 'RSA-OAEP')),
			'enc A128GCM' => array(array('enc' => 'A128GCM')),
			'enc A256CBC-HS512' => array(array('enc' => 'A256CBC-HS512')),
			'typ other' => array(array('typ' => 'JOSE')),
			'extra crit' => array(array('crit' => array('exp'))),
			'extra zip' => array(array('zip' => 'DEF')),
		);
	}

	#[DataProvider('badHeaderProvider')]
	public function testUnsupportedHeaderIsRejected(array $override)
	{
		$header = array_merge($this->valid_header(), $override);
		$this->assertRejected($this->forge($header, json_encode($this->full_claims())));
	}

	public function testUnsignedJwsIsRejected()
	{
		$h = persistent_login_jwt::b64url_encode('{"alg":"none","typ":"JWT"}');
		$p = persistent_login_jwt::b64url_encode(json_encode($this->full_claims()));
		$this->assertRejected($h . '.' . $p . '.');
	}

	public static function malformedTokenProvider()
	{
		return array(
			'empty' => array(''),
			'garbage' => array('not-a-token'),
			'three parts' => array('a.b.c'),
			'six parts' => array('a..b.c.d.e'),
			'invalid base64 chars' => array('a+/=..b.c.d'),
			'padding' => array('YQ==..YQ.YQ.YQ'),
			'oversized' => array(str_repeat('A', persistent_login_jwt::MAX_TOKEN_LEN + 1)),
			'legacy rcmail cookie' => array(base64_encode(random_bytes(64))),
		);
	}

	#[DataProvider('malformedTokenProvider')]
	public function testMalformedTokenIsRejected($token)
	{
		$this->assertRejected($token);
	}

	public function testNonStringTokenIsRejected()
	{
		$this->assertRejected(array('a'));
		$this->assertRejected(null);
	}

	public function testExpiredTokenIsRejected()
	{
		$token = $this->jwt()->encode($this->claims(array('exp' => $this->now + 100)));
		$this->now += 100 + 61;
		$this->assertRejected($token);
	}

	public function testExpiryHonoursLeeway()
	{
		$token = $this->jwt()->encode($this->claims(array('exp' => $this->now + 100)));
		$this->now += 100 + 59;
		$this->assertSame('alice@example.org', $this->jwt()->decode($token)['sub']);
	}

	public function testTokenFromTheFutureIsRejected()
	{
		$token = $this->jwt()->encode($this->claims(array('exp' => $this->now + 10000)));
		$this->now -= 120;
		$this->assertRejected($token);
	}

	public function testExpNotAfterIatIsRejected()
	{
		$this->assertRejected($this->forge($this->valid_header(),
			json_encode($this->full_claims(array('exp' => $this->now)))));
	}

	public static function badClaimsProvider()
	{
		return array(
			'missing sub' => array(array('sub' => null)),
			'empty sub' => array(array('sub' => '')),
			'array sub' => array(array('sub' => array('x'))),
			'missing exp' => array(array('exp' => null)),
			'string exp' => array(array('exp' => '9999999999')),
			'float exp' => array(array('exp' => 9999999999.5)),
			'missing iat' => array(array('iat' => null)),
			'missing nbf' => array(array('nbf' => null)),
			'missing jti' => array(array('jti' => null)),
			'wrong iss' => array(array('iss' => 'evil')),
			'wrong aud' => array(array('aud' => 'evil')),
			'array aud' => array(array('aud' => array('aud-test'))),
			'nbf in future' => array(array('nbf' => 1700000000 + 3600)),
		);
	}

	#[DataProvider('badClaimsProvider')]
	public function testInvalidClaimsAreRejected(array $override)
	{
		$claims = array_filter($this->full_claims($override), function ($v) {
			return $v !== null;
		});
		$this->assertRejected($this->forge($this->valid_header(), json_encode($claims)));
	}

	public static function nonObjectPayloadProvider()
	{
		return array(
			'list' => array('["a","b"]'),
			'scalar' => array('"string"'),
			'invalid json' => array('{"sub":'),
			'too deep' => array('{"sub":"a","x":{"y":{"z":{"w":1}}}}'),
		);
	}

	#[DataProvider('nonObjectPayloadProvider')]
	public function testNonObjectPayloadIsRejected($plaintext)
	{
		$this->assertRejected($this->forge($this->valid_header(), $plaintext));
	}

	public function testWrongIssuerOrAudienceInstanceRejects()
	{
		$token = $this->jwt()->encode($this->claims());
		$this->assertRejected($token, $this->jwt(self::SECRET, 'other', self::AUD));
		$this->assertRejected($token, $this->jwt(self::SECRET, self::ISS, 'other'));
	}

	public static function weakSecretProvider()
	{
		return array('empty' => array(''), 'short' => array(str_repeat('a', 23)), 'null' => array(null));
	}

	#[DataProvider('weakSecretProvider')]
	public function testWeakSecretIsRefused($secret)
	{
		$this->expectException(persistent_login_jwt_exception::class);
		new persistent_login_jwt($secret, self::ISS, self::AUD);
	}

	public function testEncodeRequiresExpAndSub()
	{
		$this->expectException(persistent_login_jwt_exception::class);
		$this->jwt()->encode(array('sub' => 'alice'));
	}

	public function testEncodeRequiresSub()
	{
		$this->expectException(persistent_login_jwt_exception::class);
		$this->jwt()->encode(array('exp' => $this->now + 10));
	}

	public function testEncodeRejectsOversizedToken()
	{
		$this->expectException(persistent_login_jwt_exception::class);
		$this->jwt()->encode($this->claims(array('pwd' => str_repeat('x', persistent_login_jwt::MAX_TOKEN_LEN))));
	}
}
