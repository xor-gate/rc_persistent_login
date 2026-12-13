<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginPluginTest extends TestCase
{
	const SECRET = 'plugin-secret-0123456789abcdefghijklmn';

	private ?string $audit_file = null;

	protected function setUp(): void
	{
		rcmail::reset();
		rcmail::get_instance()->config->values = array(
			'plugins' => array('rc_persistent_login'),
			'plogin_secret' => self::SECRET,
		);
		rcube_utils::$cookies = array();
		$_COOKIE = array();
		$_POST = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		unset($_SERVER['HTTP_X_FORWARDED_FOR']);
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/1';
		$_SESSION = array(
			'password' => rcmail::get_instance()->encrypt('p@ss|word'),
			'storage_host' => 'imap.example.org',
		);
	}

	private function plugin()
	{
		$plugin = new rc_persistent_login();
		$plugin->init();
		return $plugin;
	}

	protected function tearDown(): void
	{
		if ($this->audit_file !== null && is_file($this->audit_file)) {
			unlink($this->audit_file);
		}
	}

	private function enableAudit(): persistent_login_audit_logger
	{
		$filename = tempnam(sys_get_temp_dir(), 'plogin-plugin-audit-');
		$this->assertNotFalse($filename);
		$this->audit_file = $filename;
		rcmail::get_instance()->config->values['plogin_audit_log_file'] = $filename;
		return new persistent_login_audit_logger($filename);
	}

	private function jwt($secret = self::SECRET, $clock = null)
	{
		return new persistent_login_jwt($secret, rc_persistent_login::JWT_ISSUER, rc_persistent_login::JWT_AUDIENCE, 60, $clock);
	}

	private function roamingClaims()
	{
		return persistent_login_roaming::initialize('192.0.2.10', 'Browser/1');
	}

	private function lastCookie()
	{
		$this->assertNotEmpty(rcube_utils::$cookies, 'no cookie was set');
		return end(rcube_utils::$cookies);
	}

	private function assertCookieRemoved()
	{
		$cookie = $this->lastCookie();
		$this->assertSame('_pt', $cookie['name']);
		$this->assertSame('', $cookie['value']);
		$this->assertLessThan(time(), $cookie['exp']);
	}

	private function loginArgs()
	{
		return array('user' => '', 'pass' => '', 'host' => 'ssl://imap.example.org:993',
			'cookiecheck' => true, 'valid' => false, 'abort' => false);
	}

	public function testInitRegistersHooks()
	{
		$plugin = $this->plugin();
		$this->assertSame(
			array('template_object_loginform', 'startup', 'authenticate', 'login_after', 'login_failed', 'logout_after'),
			array_keys($plugin->hooks));
		$this->assertTrue($plugin->config_loaded);
	}

	public function testInitFallsBackToDesKey()
	{
		rcmail::get_instance()->config->values['plogin_secret'] = '';
		rcmail::get_instance()->config->values['des_key'] = self::SECRET;
		$this->assertNotEmpty($this->plugin()->hooks);
	}

	public function testInitDisablesPluginWithoutUsableSecret()
	{
		$config = rcmail::get_instance()->config;
		foreach (array('', 'too-short', rc_persistent_login::DEFAULT_DES_KEY) as $des_key) {
			$config->values['plogin_secret'] = '';
			$config->values['des_key'] = $des_key;
			$this->assertSame(array(), @$this->plugin()->hooks, "des_key '$des_key' must not be accepted");
		}
	}

	public function testInitHonoursNetmaskWhitelist()
	{
		rcmail::get_instance()->config->values['plogin_netmask_whitelist'] = array('10.0.0.0/8');
		$this->assertSame(array(), $this->plugin()->hooks);

		$_SERVER['REMOTE_ADDR'] = '10.1.2.3';
		$this->assertNotEmpty($this->plugin()->hooks);
	}

	public function testLoginWithRememberMeSetsEncryptedJwtCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array('action' => null));

		$cookie = $this->lastCookie();
		$this->assertSame('_pt', $cookie['name']);
		$this->assertEqualsWithDelta(time() + 4320 * 60, $cookie['exp'], 5);
		$this->assertStringNotContainsString('alice', $cookie['value']);
		$this->assertStringNotContainsString('p@ss', $cookie['value']);

		$claims = $this->jwt()->decode($cookie['value']);
		$this->assertSame('alice@example.org', $claims['sub']);
		$this->assertSame('ssl://imap.example.org:993', $claims['host']);
		$this->assertSame($_SESSION['password'], $claims['pwd']);
		$this->assertSame($cookie['exp'], $claims['exp']);
		$this->assertSame('192.0.2.10', $claims['roam_ipcurrent']);
		$this->assertNull($claims['roam_ipprevious']);
	}

	private function expiryForConfig($value)
	{
		rcmail::get_instance()->config->values['plogin_expire_time_min'] = $value;
		rcube_utils::$cookies = array();
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$cookie = $this->lastCookie();
		$this->assertSame($cookie['exp'], $this->jwt()->decode($cookie['value'])['exp']);
		return $cookie['exp'] - time();
	}

	public function testExpireTimeIsConfiguredInMinutes()
	{
		$this->assertEqualsWithDelta(90 * 60, $this->expiryForConfig(90), 5);
		$this->assertEqualsWithDelta(15 * 60, $this->expiryForConfig('15'), 5);
	}

	public function testInvalidExpireTimeFallsBackToDefault()
	{
		foreach (array(0, -5, 'abc', 1.5, '', array(10)) as $value) {
			$this->assertEqualsWithDelta(rc_persistent_login::DEFAULT_EXPIRE_TIME_MIN * 60,
				$this->expiryForConfig($value), 5, var_export($value, true));
		}
	}

	public function testLegacyRememberMeFieldIsIgnored()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_ifpl'] = '1';
		$plugin->login_after(array());
		$this->assertSame(array(), rcube_utils::$cookies);
	}

	public function testLoginWithoutRememberMeSetsNoCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$this->assertSame(array(), rcube_utils::$cookies);
	}

	public function testMissingUserAgentPreventsCookieIssuance()
	{
		unset($_SERVER['HTTP_USER_AGENT']);
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$this->assertSame(array(), rcube_utils::$cookies);
	}

	public function testAuthenticateWithValidCookieLogsIn()
	{
		$_COOKIE['_pt'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'ssl://imap.example.org:993',
			'pwd' => rcmail::get_instance()->encrypt('p@ss|word'),
			'exp' => time() + 3600,
		) + $this->roamingClaims());

		$args = $this->plugin()->authenticate(array('host' => 'other'));

		$this->assertSame('alice@example.org', $args['user']);
		$this->assertSame('p@ss|word', $args['pass']);
		$this->assertSame('ssl://imap.example.org:993', $args['host']);
		$this->assertFalse($args['cookiecheck']);
		$this->assertTrue($args['valid']);
		$this->assertFalse($args['abort']);
		$this->assertSame(array(), rcube_utils::$cookies);
	}

	public function testRememberedLoginRefreshesCookie()
	{
		$plugin = $this->plugin();
		$_POST['_plogin'] = '1';
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$first = $this->lastCookie()['value'];

		// next visit: new request, cookie present, no form post.
		$_POST = array();
		$_COOKIE['_pt'] = $first;
		$plugin = $this->plugin();
		$args = $plugin->authenticate(array());
		$this->assertSame('p@ss|word', $args['pass']);
		$plugin->login_after(array());

		$second = $this->lastCookie()['value'];
		$this->assertNotSame($first, $second);
		$claims = $this->jwt()->decode($second);
		$this->assertSame('alice@example.org', $claims['sub']);
		$this->assertSame($this->jwt()->decode($first)['roam_rtok'], $claims['roam_rtok']);
	}

	public function testRoamingCookieRotatesAfterSuccessfulLoginOnAnotherNetwork()
	{
		$plugin = $this->plugin();
		$_POST['_plogin'] = '1';
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$_COOKIE['_pt'] = $this->lastCookie()['value'];
		$initial = $this->jwt()->decode($_COOKIE['_pt']);

		$_POST = array();
		rcube_utils::$cookies = array();
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$_SERVER['HTTP_X_FORWARDED_FOR'] = $initial['roam_ipcurrent'];
		$plugin = $this->plugin();
		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$this->assertSame(array(), rcube_utils::$cookies);
		$plugin->login_after(array());

		$_COOKIE['_pt'] = $this->lastCookie()['value'];
		$rotated = $this->jwt()->decode($_COOKIE['_pt']);
		$this->assertSame('2001:db8::10', $rotated['roam_ipcurrent']);
		$this->assertSame($initial['roam_ipcurrent'], $rotated['roam_ipprevious']);
		$this->assertSame($initial['roam_ua_hash'], $rotated['roam_ua_hash']);
		$this->assertNotSame($initial['roam_rtok'], $rotated['roam_rtok']);
		$this->assertTrue($this->plugin()->authenticate($this->loginArgs())['valid']);
	}

	#[DataProvider('userAgentMismatchNetworks')]
	public function testUserAgentChangeRejectsAndExpiresCookie(string $ip): void
	{
		$_COOKIE['_pt'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'],
			'exp' => time() + 3600,
		) + $this->roamingClaims());
		$_SERVER['REMOTE_ADDR'] = $ip;
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/2';
		$plugin = $this->plugin();

		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
		$this->assertCookieRemoved();
		$plugin->login_after(array());
		$this->assertCount(1, rcube_utils::$cookies);
	}

	public static function userAgentMismatchNetworks(): array
	{
		return array(
			'same IP' => array('192.0.2.10'),
			'changed IP' => array('2001:db8::10'),
		);
	}

	public function testInvalidCookiesAreRemovedAndIgnored()
	{
		$roaming = $this->roamingClaims();
		$tokens = array(
			'garbage' => 'garbage',
			'legacy format' => base64_encode('42|alice|enc:x|host|9999999999'),
			'wrong secret' => $this->jwt('another-secret-0123456789abcdefghijk')->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'enc:eA==', 'exp' => time() + 60)),
			'expired' => $this->jwt(self::SECRET, function () { return time() - 7200; })->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'enc:eA==', 'exp' => time() - 3600)),
			'missing host' => $this->jwt()->encode(
				array('sub' => 'alice', 'pwd' => 'enc:eA==', 'exp' => time() + 60) + $roaming),
			'non string pwd' => $this->jwt()->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => array('x'), 'exp' => time() + 60) + $roaming),
			'undecryptable pwd' => $this->jwt()->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'plain', 'exp' => time() + 60) + $roaming),
			'pre-roaming JWE' => $this->jwt()->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => $_SESSION['password'], 'exp' => time() + 60)),
		);

		foreach ($tokens as $name => $token) {
			rcube_utils::$cookies = array();
			$_COOKIE['_pt'] = $token;
			$input = $this->loginArgs();
			$plugin = $this->plugin();

			$this->assertSame($input, $plugin->authenticate($input), $name);
			$plugin->login_after(array());
			$this->assertCount(1, rcube_utils::$cookies, $name);
			$this->assertCookieRemoved();
		}
	}

	public function testArrayCookieIsIgnored()
	{
		$_COOKIE['_pt'] = array('x');
		$plugin = $this->plugin();
		$this->assertSame(array('action' => 'mail'), $plugin->startup(array('action' => 'mail')));
		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
	}

	public function testFailedRememberedLoginExpiresCookie(): void
	{
		$_COOKIE['_pt'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'],
			'exp' => time() + 3600,
		) + $this->roamingClaims());
		$plugin = $this->plugin();
		$auth = $plugin->authenticate($this->loginArgs());
		$this->assertTrue($auth['valid']);
		$this->assertSame(array(), rcube_utils::$cookies);

		$args = array('user' => $auth['user'], 'host' => $auth['host']);
		$this->assertSame($args, ($plugin->hooks['login_failed'])($args));
		$this->assertCookieRemoved();
	}

	public function testFailedFormLoginDoesNotExpireCookie(): void
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		($plugin->hooks['login_failed'])(array());
		$this->assertSame(array(), rcube_utils::$cookies);
	}

	public function testLogoutRemovesCookie()
	{
		$_COOKIE['_pt'] = 'anything';
		$this->assertSame(array('x' => 1), $this->plugin()->logout_after(array('x' => 1)));
		$this->assertCookieRemoved();
	}

	public function testAuditsCreationUseRoamingRefreshAndExplicitLogout(): void
	{
		$logger = $this->enableAudit();
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$_COOKIE['_pt'] = $this->lastCookie()['value'];
		$_POST = array();

		foreach (array('192.0.2.10', '2001:db8::10') as $ip) {
			$_SERVER['REMOTE_ADDR'] = $ip;
			$plugin = $this->plugin();
			$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
			$plugin->login_after(array());
			$_COOKIE['_pt'] = $this->lastCookie()['value'];
		}
		$logout = array('user' => 'alice@example.org', 'host' => 'imap.example.org', 'lang' => 'en_US');
		$this->assertSame($logout, $this->plugin()->logout_after($logout));
		$this->assertCookieRemoved();
		$_COOKIE = array();
		$this->plugin()->logout_after($logout);
		$_COOKIE['_pt'] = 'present';
		$this->plugin()->logout_after(array());

		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_destroy,
			persistent_login_audit_log_event_id::ev_session_refresh,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_created,
		), array_column($entries, 'event_id'));
		$this->assertSame(array_fill(0, 5, 'alice@example.org'), array_column($entries, 'username'));
	}

	public function testAuditsOnlyFailuresWithAVerifiedUsername(): void
	{
		$logger = $this->enableAudit();
		$claims = array(
			'sub' => 'verified@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'],
		) + $this->roamingClaims();
		$wrong_scope = new persistent_login_jwt(self::SECRET, 'not-the-plugin', rc_persistent_login::JWT_AUDIENCE);
		$tokens = array(
			$this->jwt(self::SECRET, fn () => time() - 7200)->encode(array('exp' => time() - 3600) + $claims),
			$this->jwt()->encode(array('exp' => time() + 3600, 'pwd' => 'not-encrypted') + $claims),
			$wrong_scope->encode(array('exp' => time() + 3600) + $claims),
			'garbage',
		);
		$submitted = array('user' => 'untrusted@example.org') + $this->loginArgs();
		foreach ($tokens as $token) {
			$_COOKIE['_pt'] = $token;
			$this->assertSame($submitted, $this->plugin()->authenticate($submitted));
			$this->assertCookieRemoved();
		}
		$_COOKIE['_pt'] = $this->jwt()->encode(array('exp' => time() + 3600) + $claims);
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/2';
		$this->assertSame($submitted, $this->plugin()->authenticate($submitted));
		$this->assertCookieRemoved();
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/1';
		$plugin = $this->plugin();
		$this->assertTrue($plugin->authenticate($submitted)['valid']);
		$plugin->login_failed($submitted);
		$this->assertCookieRemoved();

		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_expired,
		), array_column($entries, 'event_id'));
		$this->assertSame(array_fill(0, 4, 'verified@example.org'), array_column($entries, 'username'));
	}

	public function testDisabledAndUnwritableAuditDoNotChangeCookieIssuance(): void
	{
		$this->enableAudit();
		$previous = ini_set('error_log', $this->audit_file);
		try {
			foreach (array('', dirname($this->audit_file)) as $filename) {
				rcmail::get_instance()->config->values['plogin_audit_log_file'] = $filename;
				$_POST['_plogin'] = '1';
				$plugin = $this->plugin();
				$plugin->authenticate($this->loginArgs());
				$plugin->login_after(array());
				$this->assertSame('alice@example.org', $this->jwt()->decode($this->lastCookie()['value'])['sub']);
				if ($filename === '') {
					$this->assertSame('', file_get_contents($this->audit_file));
				}
			}
			$this->assertStringContainsString('unable to write persistent login audit event (ev_session_created)',
				file_get_contents($this->audit_file));
		}
		finally {
			ini_set('error_log', $previous);
		}
	}

	public function testStartupRedirectsGetWithCookieToLoginAndRestoresAction()
	{
		$_COOKIE['_pt'] = 'anything';
		$plugin = $this->plugin();

		$this->assertSame(array('action' => 'login'), $plugin->startup(array('action' => 'show')));
		$this->assertSame(array('action' => 'show'), $plugin->login_after(array('action' => null)));
	}

	public function testStartupDoesNotRestoreKeepAlive()
	{
		$_COOKIE['_pt'] = 'anything';
		$plugin = $this->plugin();
		$plugin->startup(array('action' => 'keep-alive'));
		$this->assertSame(array('action' => null), $plugin->login_after(array('action' => null)));
	}

	public function testStartupIgnoresNonGetAndMissingCookie()
	{
		$plugin = $this->plugin();
		$this->assertSame(array('action' => 'show'), $plugin->startup(array('action' => 'show')));

		$_COOKIE['_pt'] = 'anything';
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$this->assertSame(array('action' => 'show'), $plugin->startup(array('action' => 'show')));
	}
}
