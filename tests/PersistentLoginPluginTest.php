<?php

use PHPUnit\Framework\TestCase;

class PersistentLoginPluginTest extends TestCase
{
	const SECRET = 'plugin-secret-0123456789abcdefghijklmn';

	protected function setUp(): void
	{
		rcmail::reset();
		rcmail::get_instance()->config->values = array(
			'plugins' => array('persistent_login'),
			'ifpl_secret' => self::SECRET,
		);
		rcube_utils::$cookies = array();
		$_COOKIE = array();
		$_POST = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		unset($_SERVER['HTTP_X_FORWARDED_FOR']);
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SESSION = array(
			'password' => rcmail::get_instance()->encrypt('p@ss|word'),
			'storage_host' => 'imap.example.org',
		);
	}

	private function plugin()
	{
		$plugin = new persistent_login();
		$plugin->init();
		return $plugin;
	}

	private function jwt($secret = self::SECRET, $clock = null)
	{
		return new persistent_login_jwt($secret, persistent_login::JWT_ISSUER, persistent_login::JWT_AUDIENCE, 60, $clock);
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
			array('template_object_loginform', 'startup', 'authenticate', 'login_after', 'logout_after'),
			array_keys($plugin->hooks));
		$this->assertTrue($plugin->config_loaded);
	}

	public function testInitFallsBackToDesKey()
	{
		rcmail::get_instance()->config->values['ifpl_secret'] = '';
		rcmail::get_instance()->config->values['des_key'] = 'Zr7kQ2pW9xLm4Tb8Nc1Vd6Yh';
		$this->assertNotEmpty($this->plugin()->hooks);
	}

	public function testInitDisablesPluginWithoutUsableSecret()
	{
		$config = rcmail::get_instance()->config;
		foreach (array('', 'too-short', persistent_login::DEFAULT_DES_KEY) as $des_key) {
			$config->values['ifpl_secret'] = '';
			$config->values['des_key'] = $des_key;
			$this->assertSame(array(), @$this->plugin()->hooks, "des_key '$des_key' must not be accepted");
		}
	}

	public function testInitHonoursNetmaskWhitelist()
	{
		rcmail::get_instance()->config->values['ifpl_netmask_whitelist'] = array('10.0.0.0/8');
		$this->assertSame(array(), $this->plugin()->hooks);

		$_SERVER['REMOTE_ADDR'] = '10.1.2.3';
		$this->assertNotEmpty($this->plugin()->hooks);
	}

	public function testLoginWithRememberMeSetsEncryptedJwtCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_ifpl'] = '1';
		$plugin->login_after(array('action' => null));

		$cookie = $this->lastCookie();
		$this->assertSame('_pt', $cookie['name']);
		$this->assertEqualsWithDelta(time() + 259200, $cookie['exp'], 5);
		$this->assertStringNotContainsString('alice', $cookie['value']);
		$this->assertStringNotContainsString('p@ss', $cookie['value']);

		$claims = $this->jwt()->decode($cookie['value']);
		$this->assertSame('alice@example.org', $claims['sub']);
		$this->assertSame('ssl://imap.example.org:993', $claims['host']);
		$this->assertSame($_SESSION['password'], $claims['pwd']);
		$this->assertSame($cookie['exp'], $claims['exp']);
	}

	public function testLoginWithoutRememberMeSetsNoCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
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
		));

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
		$_POST['_ifpl'] = '1';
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
		$this->assertSame('alice@example.org', $this->jwt()->decode($second)['sub']);
	}

	public function testInvalidCookiesAreRemovedAndIgnored()
	{
		$tokens = array(
			'garbage' => 'garbage',
			'legacy format' => base64_encode('42|alice|enc:x|host|9999999999'),
			'wrong secret' => $this->jwt('another-secret-0123456789abcdefghijk')->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'enc:eA==', 'exp' => time() + 60)),
			'expired' => $this->jwt(self::SECRET, function () { return time() - 7200; })->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'enc:eA==', 'exp' => time() - 3600)),
			'missing host' => $this->jwt()->encode(
				array('sub' => 'alice', 'pwd' => 'enc:eA==', 'exp' => time() + 60)),
			'non string pwd' => $this->jwt()->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => array('x'), 'exp' => time() + 60)),
			'undecryptable pwd' => $this->jwt()->encode(
				array('sub' => 'alice', 'host' => 'h', 'pwd' => 'plain', 'exp' => time() + 60)),
		);

		foreach ($tokens as $name => $token) {
			rcube_utils::$cookies = array();
			$_COOKIE['_pt'] = $token;
			$input = $this->loginArgs();

			$this->assertSame($input, $this->plugin()->authenticate($input), $name);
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

	public function testLogoutRemovesCookie()
	{
		$_COOKIE['_pt'] = 'anything';
		$this->assertSame(array('x' => 1), $this->plugin()->logout_after(array('x' => 1)));
		$this->assertCookieRemoved();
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
