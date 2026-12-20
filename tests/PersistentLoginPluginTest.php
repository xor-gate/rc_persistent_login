<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginPluginTest extends TestCase
{
	private const UUID_V7_PATTERN = '/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/';
	const SECRET = 'plugin-secret-0123456789abcdefghijklmn';

	private ?string $audit_file = null;
	private $webhook_process = null;
	private array $webhook_pipes = array();

	protected function setUp(): void
	{
		rcmail::reset();
		rcmail::get_instance()->config->values = array(
			'plugins' => array('rc_persistent_login'),
			'plogin_secret' => self::SECRET,
		);
		persistent_login_plugin_stub::$cookies = array();
		$_COOKIE = array();
		$_GET = array();
		$_POST = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$_SERVER['HTTPS'] = 'on';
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
		$plugin = new persistent_login_plugin_stub();
		$plugin->init();
		return $plugin;
	}

	protected function tearDown(): void
	{
		if (is_resource($this->webhook_process)) {
			$status = proc_get_status($this->webhook_process);
			if ($status['running']) {
				proc_terminate($this->webhook_process);
			}
			foreach ($this->webhook_pipes as $pipe) {
				fclose($pipe);
			}
			proc_close($this->webhook_process);
		}
		if ($this->audit_file !== null && is_file($this->audit_file)) {
			unlink($this->audit_file);
		}
	}

	private function startWebhook(int $requests, int $status = 204): string
	{
		$script = <<<'PHP'
			$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
			if (!$server) {
				fwrite(STDERR, $error);
				exit(1);
			}
			echo stream_socket_get_name($server, false), "\n";
			for ($i = 0; $i < (int) $argv[1]; ++$i) {
				$client = stream_socket_accept($server, 10);
				if (!$client) {
					exit(2);
				}
				stream_set_timeout($client, 5);
				$request = rtrim(fgets($client));
				$headers = array();
				while (($line = fgets($client)) !== false && rtrim($line) !== '') {
					[$name, $value] = explode(':', $line, 2);
					$headers[strtolower($name)] = trim($value);
				}
				$body = '';
				while (strlen($body) < (int) ($headers['content-length'] ?? 0)) {
					$chunk = fread($client, (int) $headers['content-length'] - strlen($body));
					if ($chunk === false || $chunk === '') {
						exit(3);
					}
					$body .= $chunk;
				}
				$location = (int) $argv[2] === 302
					? 'Location: http://' . stream_socket_get_name($server, false) . "/redirected\r\n" : '';
				fwrite($client, "HTTP/1.1 $argv[2] Test\r\n{$location}Content-Length: 0\r\nConnection: close\r\n\r\n");
				fclose($client);
				echo json_encode(array($request, $headers, $body), JSON_THROW_ON_ERROR), "\n";
			}
			fclose($server);
			PHP;
		$this->webhook_process = proc_open(array(PHP_BINARY, '-r', $script, (string) $requests, (string) $status),
			array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $this->webhook_pipes);
		$this->assertIsResource($this->webhook_process);
		stream_set_timeout($this->webhook_pipes[1], 10);
		$address = fgets($this->webhook_pipes[1]);
		$this->assertNotFalse($address);
		return 'http://' . trim($address) . '/audit?source=roundcube';
	}

	private function webhookRequest(): array
	{
		$line = fgets($this->webhook_pipes[1]);
		$this->assertNotFalse($line);
		return json_decode($line, true, flags: JSON_THROW_ON_ERROR);
	}

	private function enableAudit(): persistent_login_audit_logger
	{
		$filename = tempnam(sys_get_temp_dir(), 'plogin-plugin-audit-');
		$this->assertNotFalse($filename);
		$this->audit_file = $filename;
		rcmail::get_instance()->config->values['plogin_audit_log'] = $filename;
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
		$this->assertNotEmpty(persistent_login_plugin_stub::$cookies, 'no cookie was set');
		return end(persistent_login_plugin_stub::$cookies);
	}

	private function assertCookieRemoved()
	{
		$cookie = $this->lastCookie();
		$this->assertSame('__Host-plogin', $cookie['name']);
		$this->assertSame('', $cookie['value']);
		$this->assertLessThan(time(), $cookie['exp']);
		$this->assertHostCookieOptions($cookie);
	}

	private function assertHostCookieOptions(array $cookie): void
	{
		$this->assertSame(array(
			'expires' => $cookie['exp'], 'path' => '/', 'secure' => true, 'httponly' => true,
			'samesite' => session_get_cookie_params()['samesite'],
		), $cookie['options']);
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
			array('template_object_loginform', 'startup', 'unauthenticated', 'authenticate', 'login_after', 'login_failed',
				'logout_after', 'keep_alive', 'refresh'),
			array_keys($plugin->hooks));
		$this->assertTrue($plugin->config_loaded);
	}

	public function testPluginDoesNotRegisterHooksOnHttp(): void
	{
		$_SERVER['HTTPS'] = 'off';
		$this->assertSame(array(), $this->plugin()->hooks);
	}

	#[DataProvider('disabledPreferencesDebugValues')]
	public function testPreferencesAreDisabledUnlessDebugIsBooleanTrue(mixed $debug): void
	{
		rcmail::get_instance()->config->values['plogin_debug_enable'] = $debug;
		$plugin = $this->plugin();
		$this->assertArrayNotHasKey('preferences_sections_list', $plugin->hooks);
		$this->assertArrayNotHasKey('preferences_list', $plugin->hooks);
		$sections = array('list' => array('general' => array('id' => 'general')));
		$prefs = array('section' => 'plogin_persistent_login', 'blocks' => array(), 'current' => 'plogin_persistent_login');
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$this->assertSame($sections, $plugin->preferences_sections_list($sections));
		$this->assertSame($prefs, $plugin->preferences_list($prefs));
	}

	public static function disabledPreferencesDebugValues(): array
	{
		return array('false' => array(false), 'string true' => array('true'), 'integer one' => array(1), 'null' => array(null));
	}

	public function testPreferencesShowOnlyCurrentClientIdWithoutSideEffects(): void
	{
		$logger = $this->enableAudit();
		$rcmail = rcmail::get_instance();
		$rcmail->config->values['plogin_debug_enable'] = true;
		$rcmail->config->values['plogin_cookie_name'] = 'test-plogin';
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$cookie = $this->lastCookie();
		$entries = $logger->log_fetch_last_entries(10);
		$this->assertCount(1, $entries);
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $entries[0]->client_id);

		$_POST = array();
		$_COOKIE[$cookie['name']] = $cookie['value'];
		$_SESSION += array('user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993);
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$prefs = array('section' => 'plogin_persistent_login', 'blocks' => array(), 'current' => 'plogin_persistent_login');
		persistent_login_plugin_stub::$cookies = array();

		foreach (array($this->audit_file, '') as $audit_log) {
			$rcmail->config->values['plogin_audit_log'] = $audit_log;
			$plugin = $this->plugin();
			$sections = ($plugin->hooks['preferences_sections_list'])(array('list' => array(), 'cols' => array('section')));
			$this->assertSame('Persistent Login', $sections['list']['plogin_persistent_login']['section']);
			$list = $plugin->hooks['preferences_list'];
			$other = array('section' => 'general') + $prefs;
			$this->assertSame($other, $list($other));
			$discovered = $list(array('current' => null) + $prefs);
			$this->assertSame('No remembered client ID available.',
				$discovered['blocks']['plogin_persistent_login']['options']['plogin_client_id']['content']);
			$this->assertSame('No remembered client ID available.',
				$discovered['blocks']['plogin_persistent_login']['options']['plogin_client_created']['content']);
			$this->assertSame('No remembered login available.',
				$discovered['blocks']['plogin_persistent_login']['options']['plogin_expire_time']['content']);
			$this->assertSame('No remembered login available.',
				$discovered['blocks']['plogin_persistent_login']['options']['plogin_created_time']['content']);
			$shown = $list($prefs);
			$this->assertSame(array('title' => 'Client ID', 'content' => $entries[0]->client_id),
				$shown['blocks']['plogin_persistent_login']['options']['plogin_client_id']);
			$this->assertSame(array('title' => 'Client created', 'content' => (new UUIDv7())->format($entries[0]->client_id)),
				$shown['blocks']['plogin_persistent_login']['options']['plogin_client_created']);
			if (extension_loaded('intl')) {
				$_SESSION['language'] = 'nl_NL';
				$this->assertSame((new UUIDv7())->format($entries[0]->client_id, locale: 'nl_NL'),
					$list($prefs)['blocks']['plogin_persistent_login']['options']['plogin_client_created']['content']);
				$this->assertMatchesRegularExpression('/\A(maandag|dinsdag|woensdag|donderdag|vrijdag|zaterdag|zondag), /',
					(new UUIDv7())->format($entries[0]->client_id, locale: 'nl_NL'));
				unset($_SESSION['language']);
			}
			$this->assertSame('Expire time', $shown['blocks']['plogin_persistent_login']['options']['plogin_expire_time']['title']);
			$this->assertSame('Created time', $shown['blocks']['plogin_persistent_login']['options']['plogin_created_time']['title']);
			$this->assertMatchesRegularExpression(
				'/\A<span title="[^"]+">After today<\/span>\z/',
				$shown['blocks']['plogin_persistent_login']['options']['plogin_expire_time']['content']
			);
			$this->assertMatchesRegularExpression(
				'/\A<span title="[^"]+">Just now<\/span>\z/',
				$shown['blocks']['plogin_persistent_login']['options']['plogin_created_time']['content']
			);
			$this->assertArrayNotHasKey('preferences_save', $plugin->hooks);
		}

		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertEquals($entries, $logger->log_fetch_last_entries(10));
	}

	public function testPreferencesShowHumanReadableExpiryWithFullDateTooltip(): void
	{
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$plugin = $this->plugin();
		$plugin->preferences_sections_list(array('list' => array()));
		$_SESSION += array(
			'user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993,
		);
		$prefs = array('section' => 'plogin_persistent_login', 'blocks' => array(), 'current' => 'plogin_persistent_login');
		$cases = array(
			30 => 'Within one minute',
			180 => 'Within the hour',
			4000 => 'Later today',
			2 * 86400 => 'After today',
			9 * 86400 => 'After a week',
			21 * 86400 => 'In a few weeks',
			32 * 86400 => 'In more than a month',
		);

		foreach ($cases as $remaining => $description) {
			$expires = time() + $remaining;
			$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
				'sub' => 'alice@example.org', 'host' => 'ssl://imap.example.org',
				'pwd' => $_SESSION['password'], 'exp' => $expires,
				'client_id' => (new UUIDv7())->create()->toString(),
			) + $this->roamingClaims());
			$options = $plugin->preferences_list($prefs)['blocks']['plogin_persistent_login']['options'];

			$this->assertSame(
				'<span title="' . date('l, j F, H:i:s', $expires) . '">' . $description . '</span>',
				$options['plogin_expire_time']['content']
			);
		}
	}

	public function testPreferencesShowHumanReadableCreationTimeWithFullDateTooltip(): void
	{
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$plugin = $this->plugin();
		$plugin->preferences_sections_list(array('list' => array()));
		$_SESSION += array(
			'user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993,
		);
		$prefs = array('section' => 'plogin_persistent_login', 'blocks' => array(), 'current' => 'plogin_persistent_login');
		$cases = array(
			30 => 'Just now',
			180 => 'Within the last hour',
			4000 => 'Earlier today',
			2 * 86400 => 'A few days ago',
			9 * 86400 => 'Over a week ago',
			21 * 86400 => 'A few weeks ago',
			32 * 86400 => 'Over a month ago',
		);

		foreach ($cases as $age => $description) {
			$issued_at = time() - $age;
			$expires = time() + 3600;
			$_COOKIE['__Host-plogin'] = $this->jwt(self::SECRET, fn () => $issued_at)->encode(array(
				'sub' => 'alice@example.org', 'host' => 'ssl://imap.example.org',
				'pwd' => $_SESSION['password'], 'exp' => $expires,
				'client_id' => (new UUIDv7())->create()->toString(),
			) + $this->roamingClaims());
			$options = $plugin->preferences_list($prefs)['blocks']['plogin_persistent_login']['options'];

			$this->assertSame(
				'<span title="' . date('l, j F, H:i:s', $issued_at) . '">' . $description . '</span>',
				$options['plogin_created_time']['content']
			);
		}
	}

	public function testPreferencesHideUnavailableOrUnverifiedClientId(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$plugin = $this->plugin();
		($plugin->hooks['preferences_sections_list'])(array('list' => array()));
		$list = $plugin->hooks['preferences_list'];
		$prefs = array('section' => 'plogin_persistent_login', 'blocks' => array(), 'current' => 'plogin_persistent_login');
		$active = $_SESSION + array('user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993);
		$now = time();
		$claims = array(
			'sub' => 'alice@example.org', 'host' => 'ssl://imap.example.org', 'pwd' => $_SESSION['password'],
			'exp' => $now + 3600, 'client_id' => (new UUIDv7())->create()->toString(),
		) + $this->roamingClaims();
		$valid = $this->jwt()->encode($claims);
		$legacy = $claims;
		unset($legacy['client_id']);

		foreach (array(
			'missing cookie' => array(null, $active),
			'invalid cookie' => array('invalid', $active),
			'legacy cookie' => array($this->jwt()->encode($legacy), $active),
			'expired within clock leeway' => array(
				$this->jwt(self::SECRET, fn () => $now - 120)->encode(array('exp' => $now - 1) + $claims), $active),
			'no web session' => array($valid, array('user_id' => null) + $active),
			'wrong account' => array($this->jwt()->encode(array('sub' => 'other@example.org') + $claims), $active),
			'wrong IMAP endpoint' => array($valid, array('storage_port' => 999) + $active),
		) as $case => [$cookie, $session]) {
			$_COOKIE = $cookie === null ? array() : array('__Host-plogin' => $cookie);
			$_SESSION = $session;
			$result = $list($prefs);
			$this->assertSame('No remembered client ID available.',
				$result['blocks']['plogin_persistent_login']['options']['plogin_client_id']['content'], $case);
		}

		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertSame(array(), $logger->log_fetch_last_entries(10));
	}

	public function testUnprefixedConfiguredNameIsPrefixedAndLegacyCookieIgnored(): void
	{
		rcmail::get_instance()->config->values['plogin_cookie_name'] = '_pt';
		$_COOKIE['_pt'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => time() + 3600,
		) + $this->roamingClaims());
		$plugin = $this->plugin();
		$args = array('task' => 'login', 'action' => '');
		$this->assertSame($args, $plugin->startup($args));
		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$this->assertSame('__Host-_pt', $this->lastCookie()['name']);
	}

	public static function cookieNameProvider(): array
	{
		return array(
			'plain' => array('webmail', '__Host-webmail'),
			'prefixed' => array('__Host-webmail', '__Host-webmail'),
			'lowercase prefix' => array('__host-webmail', '__Host-webmail'),
			'other prefix' => array('__Secure-x', '__Host-plogin'),
			'space' => array('a b', '__Host-plogin'),
			'empty' => array('', '__Host-plogin'),
			'prefix only' => array('__Host-', '__Host-plogin'),
			'array' => array(array('x'), '__Host-plogin'),
		);
	}

	#[DataProvider('cookieNameProvider')]
	public function testConfiguredCookieNameIsAlwaysHostPrefixed($configured, string $expected): void
	{
		rcmail::get_instance()->config->values['plogin_cookie_name'] = $configured;
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$this->assertSame($expected, $this->lastCookie()['name']);
	}

	public function testHostCookieOverridesSessionScopeAndKeepsSameSite(): void
	{
		$original = session_get_cookie_params();
		try {
			$this->assertTrue(session_set_cookie_params(array(
				'path' => '/webmail', 'domain' => 'example.org', 'samesite' => 'Strict',
			)));
			rcmail::get_instance()->config->values['plogin_cookie_name'] = 'webmail';
			$_POST['_plogin'] = '1';
			$plugin = $this->plugin();
			$plugin->authenticate($this->loginArgs());
			$plugin->login_after(array());
			$cookie = $this->lastCookie();
			$this->assertSame('__Host-webmail', $cookie['name']);
			$this->assertSame('Strict', $cookie['options']['samesite']);
			$this->assertHostCookieOptions($cookie);
		}
		finally {
			session_set_cookie_params($original);
		}
	}

	#[DataProvider('invalidPluginSecrets')]
	public function testInitDisablesPluginAndReportsInvalidSecret(mixed $secret, bool $unset = false): void
	{
		$config = rcmail::get_instance()->config;
		$config->values['des_key'] = self::SECRET;
		if ($unset) {
			unset($config->values['plogin_secret']);
		}
		else {
			$config->values['plogin_secret'] = $secret;
		}
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$this->assertSame(array(), $this->plugin()->hooks);
			$this->assertStringContainsString('"plogin_secret" is required and must be a string of at least 32 bytes',
				file_get_contents($errors));
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	public static function invalidPluginSecrets(): array
	{
		return array(
			'missing' => array(null, true),
			'empty' => array(''),
			'too short' => array(str_repeat('x', 31)),
			'null' => array(null),
			'integer' => array(123),
			'array' => array(array()),
		);
	}

	public function testInitAcceptsMinimumLengthPluginSecret(): void
	{
		rcmail::get_instance()->config->values['plogin_secret'] = str_repeat('x', 32);
		$this->assertNotEmpty($this->plugin()->hooks);
	}

	public function testLoginWithRememberMeSetsEncryptedJwtCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array('action' => null));

		$cookie = $this->lastCookie();
		$this->assertSame('__Host-plogin', $cookie['name']);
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
		persistent_login_plugin_stub::$cookies = array();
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

	public function testAbsoluteLifetimeRejectsAndAuditsAnOldClientId(): void
	{
		$logger = $this->enableAudit();
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken(array(
			'client_id' => (new UUIDv7())->create(
				new DateTimeImmutable('@' . (time() - 31 * 86400))
			)->toString(),
		));

		$plugin = $this->plugin();
		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
		$this->assertCookieRemoved();
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_rejected,
			persistent_login_audit_log_event_id::ev_session_expired,
		), array_column($logger->log_fetch_last_entries(10), 'event_id'));
	}

	public function testAbsoluteLifetimeCanBeConfigured(): void
	{
		rcmail::get_instance()->config->values['plogin_max_lifetime_days'] = 45;
		$client_id = (new UUIDv7())->create(
			new DateTimeImmutable('@' . (time() - 44 * 86400))
		);
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken(array(
			'client_id' => $client_id->toString(),
		));

		$plugin = $this->plugin();
		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		rcmail::get_instance()->user->data['username'] = 'alice@example.org';
		$plugin->set_persistent_cookie();
		$expires = $this->lastCookie()['exp'];
		$this->assertLessThanOrEqual(
			$client_id->time()->modify('+45 days')->getTimestamp(),
			$expires
		);
		$this->assertLessThan(time() + 3 * 86400, $expires);
	}

	public function testLegacyRememberMeFieldIsIgnored()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_ifpl'] = '1';
		$plugin->login_after(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testLoginWithoutRememberMeSetsNoCookie()
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testMissingUserAgentPreventsCookieIssuance()
	{
		unset($_SERVER['HTTP_USER_AGENT']);
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testAuthenticateWithValidCookieLogsIn()
	{
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'ssl://imap.example.org:993',
			'pwd' => rcmail::get_instance()->encrypt('p@ss|word'),
			'exp' => time() + 3600,
			'client_id' => (new UUIDv7())->create()->toString(),
		) + $this->roamingClaims());

		$args = $this->plugin()->authenticate(array('host' => 'other'));

		$this->assertSame('alice@example.org', $args['user']);
		$this->assertSame('p@ss|word', $args['pass']);
		$this->assertSame('ssl://imap.example.org:993', $args['host']);
		$this->assertFalse($args['cookiecheck']);
		$this->assertTrue($args['valid']);
		$this->assertFalse($args['abort']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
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
		$_COOKIE['__Host-plogin'] = $first;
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
		$_COOKIE['__Host-plogin'] = $this->lastCookie()['value'];
		$initial = $this->jwt()->decode($_COOKIE['__Host-plogin']);

		$_POST = array();
		persistent_login_plugin_stub::$cookies = array();
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$_SERVER['HTTP_X_FORWARDED_FOR'] = $initial['roam_ipcurrent'];
		$plugin = $this->plugin();
		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$plugin->login_after(array());
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);

		$_COOKIE['__Host-plogin'] = $this->lastCookie()['value'];
		$rotated = $this->jwt()->decode($_COOKIE['__Host-plogin']);
		$this->assertSame('2001:db8::10', $rotated['roam_ipcurrent']);
		$this->assertSame($initial['roam_ipcurrent'], $rotated['roam_ipprevious']);
		$this->assertSame($initial['roam_ua_hash'], $rotated['roam_ua_hash']);
		$this->assertNotSame($initial['roam_rtok'], $rotated['roam_rtok']);
		$this->assertTrue($this->plugin()->authenticate($this->loginArgs())['valid']);
	}

	#[DataProvider('userAgentMismatchNetworks')]
	public function testUserAgentChangeRejectsAndExpiresCookie(string $ip): void
	{
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'],
			'exp' => time() + 3600,
			'client_id' => (new UUIDv7())->create()->toString(),
		) + $this->roamingClaims());
		$_SERVER['REMOTE_ADDR'] = $ip;
		$_SERVER['HTTP_USER_AGENT'] = 'Browser/2';
		$plugin = $this->plugin();

		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
		$this->assertCookieRemoved();
		$plugin->login_after(array());
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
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
			persistent_login_plugin_stub::$cookies = array();
			$_COOKIE['__Host-plogin'] = $token;
			$input = $this->loginArgs();
			$plugin = $this->plugin();

			$this->assertSame($input, $plugin->authenticate($input), $name);
			$plugin->login_after(array());
			$this->assertCount(1, persistent_login_plugin_stub::$cookies, $name);
			$this->assertCookieRemoved();
		}
	}

	public function testArrayCookieIsIgnored()
	{
		$_COOKIE['__Host-plogin'] = array('x');
		$plugin = $this->plugin();
		$args = array('task' => 'login', 'action' => '');
		$this->assertSame($args, $plugin->startup($args));
		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
	}

	public function testFailedRememberedLoginExpiresCookie(): void
	{
		$logger = $this->enableAudit();
		$client_id = (new UUIDv7())->create()->toString();
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'],
			'exp' => time() + 3600,
			'client_id' => $client_id,
		) + $this->roamingClaims());
		$plugin = $this->plugin();
		$auth = $plugin->authenticate($this->loginArgs());
		$this->assertTrue($auth['valid']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		$args = array('user' => $auth['user'], 'host' => $auth['host']);
		$this->assertSame($args, ($plugin->hooks['login_failed'])($args));
		$this->assertCookieRemoved();

		($plugin->hooks['login_failed'])($args);
		$entries = $logger->log_fetch_last_entries(10);
		$this->assertCount(1, $entries);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_rejected, $entries[0]->event_id);
		$this->assertSame('alice@example.org', $entries[0]->username);
		$this->assertSame('imap credentials rejected', $entries[0]->context);
		$this->assertSame($client_id, $entries[0]->client_id);
	}

	#[DataProvider('imapHostValidationCases')]
	public function testAuthenticateValidatesCookieImapHostAgainstConfiguredHosts(
		array $config_overrides,
		string $cookie_host,
		bool $expected_valid
	): void {
		$logger = $this->enableAudit();
		$config = rcmail::get_instance()->config;
		foreach ($config_overrides as $key => $value) {
			$config->values[$key] = $value;
		}
		$client_id = (new UUIDv7())->create()->toString();
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org',
			'host' => $cookie_host,
			'pwd' => $_SESSION['password'],
			'exp' => time() + 3600,
			'client_id' => $client_id,
		) + $this->roamingClaims());

		$plugin = $this->plugin();
		$input = $this->loginArgs();
		$auth = $plugin->authenticate($input);
		if ($expected_valid) {
			$this->assertTrue($auth['valid']);
			$this->assertSame($cookie_host, $auth['host']);
			$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
			$this->assertSame(array(), $logger->log_fetch_last_entries(10));
			return;
		}

		$this->assertSame($input, $auth);
		$this->assertCookieRemoved();
		$entries = $logger->log_fetch_last_entries(10);
		$this->assertCount(1, $entries);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_rejected, $entries[0]->event_id);
		$this->assertSame('alice@example.org', $entries[0]->username);
		$this->assertSame('imap host not allowed', $entries[0]->context);
		$this->assertSame($client_id, $entries[0]->client_id);
	}

	public static function imapHostValidationCases(): array
	{
		return array(
			'single string exact match' => array(
				array('imap_host' => 'ssl://imap.example.org:993'), 'ssl://imap.example.org:993', true,
			),
			'single string default ssl port normalized' => array(
				array('imap_host' => 'ssl://imap.example.org'), 'ssl://imap.example.org:993', true,
			),
			'single string rejects wrong host' => array(
				array('imap_host' => 'ssl://imap.example.org:993'), 'ssl://evil.example.net:993', false,
			),
			'single string rejects scheme downgrade' => array(
				array('imap_host' => 'ssl://imap.example.org:993'), 'imap.example.org', false,
			),
			'single string rejects wrong port' => array(
				array('imap_host' => 'ssl://imap.example.org:993'), 'ssl://imap.example.org:1993', false,
			),
			'numeric list allows second host' => array(
				array('imap_host' => array('ssl://imap1.example.org:993', 'tls://imap2.example.org:143')),
				'tls://imap2.example.org',
				true,
			),
			'numeric list rejects unlisted host' => array(
				array('imap_host' => array('ssl://imap1.example.org:993', 'tls://imap2.example.org:143')),
				'ssl://imap2.example.org:993',
				false,
			),
			'associative host label map allows key' => array(
				array('imap_host' => array('ssl://imap.example.org:993' => 'Primary Server')),
				'SSL://IMAP.EXAMPLE.ORG:993',
				true,
			),
			'associative host label map rejects label' => array(
				array('imap_host' => array('ssl://imap.example.org:993' => 'Primary Server')),
				'Primary Server',
				false,
			),
			'associative host domain map allows key' => array(
				array('imap_host' => array('ssl://imap.example.org:993' => array('example.org'))),
				'ssl://imap.example.org:993',
				true,
			),
			'legacy default_host fallback enforces host' => array(
				array('default_host' => 'ssl://imap.example.org:993'), 'ssl://other.example.org:993', false,
			),
			'explicit blank imap_host overrides default_host' => array(
				array('imap_host' => '', 'default_host' => 'ssl://other.example.org:993'),
				'ssl://imap.example.org:993',
				true,
			),
			'blank imap_host still rejects empty host' => array(
				array('imap_host' => ''), '', false,
			),
			'blank imap_host still rejects path in host' => array(
				array('imap_host' => ''), 'imap.example.org/foo', false,
			),
			'blank imap_host still rejects non-imap scheme' => array(
				array('imap_host' => ''), 'http://imap.example.org', false,
			),
		);
	}

	public function testFailedFormLoginDoesNotExpireCookie(): void
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		($plugin->hooks['login_failed'])(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testLogoutRemovesCookie()
	{
		$_COOKIE['__Host-plogin'] = 'anything';
		$this->assertSame(array('x' => 1), $this->plugin()->logout_after(array('x' => 1)));
		$this->assertCookieRemoved();
	}

	public function testAuditsCookieRenewalsAndRoamingReplacement(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$_COOKIE['__Host-plogin'] = $this->lastCookie()['value'];
		$salt = $this->jwt()->decode($_COOKIE['__Host-plogin'])['client_id'];
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $salt);
		$_POST = array();

		foreach (array('192.0.2.10', '2001:db8::10', '2001:db8::10') as $ip) {
			$_SERVER['REMOTE_ADDR'] = $ip;
			$plugin = $this->plugin();
			$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
			$plugin->login_after(array());
			$renewed = $this->lastCookie()['value'];
			$this->assertNotSame($_COOKIE['__Host-plogin'], $renewed);
			$this->assertSame($salt, $this->jwt()->decode($renewed)['client_id']);
			$_COOKIE['__Host-plogin'] = $renewed;
		}
		$logout = array('user' => 'alice@example.org', 'host' => 'imap.example.org', 'lang' => 'en_US');
		$this->assertSame($logout, $this->plugin()->logout_after($logout));
		$this->assertCookieRemoved();
		$_COOKIE = array();
		$this->plugin()->logout_after($logout);
		$_COOKIE['__Host-plogin'] = 'present';
		$this->plugin()->logout_after(array());

		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_destroy,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_created,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_created,
		), array_column($entries, 'event_id'));
		$this->assertSame(array_fill(0, 7, 'alice@example.org'), array_column($entries, 'username'));
		$this->assertSame(array(array(), array(), array(), 'ip address changed', array(), array(), array()),
			array_column($entries, 'context'));
		$client_id = $entries[0]->client_id;
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $client_id);
		$this->assertSame($salt, $client_id);
		$this->assertSame(array_fill(0, 7, $client_id), array_column($entries, 'client_id'));

		$_COOKIE = array();
		$_POST['_plogin'] = '1';
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		rcmail::get_instance()->config->values['plogin_debug_enable'] = false;
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$new_entry = $logger->log_fetch_last_entries(1)[0];
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $new_entry->client_id);
		$this->assertNotSame($client_id, $new_entry->client_id);
		$cookie = $this->lastCookie();
		$this->assertSame($cookie['exp'], $new_entry->expires_at);
		$this->assertSame($this->jwt()->decode($cookie['value'])['exp'], $new_entry->expires_at);
		$this->assertNull($entries[0]->expires_at);
	}

	public function testWebhookAndFileReceiveTheSameEvents(): void
	{
		$logger = $this->enableAudit();
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = true;
		$config->values['plogin_audit_log'] = array($this->audit_file, $this->startWebhook(3));
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$plugin->login_after(array());
		$_COOKIE['__Host-plogin'] = $this->lastCookie()['value'];
		$plugin->audit_mailbox_load(array('task' => 'mail', 'action' => ''));
		$plugin->logout_after(array('user' => 'alice@example.org'));

		$entries = array_reverse($logger->log_fetch_last_entries(3));
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_created,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_destroy,
		), array_column($entries, 'event_id'));
		foreach ($entries as $entry) {
			[$request, $headers, $body] = $this->webhookRequest();
			$this->assertSame('POST /audit?source=roundcube HTTP/1.1', $request);
			$this->assertSame('application/json', $headers['content-type']);
			$this->assertSame($entry->jsonSerialize(), json_decode($body, true, flags: JSON_THROW_ON_ERROR));
		}
	}

	public function testWebhookOnlyEnablesDebugMailboxAuditing(): void
	{
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = true;
		$config->values['plogin_audit_log'] = $this->startWebhook(1);
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$plugin = $this->plugin();
		$this->assertArrayHasKey('ready', $plugin->hooks);
		($plugin->hooks['ready'])(array('task' => 'mail', 'action' => ''));
		[, , $body] = $this->webhookRequest();
		$entry = persistent_login_audit_log_entry::fromJson($body);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_used, $entry->event_id);
		$this->assertSame('alice@example.org', $entry->username);
	}

	public function testLocalLogFailureDoesNotPreventWebhookDelivery(): void
	{
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = true;
		$config->values['plogin_audit_log'] = array(sys_get_temp_dir(), $this->startWebhook(1));
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$_POST['_plogin'] = '1';
			$plugin = $this->plugin();
			$plugin->authenticate($this->loginArgs());
			$plugin->login_after(array());
			[, , $body] = $this->webhookRequest();
			$this->assertSame('ev_session_created', json_decode($body, true, flags: JSON_THROW_ON_ERROR)['event_id']);
			$this->assertStringContainsString('unable to write persistent login audit event (ev_session_created)',
				file_get_contents($errors));
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	#[DataProvider('failedWebhookStatuses')]
	public function testWebhookFailureIsReportedWithoutPreventingLocalLogging(int $status): void
	{
		$logger = $this->enableAudit();
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = true;
		$config->values['plogin_audit_log'] = array($this->audit_file, $this->startWebhook($status === 302 ? 2 : 1, $status));
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$_POST['_plogin'] = '1';
			$plugin = $this->plugin();
			$plugin->authenticate($this->loginArgs());
			$plugin->login_after(array());
			$this->assertCount(1, $logger->log_fetch_last_entries(1));
			$this->assertNotEmpty(persistent_login_plugin_stub::$cookies);
			$this->assertStringContainsString('unable to write persistent login audit event (ev_session_created) to webhook: Webhook returned HTTP ' . $status,
				file_get_contents($errors));
			$this->webhookRequest();
			if ($status === 302) {
				$read = array($this->webhook_pipes[1]);
				$write = $except = null;
				$this->assertSame(0, stream_select($read, $write, $except, 0, 200000));
			}
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	public static function failedWebhookStatuses(): array
	{
		return array('redirect' => array(302), 'server error' => array(500));
	}

	#[DataProvider('invalidAuditLogConfigurations')]
	public function testInvalidAuditLogConfigurationIsReported(mixed $audit_log, mixed $debug): void
	{
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = $debug;
		$config->values['plogin_audit_log'] = $audit_log;
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$plugin = $this->plugin();
			$this->assertArrayNotHasKey('ready', $plugin->hooks);
			$this->assertStringContainsString('invalid "plogin_audit_log"', file_get_contents($errors));
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	public static function invalidAuditLogConfigurations(): array
	{
		return array(
			'http without debug' => array('http://example.org/audit', false),
			'http with non-boolean debug' => array('http://example.org/audit', 'true'),
			'unsupported protocol' => array('file:///tmp/audit', true),
			'malformed URL' => array('https://', true),
			'embedded credentials' => array('https://user:pass@example.org/audit', true),
			'fragment' => array('https://example.org/audit#fragment', true),
			'relative file path' => array('var/log/audit.jsonl', true),
			'protocol-relative path' => array('//example.org/audit', true),
			'whitespace only' => array('   ', true),
			'control character in path' => array("/tmp/audit\n.jsonl", true),
			'not a string or array' => array(123, true),
			'boolean' => array(true, true),
			'null' => array(null, true),
			'associative array' => array(array('file' => '/tmp/audit.jsonl'), true),
			'empty string in list' => array(array(''), true),
			'non-string item in list' => array(array(123), true),
		);
	}

	public function testEmptyListAndLegacyFileConfigDisableAuditingWithoutErrors(): void
	{
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$config = rcmail::get_instance()->config;
			$config->values['plogin_debug_enable'] = true;
			$config->values['plogin_audit_log'] = array();
			$config->values['plogin_audit_log_file'] = '/tmp/legacy-ignored.jsonl';
			$plugin = $this->plugin();
			$this->assertArrayNotHasKey('ready', $plugin->hooks);
			$this->assertSame('', file_get_contents($errors));
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	public function testHttpsWebhookConfigurationIsAcceptedWithoutDebug(): void
	{
		$config = rcmail::get_instance()->config;
		$config->values['plogin_audit_log'] = 'https://example.org/audit';
		$plugin = $this->plugin();
		$this->assertArrayNotHasKey('ready', $plugin->hooks);
		$property = new ReflectionProperty(rc_persistent_login::class, 'audit');
		$audit = $property->getValue($plugin);
		$this->assertInstanceOf(persistent_login_audit::class, $audit);
		$this->assertTrue($audit->is_enabled());
		$this->assertCount(1, $audit->destinations());
		$this->assertInstanceOf(persistent_login_audit_webhook::class, $audit->destinations()[0]);
	}

	public function testMixedValidAndInvalidAuditListKeepsValidDestination(): void
	{
		$filename = tempnam(sys_get_temp_dir(), 'plogin-plugin-audit-');
		$this->assertNotFalse($filename);
		$this->audit_file = $filename;
		$errors = tempnam(sys_get_temp_dir(), 'plogin-errors-');
		$this->assertNotFalse($errors);
		$previous = ini_set('error_log', $errors);
		try {
			$config = rcmail::get_instance()->config;
			$config->values['plogin_debug_enable'] = false;
			$config->values['plogin_audit_log'] = array($filename, 'http://example.org/audit');
			$_POST['_plogin'] = '1';
			$plugin = $this->plugin();
			$plugin->authenticate($this->loginArgs());
			$plugin->login_after(array());
			$entries = (new persistent_login_audit_logger($filename))->log_fetch_last_entries(10);
			$this->assertCount(1, $entries);
			$this->assertSame(persistent_login_audit_log_event_id::ev_session_created, $entries[0]->event_id);
			$this->assertStringContainsString('invalid "plogin_audit_log"', file_get_contents($errors));
		}
		finally {
			ini_set('error_log', $previous);
			unlink($errors);
		}
	}

	private function validMailboxToken(array $claims = array(), bool $with_client_id = true): string
	{
		$default_claims = array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => time() + 3600,
		);
		if ($with_client_id) {
			$default_claims['client_id'] = (new UUIDv7())->create()->toString();
		}
		return $this->jwt()->encode($claims + $default_claims + $this->roamingClaims());
	}

	public function testAuditsMailboxReloadWithValidCookieOnlyWhenDebugEnabled(): void
	{
		$logger = $this->enableAudit();
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$mail = array('task' => 'mail', 'action' => '');
		$plugin = $this->plugin();
		$this->assertArrayNotHasKey('ready', $plugin->hooks);
		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$plugin->login_after(array());
		$this->assertSame(array(), $logger->log_fetch_last_entries(10));

		persistent_login_plugin_stub::$cookies = array();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = 'true';
		$this->assertArrayNotHasKey('ready', $this->plugin()->hooks);

		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$plugin = $this->plugin();
		$this->assertSame($mail, ($plugin->hooks['startup'])($mail));
		$this->assertSame($mail, ($plugin->hooks['ready'])($mail));

		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(persistent_login_audit_log_event_id::ev_session_used), array_column($entries, 'event_id'));
		$this->assertSame('alice@example.org', $entries[0]->username);
		$record = json_decode(trim(file_get_contents($this->audit_file)), true, flags: JSON_THROW_ON_ERROR);
		$this->assertSame('ev_session_used', $record['event_id']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testMailboxAuditReportsWriteFailureWhenAuditPathIsADirectory(): void
	{
		$this->enableAudit();
		$config = rcmail::get_instance()->config;
		$config->values['plogin_debug_enable'] = true;
		$config->values['plogin_audit_log'] = dirname($this->audit_file);
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$mail = array('task' => 'mail', 'action' => '');

		$previous = ini_set('error_log', $this->audit_file);
		try {
			$ready = $this->plugin()->hooks['ready'];
			$this->assertSame($mail, $ready($mail));
			$this->assertStringContainsString('unable to write persistent login audit event (ev_session_used)',
				file_get_contents($this->audit_file));
			$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		}

		finally {
			ini_set('error_log', $previous);
		}
	}

	public function testMailboxAuditRecordsIpChangeOnlyForMatchingUser(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken(array('client_id' => (new UUIDv7())->create()->toString()));
		$old = $this->jwt()->decode($_COOKIE['__Host-plogin']);
		$_SESSION['password'] = 'different-session-password';
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$mail = array('task' => 'mail', 'action' => '');
		$ready = $this->plugin()->hooks['ready'];

		$this->assertSame($mail, $ready($mail));
		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(persistent_login_audit_log_event_id::ev_session_created,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used), array_column($entries, 'event_id'));
		$this->assertSame(array(array(), 'ip address changed', array()), array_column($entries, 'context'));
		$this->assertSame(array_fill(0, 3, 'alice@example.org'), array_column($entries, 'username'));
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
		$cookie = $this->lastCookie();
		$this->assertHostCookieOptions($cookie);
		$this->assertSame($old['exp'], $cookie['exp']);
		$this->assertSame($old['exp'], $entries[0]->expires_at);
		$this->assertNull($entries[1]->expires_at);
		$renewed = $this->jwt()->decode($cookie['value']);
		foreach (array('sub', 'host', 'pwd', 'exp', 'roam_ua_hash', 'client_id') as $claim) {
			$this->assertSame($old[$claim], $renewed[$claim], $claim);
		}
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $entries[0]->client_id);
		$this->assertSame(array_fill(0, 3, $entries[0]->client_id), array_column($entries, 'client_id'));
		$this->assertSame('2001:db8::10', $renewed['roam_ipcurrent']);
		$this->assertSame($old['roam_ipcurrent'], $renewed['roam_ipprevious']);
		$this->assertNotSame($old['roam_rtok'], $renewed['roam_rtok']);

		$_COOKIE['__Host-plogin'] = $cookie['value'];
		persistent_login_plugin_stub::$cookies = array();
		$ready = $this->plugin()->hooks['ready'];
		$this->assertSame($mail, $ready($mail));
		$this->assertCount(4, $logger->log_fetch_last_entries(10));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		rcmail::get_instance()->user->data['username'] = 'other@example.org';
		$_SERVER['REMOTE_ADDR'] = '192.0.2.20';
		$this->assertSame($mail, $ready($mail));
		$this->assertCount(4, $logger->log_fetch_last_entries(10));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	#[DataProvider('tokensWithoutUsableClientId')]
	public function testExistingCookieWithoutUsableClientIdIsRejected(array $claims, bool $with_client_id): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken($claims, $with_client_id);
		$plugin = $this->plugin();
		$this->assertSame($this->loginArgs(), $plugin->authenticate($this->loginArgs()));
		$this->assertCookieRemoved();
		$plugin->login_after(array());
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
		$this->assertSame(array(persistent_login_audit_log_event_id::ev_session_error),
			array_column($logger->log_fetch_last_entries(10), 'event_id'));
	}

	public static function tokensWithoutUsableClientId(): array
	{
		return array(
			'legacy' => array(array(), false),
			'legacy audit salt' => array(array('audit_salt' => str_repeat('a', 64)), false),
			'malformed' => array(array('client_id' => str_repeat('A', 32)), true),
			'version 4' => array(array('client_id' => '017f22e2-79b0-4cc3-98c4-dc0c0c07398f'), true),
		);
	}

	public function testIpChangeOnRememberedLoginReplacesCookieOnce(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$old = $this->jwt()->decode($_COOKIE['__Host-plogin']);
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$plugin = $this->plugin();

		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$plugin->login_after(array());
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
		$renewed = $this->jwt()->decode($this->lastCookie()['value']);
		foreach (array('sub', 'host', 'pwd') as $claim) {
			$this->assertSame($old[$claim], $renewed[$claim], $claim);
		}
		$this->assertSame($old['roam_ipcurrent'], $renewed['roam_ipprevious']);
		$this->assertSame('2001:db8::10', $renewed['roam_ipcurrent']);
		$this->assertNotSame($old['roam_rtok'], $renewed['roam_rtok']);
		$entries = $logger->log_fetch_last_entries(10);
		$this->assertSame(array(persistent_login_audit_log_event_id::ev_session_created,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used), array_column($entries, 'event_id'));
		$this->assertSame(array(array(), 'ip address changed', array()), array_column($entries, 'context'));
		$this->assertSame(array_fill(0, 3, 'alice@example.org'), array_column($entries, 'username'));

		$mail = array('task' => 'mail', 'action' => '');
		$this->assertSame($mail, ($plugin->hooks['ready'])($mail));
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
		$this->assertCount(3, $logger->log_fetch_last_entries(10));
	}

	public function testMailboxIpChangeReportsReplacementFailure(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_COOKIE['__Host-plogin'] = $this->validMailboxToken();
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$plugin = new class extends persistent_login_plugin_stub {
			protected function send_cookie(string $name, string $value, array $options): bool
			{
				parent::send_cookie($name, $value, $options);
				return $value === '';
			}
		};
		$plugin->init();
		$mail = array('task' => 'mail', 'action' => '');

		$this->assertSame($mail, ($plugin->hooks['ready'])($mail));
		$this->assertCount(1, persistent_login_plugin_stub::$cookies);
		$this->assertNotSame('', persistent_login_plugin_stub::$cookies[0]['value']);
		$this->assertSame(array(
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_used,
			persistent_login_audit_log_event_id::ev_session_used,
		), array_column($logger->log_fetch_last_entries(10), 'event_id'));
	}

	public function testMailboxIpChangeDoesNotExtendExpiredTokenWithinLeeway(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_COOKIE['__Host-plogin'] = $this->jwt(self::SECRET, fn () => time() - 120)->encode(array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => time() - 1,
			'client_id' => (new UUIDv7())->create()->toString(),
		) + $this->roamingClaims());
		$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		$mail = array('task' => 'mail', 'action' => '');

		$this->assertSame($mail, ($this->plugin()->hooks['ready'])($mail));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_error,
			$logger->log_fetch_last_entries(1)[0]->event_id);
	}

	public function testMailboxAuditSkipsBackgroundRequestsAndUnusableCookies(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$claims = array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => time() + 3600,
		) + $this->roamingClaims();
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode($claims);
		$ready = $this->plugin()->hooks['ready'];
		$mail = array('task' => 'mail', 'action' => '');

		$this->assertSame(array('action' => 'keep-alive') + $mail, $ready(array('action' => 'keep-alive') + $mail));
		$_GET['_remote'] = '1';
		$this->assertSame($mail, $ready($mail));
		$_GET = array();
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array('sub' => 'other@example.org') + $claims);
		$this->assertSame($mail, $ready($mail));
		$_COOKIE['__Host-plogin'] = $this->jwt(self::SECRET, fn () => time() - 7200)->encode(
			array('exp' => time() - 3600) + $claims);
		$this->assertSame($mail, $ready($mail));
		$this->assertSame(array(), $logger->log_fetch_last_entries(10));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testAuditsOnlyFailuresWithAVerifiedUsername(): void
	{
		$logger = $this->enableAudit();
		$claims = array(
			'sub' => 'verified@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'client_id' => (new UUIDv7())->create()->toString(),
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
			$_COOKIE['__Host-plogin'] = $token;
			$this->assertSame($submitted, $this->plugin()->authenticate($submitted));
			$this->assertCookieRemoved();
		}
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array('exp' => time() + 3600) + $claims);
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
			persistent_login_audit_log_event_id::ev_session_rejected,
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_error,
			persistent_login_audit_log_event_id::ev_session_rejected,
			persistent_login_audit_log_event_id::ev_session_expired,
		), array_column($entries, 'event_id'));
		$this->assertSame('imap credentials rejected', $entries[0]->context);
		$this->assertSame(array_fill(0, 5, 'verified@example.org'), array_column($entries, 'username'));
	}

	public function testAuditsCreationWhenManualLoginPresentsAnExpiredJwt(): void
	{
		$logger = $this->enableAudit();
		$_COOKIE['__Host-plogin'] = $this->jwt(self::SECRET, fn () => time() - 7200)->encode(array(
			'sub' => 'alice@example.org', 'host' => 'imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => time() - 3600,
		) + $this->roamingClaims());
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$_POST['_plogin'] = '1';
		$plugin = $this->plugin();
		$submitted = array('user' => 'alice@example.org', 'pass' => 'form password', 'valid' => true) + $this->loginArgs();

		$this->assertSame($submitted, $plugin->authenticate($submitted));
		$this->assertCookieRemoved();
		$expected = array(
			persistent_login_audit_log_event_id::ev_session_rejected,
			persistent_login_audit_log_event_id::ev_session_expired,
		);
		$this->assertSame($expected, array_column($logger->log_fetch_last_entries(10), 'event_id'));

		$plugin->login_after(array());

		$replacement = $this->lastCookie();
		$this->assertSame('__Host-plogin', $replacement['name']);
		$this->assertSame('alice@example.org', $this->jwt()->decode($replacement['value'])['sub']);
		$entries = $logger->log_fetch_last_entries(10);
		array_unshift($expected, persistent_login_audit_log_event_id::ev_session_created);
		$this->assertSame($expected, array_column($entries, 'event_id'));
		$this->assertSame('alice@example.org', $entries[0]->username);
	}

	public function testDisabledAndUnwritableAuditDoNotChangeCookieIssuance(): void
	{
		$this->enableAudit();
		$previous = ini_set('error_log', $this->audit_file);
		try {
			foreach (array('', array(), dirname($this->audit_file)) as $audit_config) {
				rcmail::get_instance()->config->values['plogin_audit_log'] = $audit_config;
				$_POST['_plogin'] = '1';
				$plugin = $this->plugin();
				$plugin->authenticate($this->loginArgs());
				$plugin->login_after(array());
				$this->assertSame('alice@example.org', $this->jwt()->decode($this->lastCookie()['value'])['sub']);
				if ($audit_config === '' || $audit_config === array()) {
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
		$_COOKIE['__Host-plogin'] = 'anything';
		$plugin = $this->plugin();

		$this->assertSame(array('task' => 'login', 'action' => 'login'),
			$plugin->startup(array('task' => 'login', 'action' => 'show')));
		$this->assertSame(array('action' => 'show'), $plugin->login_after(array('action' => null)));
	}

	public function testStartupDoesNotRestoreKeepAlive()
	{
		$_COOKIE['__Host-plogin'] = 'anything';
		$plugin = $this->plugin();
		$plugin->startup(array('task' => 'login', 'action' => 'keep-alive'));
		$this->assertSame(array('action' => null), $plugin->login_after(array('action' => null)));
	}

	public function testStartupIgnoresNonGetAndMissingCookie()
	{
		$plugin = $this->plugin();
		$args = array('task' => 'login', 'action' => 'show');
		$this->assertSame($args, $plugin->startup($args));

		$_COOKIE['__Host-plogin'] = 'anything';
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$this->assertSame($args, $plugin->startup($args));
	}

	public function testStaleSessionAfterStartupRedirectsToRememberedLogin(): void
	{
		$_COOKIE['__Host-plogin'] = $this->jwt()->encode(array(
			'sub' => 'alice@example.org', 'host' => 'ssl://imap.example.org:993',
			'pwd' => $_SESSION['password'], 'exp' => time() + 3600,
			'client_id' => (new UUIDv7())->create()->toString(),
		) + $this->roamingClaims());
		$plugin = $this->plugin();
		$rcmail = rcmail::get_instance();
		$mail = array('task' => 'mail', 'action' => 'show');
		$this->assertSame($mail, $plugin->startup($mail));
		$rcmail->user->ID = null;
		$args = array('task' => 'login', 'error' => 'sessionerror', 'http_code' => 200);
		($plugin->hooks['unauthenticated'])($args);
		$this->assertSame(array(array('_task' => 'login')), $rcmail->output->redirects);

		$rcmail->task = 'login';
		$next = $this->plugin();
		$this->assertSame(array('task' => 'login', 'action' => 'login'),
			$next->startup(array('task' => 'login', 'action' => '')));
		$this->assertSame('alice@example.org', $next->authenticate($this->loginArgs())['user']);
		$this->assertSame($args, $next->unauthenticated($args));
		$this->assertCount(1, $rcmail->output->redirects);
	}

	public function testUnauthenticatedLeavesNormalLoginAndPostAlone(): void
	{
		$plugin = $this->plugin();
		$timed_out = array('task' => 'login', 'error' => 'sessionerror', 'http_code' => 200);
		$this->assertSame($timed_out, $plugin->unauthenticated($timed_out));
		$_COOKIE['__Host-plogin'] = 'present';
		$plain = array('error' => null) + $timed_out;
		$this->assertSame($plain, $plugin->unauthenticated($plain));
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$this->assertSame($timed_out, $plugin->unauthenticated($timed_out));
		$this->assertSame(array(), rcmail::get_instance()->output->redirects);
	}

	private function seedRenewal(int $lifetime, int $age, string $hook): array
	{
		rcmail::get_instance()->config->values['plogin_expire_time_min'] = $lifetime;
		$_SESSION += array('user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993);
		$roaming = $this->roamingClaims();
		$issued_at = time() - $age;
		$_COOKIE['__Host-plogin'] = $this->jwt(self::SECRET, fn () => $issued_at)->encode(array(
			'sub' => 'alice@example.org', 'host' => 'ssl://imap.example.org',
			'pwd' => $_SESSION['password'], 'exp' => $issued_at + $lifetime * 60,
			'client_id' => (new UUIDv7())->create()->toString(),
		) + $roaming);
		return array($this->plugin()->hooks[$hook], $roaming);
	}

	#[DataProvider('renewalCadences')]
	public function testCookieRenewsAtTheConfiguredThreshold(
		int $lifetime, int $threshold, string $hook, bool $move, bool $debug
	): void {
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = $debug;
		$args = $hook === 'refresh' ? array('last' => 123) : array();
		[$renew] = $this->seedRenewal($lifetime, $threshold - 5, $hook);
		$this->assertSame($args, $renew($args));
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertSame(array(), $logger->log_fetch_last_entries(10));

		[$renew, $roaming] = $this->seedRenewal($lifetime, $threshold + 5, $hook);
		$salt = $this->jwt()->decode($_COOKIE['__Host-plogin'])['client_id'];
		if ($move) {
			$_SERVER['REMOTE_ADDR'] = '2001:db8::10';
		}
		$before_renewal = time();
		$this->assertSame($args, $renew($args));
		$cookie = $this->lastCookie();
		$claims = $this->jwt()->decode($cookie['value']);
		$this->assertHostCookieOptions($cookie);
		$this->assertSame($claims['exp'], $cookie['exp']);
		$this->assertGreaterThanOrEqual($before_renewal + $lifetime * 60, $claims['exp']);
		$this->assertLessThanOrEqual(time() + $lifetime * 60, $claims['exp']);
		$this->assertSame('ssl://imap.example.org', $claims['host']);
		$this->assertSame($_SESSION['password'], $claims['pwd']);
		$this->assertSame($salt, $claims['client_id']);
		if ($move) {
			$this->assertSame('192.0.2.10', $claims['roam_ipprevious']);
			$this->assertSame('2001:db8::10', $claims['roam_ipcurrent']);
			$this->assertNotSame($roaming['roam_rtok'], $claims['roam_rtok']);
		}
		else {
			$this->assertSame($roaming, array_intersect_key($claims, $roaming));
		}

		$entries = $logger->log_fetch_last_entries(10);
		if (!$debug) {
			$this->assertSame(array(), $entries);
			return;
		}
		$expected = array(persistent_login_audit_log_event_id::ev_session_renewed);
		if ($move) {
			$expected[] = persistent_login_audit_log_event_id::ev_session_created;
		}
		$this->assertSame($expected, array_column($entries, 'event_id'));
		$this->assertSame('alice@example.org', $entries[0]->username);
		$this->assertSame(array('ip_changed' => $move), $entries[0]->context);
		$this->assertMatchesRegularExpression(self::UUID_V7_PATTERN, $entries[0]->client_id);
		$this->assertSame(array_fill(0, count($expected), $entries[0]->client_id), array_column($entries, 'client_id'));
	}

	public static function renewalCadences(): array
	{
		return array(
			'default lifetime' => array(4320, 86400, 'keep_alive', false, false),
			'short lifetime' => array(10, 300, 'refresh', false, false),
			'debug default lifetime' => array(4320, 60, 'keep_alive', false, true),
			'debug short lifetime' => array(1, 30, 'refresh', true, true),
		);
	}

	public function testRenewalRequiresLiveCookieAndMatchingImapSession(): void
	{
		[$renew] = $this->seedRenewal(10, 601, 'keep_alive');
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		[$renew] = $this->seedRenewal(10, 305, 'keep_alive');
		$_SESSION['storage_port'] = 999;
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		$_SESSION['storage_port'] = 993;
		$_SESSION['username'] = 'bob@example.org';
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		$_SESSION['username'] = 'alice@example.org';
		unset($_SESSION['user_id']);
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);

		$_SESSION['user_id'] = 42;
		unset($_COOKIE['__Host-plogin']);
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testRenewalClearsCookieRejectedByRoamingValidation(): void
	{
		[$renew] = $this->seedRenewal(10, 305, 'keep_alive');
		$_SERVER['HTTP_USER_AGENT'] = 'OtherBrowser/1';
		$renew(array());
		$this->assertCookieRemoved();
	}

	public function testRenewalSucceedsWithoutAuditWhenDebugIsDisabled(): void
	{
		$logger = $this->enableAudit();
		[$renew] = $this->seedRenewal(10, 305, 'keep_alive');
		$renew(array());

		$this->assertNotSame('', $this->lastCookie()['value']);
		$this->assertSame(array(), $logger->log_fetch_last_entries(10));
	}

	public function testCookieWriteFailureDoesNotAuditSuccessfulRenewal(): void
	{
		$logger = $this->enableAudit();
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$this->seedRenewal(10, 305, 'keep_alive');
		$plugin = new class extends persistent_login_plugin_stub {
			protected function send_cookie(string $name, string $value, array $options): bool
			{
				return false;
			}
		};
		$plugin->init();
		($plugin->hooks['keep_alive'])(array());

		$this->assertSame(array(persistent_login_audit_log_event_id::ev_session_error),
			array_column($logger->log_fetch_last_entries(10), 'event_id'));
	}

	public function testRenewalRejectsCookieForDisallowedImapHost(): void
	{
		[$renew] = $this->seedRenewal(10, 305, 'keep_alive');
		rcmail::get_instance()->config->values['imap_host'] = 'ssl://other.example.org:993';
		$renew(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}
}
