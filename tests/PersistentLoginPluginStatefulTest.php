<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginPluginStatefulTest extends TestCase
{
	private const SECRET = 'plugin-secret-0123456789abcdefghijklmn';
	private const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0';
	private const FIREFOX_UPDATED = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0';
	private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

	private ?string $audit_file = null;

	protected function setUp(): void
	{
		rcmail::reset();
		rcmail::get_instance()->config->values = array(
			'plugins' => array('rc_persistent_login'),
			'plogin_secret' => self::SECRET,
			'plogin_stateful_enable' => true,
		);
		persistent_login_plugin_stub::$cookies = array();
		persistent_login_plugin_stub::$store = new persistent_login_memory_store();
		$_COOKIE = array();
		$_GET = array();
		$_POST = array();
		$_SERVER['REQUEST_METHOD'] = 'GET';
		$_SERVER['HTTPS'] = 'on';
		$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
		$_SERVER['HTTP_USER_AGENT'] = self::FIREFOX;
		$_SESSION = array(
			'password' => rcmail::get_instance()->encrypt('p@ss|word'),
			'storage_host' => 'imap.example.org',
		);
	}

	protected function tearDown(): void
	{
		persistent_login_plugin_stub::$store = null;
		if ($this->audit_file !== null && is_file($this->audit_file)) {
			unlink($this->audit_file);
		}
	}

	private function plugin(): persistent_login_plugin_stub
	{
		$plugin = new persistent_login_plugin_stub();
		$plugin->init();
		return $plugin;
	}

	private function enableDebug(): void
	{
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
	}

	private function store(): persistent_login_memory_store
	{
		return persistent_login_plugin_stub::$store;
	}

	private function enableAudit(): persistent_login_audit_logger
	{
		$this->audit_file = tempnam(sys_get_temp_dir(), 'plogin-stateful-audit-');
		rcmail::get_instance()->config->values['plogin_audit_log'] = $this->audit_file;
		return new persistent_login_audit_logger($this->audit_file);
	}

	private function events(persistent_login_audit_logger $logger): array
	{
		return array_map(fn ($entry) => $entry->event_id->value, array_reverse($logger->log_fetch_last_entries(20)));
	}

	private function jwt(): persistent_login_jwt
	{
		return new persistent_login_jwt(self::SECRET, rc_persistent_login::JWT_ISSUER, rc_persistent_login::JWT_AUDIENCE);
	}

	private function loginArgs(): array
	{
		return array('user' => 'alice@example.org', 'pass' => 'p@ss|word', 'host' => 'ssl://imap.example.org:993',
			'cookiecheck' => true, 'valid' => false, 'abort' => false);
	}

	private function lastCookie(): array
	{
		$this->assertNotEmpty(persistent_login_plugin_stub::$cookies, 'no cookie was set');
		return end(persistent_login_plugin_stub::$cookies);
	}

	private function assertCookieRemoved(): void
	{
		$cookie = $this->lastCookie();
		$this->assertSame('', $cookie['value']);
		$this->assertLessThan(time(), $cookie['exp']);
	}

	private function formLogin(): string
	{
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$_POST = array();
		return $this->lastCookie()['value'];
	}

	private function rememberedLogin(string $token): array
	{
		persistent_login_plugin_stub::$cookies = array();
		$_COOKIE['__Host-plogin'] = $token;
		$plugin = $this->plugin();
		$args = $plugin->authenticate(array('host' => 'other') + $this->loginArgs());
		if ($args['valid']) {
			$plugin->login_after(array());
		}
		return $args;
	}

	private function onlyRow(): array
	{
		$this->assertCount(1, $this->store()->rows);
		return reset($this->store()->rows);
	}

	public function testRevokeAllAndPreferencesRequireDebug(): void
	{
		$this->formLogin();
		$plugin = $this->plugin();
		$this->assertArrayNotHasKey('preferences_list', $plugin->hooks);
		$this->assertSame(array(), $plugin->actions);
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$plugin->revoke_all();
		$this->assertCount(1, $this->store()->rows);
		$this->assertSame(0, rcmail::get_instance()->output->sent);
	}

	public function testInitRegistersRevokeActionAndPreferences(): void
	{
		$this->enableDebug();
		$plugin = $this->plugin();
		$this->assertArrayHasKey('preferences_sections_list', $plugin->hooks);
		$this->assertArrayHasKey('preferences_list', $plugin->hooks);
		$this->assertArrayNotHasKey('ready', $plugin->hooks);
		$this->assertSame(array('plugin.plogin-revoke-all'), array_keys($plugin->actions));
	}

	public function testStatelessModeNeverCreatesAStore(): void
	{
		persistent_login_plugin_stub::$store = null;
		rcmail::get_instance()->config->values['plogin_stateful_enable'] = false;
		$plugin = $this->plugin();
		$this->assertSame(array(), $plugin->actions);
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$this->assertNull(persistent_login_plugin_stub::$store);
	}

	public function testFormLoginCreatesStateWithoutSecrets(): void
	{
		$logger = $this->enableAudit();
		$token = $this->formLogin();
		$claims = $this->jwt()->decode($token);
		$row = $this->onlyRow();

		$this->assertSame($claims['client_id'], $row['client_id']);
		$this->assertSame(42, $row['user_id']);
		$this->assertSame(hash('sha256', $claims['st_tok']), $row['token_hash']);
		$this->assertSame('firefox/windows', $row['ua_family']);
		$this->assertSame($claims['exp'], $row['expires']);
		$this->assertStringNotContainsString($claims['st_tok'], serialize($row));
		$this->assertStringNotContainsString('192.0.2.10', serialize($row));
		$this->assertSame(array('ev_session_created'), $this->events($logger));
	}

	public function testRememberedLoginRotatesTheRefreshToken(): void
	{
		$first = $this->formLogin();
		$args = $this->rememberedLogin($first);
		$this->assertTrue($args['valid']);
		$this->assertSame('p@ss|word', $args['pass']);

		$second = $this->lastCookie()['value'];
		$old = $this->jwt()->decode($first);
		$new = $this->jwt()->decode($second);
		$this->assertSame($old['client_id'], $new['client_id']);
		$this->assertSame($old['exp'], $new['exp']);
		$this->assertNotSame($old['st_tok'], $new['st_tok']);
		$row = $this->onlyRow();
		$this->assertSame(hash('sha256', $new['st_tok']), $row['token_hash']);
		$this->assertSame(hash('sha256', $old['st_tok']), $row['previous_token_hash']);
	}

	public function testPreviousTokenInsideGraceWindowLogsInWithoutNewCookie(): void
	{
		$first = $this->formLogin();
		$this->rememberedLogin($first);

		$args = $this->rememberedLogin($first);
		$this->assertTrue($args['valid']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertCount(1, $this->store()->rows);
	}

	public function testReplayAfterGraceWindowRevokesTheClient(): void
	{
		$logger = $this->enableAudit();
		$first = $this->formLogin();
		$this->rememberedLogin($first);
		$client_id = $this->onlyRow()['client_id'];
		$this->store()->rows[$client_id]['rotated_at'] -= persistent_login_stateful_session::GRACE_SECONDS + 1;

		$args = $this->rememberedLogin($first);
		$this->assertFalse($args['valid']);
		$this->assertCookieRemoved();
		$this->assertSame(array(), $this->store()->rows);
		$entries = $logger->log_fetch_last_entries(1);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_replay, $entries[0]->event_id);
		$this->assertSame($client_id, $entries[0]->client_id);
	}

	public function testStatelessCookieIsRejectedWhenStatefulModeIsEnabled(): void
	{
		$logger = $this->enableAudit();
		$stateless = new persistent_login_session($this->jwt());
		$token = $stateless->issue('alice@example.org', 'ssl://imap.example.org:993', $_SESSION['password'], '192.0.2.10')->token;

		$this->assertFalse($this->rememberedLogin($token)['valid']);
		$this->assertCookieRemoved();
		$entry = $logger->log_fetch_last_entries(1)[0];
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_rejected, $entry->event_id);
		$this->assertSame('unknown persistent login', $entry->context);
	}

	public function testBrowserUpdateKeepsLoginButOtherBrowserIsRejected(): void
	{
		$first = $this->formLogin();
		$_SERVER['HTTP_USER_AGENT'] = self::FIREFOX_UPDATED;
		$this->assertTrue($this->rememberedLogin($first)['valid']);

		$_SERVER['HTTP_USER_AGENT'] = self::CHROME;
		$this->assertFalse($this->rememberedLogin($this->lastCookie()['value'])['valid']);
		$this->assertCookieRemoved();
		$this->assertSame(array(), $this->store()->rows);
	}

	public function testStoreFailureFailsClosedAndKeepsTheCookie(): void
	{
		$logger = $this->enableAudit();
		$first = $this->formLogin();
		$this->store()->fail = true;

		$this->assertFalse($this->rememberedLogin($first)['valid']);
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_error,
			$logger->log_fetch_last_entries(1)[0]->event_id);
	}

	public function testLogoutRevokesTheClient(): void
	{
		$_COOKIE['__Host-plogin'] = $this->formLogin();
		$this->plugin()->logout_after(array('user' => 'alice@example.org'));
		$this->assertCookieRemoved();
		$this->assertSame(array(), $this->store()->rows);
	}

	public function testFailedImapLoginRevokesTheClient(): void
	{
		$first = $this->formLogin();
		$_COOKIE['__Host-plogin'] = $first;
		$plugin = $this->plugin();
		$this->assertTrue($plugin->authenticate($this->loginArgs())['valid']);
		$plugin->login_failed(array());
		$this->assertCookieRemoved();
		$this->assertSame(array(), $this->store()->rows);
	}

	public function testRenewalRotatesWhenDue(): void
	{
		rcmail::get_instance()->config->values['plogin_debug_enable'] = true;
		$_SESSION += array('user_id' => 42, 'username' => 'alice@example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993);
		$plugin = $this->plugin();
		$plugin->authenticate($this->loginArgs());
		$_POST['_plogin'] = '1';
		$plugin->login_after(array());
		$_POST = array();
		$first = $this->lastCookie()['value'];
		$this->assertTrue(persistent_login_plugin_stub::$cookies !== array());

		// make the token older than the one minute debug refresh time.
		$claims = $this->jwt()->decode($first);
		$old = new persistent_login_jwt(self::SECRET, rc_persistent_login::JWT_ISSUER, rc_persistent_login::JWT_AUDIENCE,
			60, fn () => time() - 120);
		$aged = $old->encode(array_diff_key($claims, array_flip(array('iss', 'aud', 'iat', 'nbf', 'jti'))));
		$_COOKIE['__Host-plogin'] = $aged;
		persistent_login_plugin_stub::$cookies = array();

		($this->plugin()->hooks['keep_alive'])(array());
		$renewed = $this->jwt()->decode($this->lastCookie()['value']);
		$this->assertNotSame($claims['st_tok'], $renewed['st_tok']);
		$this->assertSame(hash('sha256', $renewed['st_tok']), $this->onlyRow()['token_hash']);

		// the aged copy is now the previous token: still inside the grace window, so no new cookie.
		persistent_login_plugin_stub::$cookies = array();
		($this->plugin()->hooks['keep_alive'])(array());
		$this->assertSame(array(), persistent_login_plugin_stub::$cookies);
	}

	public function testRevokeAllRequiresPostAndValidRequest(): void
	{
		$this->enableDebug();
		$this->formLogin();
		$rcmail = rcmail::get_instance();

		$this->plugin()->revoke_all();
		$_SERVER['REQUEST_METHOD'] = 'POST';
		$rcmail->request_valid = false;
		$this->plugin()->revoke_all();

		$this->assertCount(1, $this->store()->rows);
		$this->assertSame(array(
			array('rc_persistent_login.plogin_revoke_all_failed', 'error'),
			array('rc_persistent_login.plogin_revoke_all_failed', 'error'),
		), $rcmail->output->messages);
		$this->assertSame(2, $rcmail->output->sent);
	}

	public function testRevokeAllRemovesOnlyTheCurrentUsersClients(): void
	{
		$this->enableDebug();
		$logger = $this->enableAudit();
		$this->formLogin();
		$_COOKIE['__Host-plogin'] = $this->formLogin();
		$this->assertCount(2, $this->store()->rows);
		$this->store()->insert('other-user', 7, str_repeat('b', 64), 'chrome/macos', time(), time() + 60);
		$_SERVER['REQUEST_METHOD'] = 'POST';

		$this->plugin()->revoke_all();

		$this->assertSame(array('other-user'), array_keys($this->store()->rows));
		$this->assertCookieRemoved();
		$entry = $logger->log_fetch_last_entries(1)[0];
		$this->assertSame(persistent_login_audit_log_event_id::ev_session_revoke_all, $entry->event_id);
		$this->assertSame(array('revoked' => 2), $entry->context);
		$this->assertSame(array(array('rc_persistent_login.plogin_revoke_all_done', 'confirmation')),
			rcmail::get_instance()->output->messages);
	}

	public function testPreferencesShowRevokeButtonAndLoadScript(): void
	{
		$this->enableDebug();
		$plugin = $this->plugin();
		$sections = $plugin->preferences_sections_list(array('list' => array()));
		$this->assertArrayHasKey('plogin_persistent_login', $sections['list']);

		$prefs = $plugin->preferences_list(array('section' => 'plogin_persistent_login', 'blocks' => array(),
			'current' => 'plogin_persistent_login'));
		$options = $prefs['blocks']['plogin_persistent_login']['options'];
		$this->assertArrayHasKey('plogin_client_id', $options);
		$this->assertStringContainsString('Sign out all devices', $options['plogin_revoke_all']['content']);
		$this->assertSame(array('rc_persistent_login_prefs.js'), $plugin->scripts);
	}
}
