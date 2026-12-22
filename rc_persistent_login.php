<?php
/**
 * Roundcube Webmail Plugin which provides a persistent login functionality.
 * Also known as "remember me" or "stay logged in" function.
 *
 * The login credentials are stored client-side in an encrypted and
 * authenticated JSON Web Token cookie (JWE, dir + A256GCM). By default no
 * database is used; the opt-in stateful mode ("plogin_stateful_enable")
 * stores per-client state in Roundcube's database to detect token replay.
 *
 * This class only connects Roundcube hooks to the classes in lib/.
 * For more information, refer to the plugin documentation.
 * @author Jerry Jacobs, Manuel Freiholz
 * @website https://github.com/xor-gate/rc_persistent_login
 */
require_once __DIR__ . '/lib/persistent_login_config.php';
require_once __DIR__ . '/lib/persistent_login_cookie.php';
require_once __DIR__ . '/lib/persistent_login_imap_endpoint.php';
require_once __DIR__ . '/lib/persistent_login_session.php';
require_once __DIR__ . '/lib/persistent_login_stateful_session.php';
require_once __DIR__ . '/lib/persistent_login_db_store.php';
require_once __DIR__ . '/lib/persistent_login_manager.php';
require_once __DIR__ . '/lib/persistent_login_preferences.php';
require_once __DIR__ . '/lib/persistent_login_audit.php';

class rc_persistent_login extends rcube_plugin
{
	const JWT_ISSUER = 'rc_persistent_login';
	const JWT_AUDIENCE = 'rc_persistent_login/auth';
	const DEFAULT_REFRESH_TIME_MIN = persistent_login_config::DEFAULT_REFRESH_TIME_MIN;
	const DEFAULT_EXPIRE_TIME_MIN = persistent_login_config::DEFAULT_EXPIRE_TIME_MIN;
	const MAX_EXPIRE_TIME_MIN = persistent_login_config::MAX_EXPIRE_TIME_MIN;
	const DEBUG_REFRESH_TIME_MIN = persistent_login_config::DEBUG_REFRESH_TIME_MIN;

	// registered tasks for this plugin.
	public $task = 'login|logout|mail|settings|addressbook|contacts';

	private persistent_login_config $config;
	private persistent_login_manager $manager;
	private persistent_login_audit $audit;
	private persistent_login_preferences $preferences;

	// login information from "authenticate()", used by later hooks.
	private $authenticate_args = array();

	// remembered login used by "authenticate()", null for a form login.
	private ?persistent_login_remembered $remembered = null;
	private bool $cookie_replaced = false;

	// original _action parameter when logging in from the persistent cookie.
	private $original_action;

	function init()
	{
		if (!rcube_utils::https_check(null, false)) {
			return;
		}

		$rcmail = rcmail::get_instance();

		// check whether the "global_config" plugin is available,
		// otherwise load the config manually.
		$plugins = array_flip((array) $rcmail->config->get('plugins', array()));
		if (!isset($plugins['global_config'])) {
			$this->load_config();
		}

		$this->config = persistent_login_config::from_rcube_config($rcmail->config);
		if ($this->config->secret === null) {
			error_log('rc_persistent_login disabled: "plogin_secret" is required and must be a string of at least '
				. persistent_login_jwt::MIN_SECRET_LEN . ' bytes');
			return;
		}
		try {
			$session = new persistent_login_session(
				new persistent_login_jwt($this->config->secret, self::JWT_ISSUER, self::JWT_AUDIENCE),
				$this->config->expire_time_min);
			if ($this->config->stateful_enabled) {
				$session = new persistent_login_stateful_session($session, $this->create_session_store());
			}
		}
		catch (persistent_login_jwt_exception | persistent_login_session_store_exception $e) {
			error_log('rc_persistent_login disabled: ' . $e->getMessage());
			return;
		}

		$this->manager = new persistent_login_manager($session,
			new persistent_login_cookie($this->config->cookie_name, $this->send_cookie(...)));
		$this->audit = persistent_login_audit::from_config($this->config->audit_log, $this->config->debug_enabled);
		$this->preferences = new persistent_login_preferences($this->gettext(...),
			$this->config->debug_enabled, $this->config->stateful_enabled);

		$this->add_hook('template_object_loginform', array($this, 'persistent_login_loginform'));
		$this->add_hook('startup', array($this, 'startup'));
		$this->add_hook('unauthenticated', array($this, 'unauthenticated'));
		$this->add_hook('authenticate', array($this, 'authenticate'));
		$this->add_hook('login_after', array($this, 'login_after'));
		$this->add_hook('login_failed', array($this, 'login_failed'));
		$this->add_hook('logout_after', array($this, 'logout_after'));
		$this->add_hook('keep_alive', array($this, 'renew_persistent_cookie'));
		$this->add_hook('refresh', array($this, 'renew_persistent_cookie'));
		if ($this->preferences->is_enabled()) {
			$this->add_hook('preferences_sections_list', array($this, 'preferences_sections_list'));
			$this->add_hook('preferences_list', array($this, 'preferences_list'));
		}
		if ($this->preferences->shows_revoke_all()) {
			$this->register_action(persistent_login_preferences::REVOKE_ALL_ACTION, array($this, 'revoke_all'));
		}
		if ($this->config->debug_enabled && $this->audit->is_enabled()) {
			$this->add_hook('ready', array($this, 'audit_mailbox_load'));
		}
	}

	/**
	 * Session store for stateful mode, backed by Roundcube's database.
	 */
	protected function create_session_store(): persistent_login_session_store
	{
		return new persistent_login_db_store(rcmail::get_instance()->get_dbh());
	}

	function startup($args)
	{
		// don't redirect anything but GET requests allowing roundcube
		// to handle redirecting to 'login' normally. most notably,
		// this may occur when 'session_lifetime' has expired during a
		// client refresh POST.
		if (($args['task'] ?? null) !== 'login' || ($_SERVER['REQUEST_METHOD'] ?? null) !== 'GET') {
			return $args;
		}

		// if the persistent token is available, we have to redirect to login-authentication.
		if ($this->is_persistent_cookie_available()) {
			// store the original _action parameter, so we can redirect to where the user
			// wanted after successful login
			if (isset($args['action'])) {
				$this->original_action = $args['action'];
			}
			$args['action'] = 'login';
		}
		return $args;
	}

	function unauthenticated($args)
	{
		$rcmail = rcmail::get_instance();
		// A stale Roundcube auth cookie can end the session after startup.
		if (!empty($args['error']) && ($_SERVER['REQUEST_METHOD'] ?? null) === 'GET'
			&& !in_array($rcmail->task, array('login', 'logout'), true)
			&& $this->is_persistent_cookie_available()
		) {
			$rcmail->output->redirect(array('_task' => 'login'), 0, true);
		}

		return $args;
	}

	function authenticate($args)
	{
		$this->authenticate_args = $args;
		$this->remembered = null;

		if (!$this->is_persistent_cookie_available()) {
			return $args;
		}

		try {
			$remembered = $this->manager->resume();
		}
		catch (persistent_login_replay_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_replay,
				$e->username, $e->client_id);
			return $args;
		}
		catch (persistent_login_store_unavailable_exception $e) {
			// fail closed, but keep the cookie for when the database is available again.
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_error, $e->username);
			return $args;
		}
		catch (persistent_login_stateful_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_rejected,
				$e->username, context: $e->getMessage());
			return $args;
		}
		catch (persistent_login_jwt_expired_exception $e) {
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_expired, $e->username);
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_rejected, $e->username);
			return $args;
		}
		catch (persistent_login_jwt_subject_exception $e) {
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error, $e->username);
			return $args;
		}
		catch (persistent_login_jwt_exception $e) {
			$this->unset_persistent_cookie();
			return $args;
		}
		catch (persistent_login_session_roaming_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error, $e->username);
			return $args;
		}

		if (!$this->is_allowed_imap_host($remembered->host)) {
			error_log('rc_persistent_login: remembered login rejected: IMAP host not allowed');
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_rejected,
				$remembered->user, $remembered->client_id, 'imap host not allowed');
			return $args;
		}

		$password = rcmail::get_instance()->decrypt($remembered->encrypted_password);
		if (!is_string($password) || $password === '') {
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error,
				$remembered->user, $remembered->client_id);
			return $args;
		}

		// set login data.
		$args['user'] = $remembered->user;
		$args['pass'] = $password;
		$args['host'] = $remembered->host;
		$args['cookiecheck'] = false;
		$args['valid'] = true;
		$args['abort'] = false;
		$this->authenticate_args = $args;
		$this->remembered = $remembered;

		return $args;
	}

	function login_after($args)
	{
		$remembered = $this->remembered;
		$replace_cookie = $this->config->debug_enabled && $this->audit->is_enabled()
			&& $remembered !== null && $remembered->rotated;
		if ($this->config->debug_enabled && $remembered !== null) {
			$this->audit_session_used($this->authenticate_args['user'], $remembered->rotated, $remembered->client_id);
		}
		if ($remembered !== null || rcube_utils::get_input_value('_plogin', rcube_utils::INPUT_POST)) {
			$this->set_persistent_cookie($replace_cookie);
		}
		// restore the user requested action unless it's an action
		// that's not compatible with the 'mail' task, which is always
		// set by roundcube after login
		if (isset($this->original_action) && $this->original_action != 'keep-alive') {
			$args['action'] = $this->original_action;
		}
		return $args;
	}

	function renew_persistent_cookie($args)
	{
		if (empty($_SESSION['user_id']) || !$this->is_persistent_cookie_available()) {
			return $args;
		}

		try {
			$remembered = $this->manager->resume();
		}
		catch (persistent_login_replay_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_replay,
				$e->username, $e->client_id);
			return $args;
		}
		catch (persistent_login_store_unavailable_exception $e) {
			error_log('rc_persistent_login: persistent cookie not renewed: ' . $e->getMessage());
			return $args;
		}
		catch (persistent_login_stateful_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_rejected,
				$e->username, context: $e->getMessage());
			return $args;
		}
		catch (persistent_login_session_roaming_exception $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error, $e->username);
			return $args;
		}
		catch (persistent_login_jwt_exception $e) {
			error_log('rc_persistent_login: persistent cookie not renewed: ' . $e->getMessage());
			return $args;
		}

		if (!persistent_login_manager::is_refresh_due($remembered, $this->config->refresh_time_min)) {
			return $args;
		}

		$mismatch = persistent_login_imap_endpoint::active_login_mismatch(
			$remembered->user, $remembered->host, $_SESSION);
		if ($mismatch !== null) {
			error_log('rc_persistent_login: persistent cookie not renewed: ' . $mismatch);
			return $args;
		}
		if (!$this->is_allowed_imap_host($remembered->host)) {
			error_log('rc_persistent_login: persistent cookie not renewed: IMAP host not allowed');
			return $args;
		}

		$client_id = $this->write_persistent_cookie($remembered->user, $remembered->host,
			$remembered->encrypted_password, (int) $_SESSION['user_id'], $remembered, $remembered->rotated);
		if ($client_id !== null && $this->config->debug_enabled) {
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_renewed, $remembered->user,
				array('ip_changed' => $remembered->rotated), $client_id);
		}
		return $args;
	}

	private function is_allowed_imap_host(string $endpoint): bool
	{
		$config = rcmail::get_instance()->config;
		$configured = $config->get('imap_host');
		if ($configured === null) {
			$configured = $config->get('default_host');
		}
		return persistent_login_imap_endpoint::is_allowed($endpoint, $configured);
	}

	public function preferences_sections_list(array $args): array
	{
		if (!$this->preferences->is_enabled()) {
			return $args;
		}
		$this->add_texts('localization');
		$args['list'][persistent_login_preferences::SECTION] = $this->preferences->section();
		return $args;
	}

	public function preferences_list(array $args): array
	{
		if (!$this->preferences->is_enabled() || ($args['section'] ?? null) !== persistent_login_preferences::SECTION) {
			return $args;
		}

		$this->add_texts('localization', $this->preferences->shows_revoke_all());
		if ($this->preferences->shows_revoke_all()) {
			$this->include_script('rc_persistent_login_prefs.js');
		}
		// Roundcube also calls this hook when building the sections list.
		$current = ($args['current'] ?? null) === persistent_login_preferences::SECTION;
		$remembered = $current && $this->preferences->shows_details() ? $this->current_remembered_session() : null;
		$args['blocks'][persistent_login_preferences::SECTION] = $this->preferences->block(
			$remembered, $_SESSION['language'] ?? null);
		return $args;
	}

	private function current_remembered_session(): ?persistent_login_remembered
	{
		$user = rcmail::get_instance()->user;
		if (empty($user->ID) || empty($_SESSION['user_id']) || !$this->is_persistent_cookie_available()) {
			return null;
		}

		try {
			$remembered = $this->manager->resume();
		}
		catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
			return null;
		}

		if ($remembered->expires <= time()
			|| $remembered->user !== ($user->data['username'] ?? null)
			|| persistent_login_imap_endpoint::active_login_mismatch($remembered->user, $remembered->host, $_SESSION) !== null
		) {
			return null;
		}
		return $remembered;
	}

	/**
	 * "Sign out all devices": revokes every stateful persistent login of the
	 * current user, including this browser's cookie. Only available when both
	 * debug and stateful mode are enabled.
	 */
	function revoke_all()
	{
		if (!$this->preferences->shows_revoke_all()) {
			return;
		}

		$rcmail = rcmail::get_instance();
		$this->add_texts('localization');
		$user_id = (int) ($rcmail->user->ID ?? 0);
		if (($_SERVER['REQUEST_METHOD'] ?? null) !== 'POST' || $user_id < 1 || !$rcmail->check_request()) {
			$rcmail->output->show_message('rc_persistent_login.plogin_revoke_all_failed', 'error');
			$rcmail->output->send();
			return;
		}

		try {
			$revoked = $this->manager->session->revoke_user($user_id);
		}
		catch (persistent_login_session_store_exception $e) {
			error_log('rc_persistent_login: unable to revoke persistent logins: ' . $e->getMessage());
			$rcmail->output->show_message('rc_persistent_login.plogin_revoke_all_failed', 'error');
			$rcmail->output->send();
			return;
		}

		if ($this->is_persistent_cookie_available()) {
			$this->unset_persistent_cookie();
		}
		$this->audit->record(persistent_login_audit_log_event_id::ev_session_revoke_all,
			$rcmail->user->data['username'] ?? null, array('revoked' => $revoked));
		$rcmail->output->show_message('rc_persistent_login.plogin_revoke_all_done', 'confirmation');
		$rcmail->output->send();
	}

	function audit_mailbox_load($args)
	{
		if (($args['task'] ?? null) !== 'mail'
			|| !in_array($args['action'] ?? '', array('', 'index'), true)
			|| ($_SERVER['REQUEST_METHOD'] ?? null) !== 'GET'
			|| !empty($_GET['_remote']) || !empty($_GET['_framed'])
			|| $this->cookie_replaced
			|| !$this->is_persistent_cookie_available()
		) {
			return $args;
		}

		$user = rcmail::get_instance()->user;
		if (empty($user->ID)) {
			return $args;
		}

		try {
			$remembered = $this->manager->resume();
		}
		catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
			error_log('rc_persistent_login: mailbox audit skipped: ' . $e->getMessage());
			return $args;
		}

		if ($remembered->user === ($user->data['username'] ?? null)) {
			$this->audit_session_used($remembered->user, $remembered->rotated, $remembered->client_id);
			if ($remembered->rotated && !$remembered->grace) {
				if ($remembered->expires <= time()) {
					error_log('unable to replace persistent login cookie: token has expired');
					$this->audit->record(persistent_login_audit_log_event_id::ev_session_error, $remembered->user,
						client_id: $remembered->client_id);
				}
				else {
					$this->write_persistent_cookie($remembered->user, $remembered->host,
						$remembered->encrypted_password, (int) $user->ID, $remembered, true);
				}
			}
		}

		return $args;
	}

	function login_failed($args)
	{
		$remembered = $this->remembered;
		if ($remembered !== null) {
			$this->remembered = null;
			$this->revoke($remembered->client_id);
			$this->reject_persistent_cookie(
				persistent_login_audit_log_event_id::ev_session_rejected,
				$this->authenticate_args['user'],
				$remembered->client_id,
				'imap credentials rejected'
			);
		}

		return $args;
	}

	function logout_after($args)
	{
		$had_cookie = $this->is_persistent_cookie_available();
		$username = $args['user'] ?? null;
		$client_id = null;
		$stateful = $this->manager->session->is_stateful();
		if ($had_cookie && ($stateful || ($this->audit->is_enabled() && is_string($username) && $username !== ''))) {
			try {
				$remembered = $this->manager->resume();
				if ($remembered->user === $username) {
					$client_id = $remembered->client_id;
				}
				$this->revoke($remembered->client_id);
			}
			catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
				// Logout removes unusable cookies too; they cannot identify the client.
			}
		}
		$removed = $this->unset_persistent_cookie();
		if ($had_cookie) {
			$this->audit->record(
				$removed ? persistent_login_audit_log_event_id::ev_session_destroy : persistent_login_audit_log_event_id::ev_session_error,
				$username, client_id: $client_id);
		}

		return $args;
	}

	private function revoke(UUIDv7 $client_id): void
	{
		try {
			$this->manager->session->revoke($client_id);
		}
		catch (persistent_login_session_store_exception $e) {
			error_log('rc_persistent_login: unable to revoke persistent login: ' . $e->getMessage());
		}
	}

	private function audit_session_used(string $username, bool $ip_changed, ?UUIDv7 $client_id): void
	{
		$this->audit->record(persistent_login_audit_log_event_id::ev_session_used, $username, client_id: $client_id);
		if ($ip_changed) {
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_used, $username,
				'ip address changed', $client_id);
		}
	}

	private function reject_persistent_cookie(
		persistent_login_audit_log_event_id $event,
		string $username,
		?UUIDv7 $client_id = null,
		array|string $context = array()
	): void {
		$this->unset_persistent_cookie();
		$this->audit->record($event, $username, $context, $client_id);
	}

	///////////////////////////////////////////////////////////////////////////
	// template callback functions
	///////////////////////////////////////////////////////////////////////////

	function persistent_login_loginform($content)
	{
		// load localizations.
		$this->add_texts('localization', true);

		// import CSS styles.
		$this->include_stylesheet('rc_persistent_login.css');

		// import javascript client code.
		// the javascript code adds the <input type="checkbox"...> to the login form.
		$this->include_script('rc_persistent_login.js');

		return $content;
	}

	///////////////////////////////////////////////////////////////////////////
	// cookie handling
	///////////////////////////////////////////////////////////////////////////

	/**
	 * Sets a new or updates the current persistent cookie to be used on the
	 * next auto-login.
	 */
	function set_persistent_cookie(bool $replace = false)
	{
		$rcmail = rcmail::get_instance();

		// host connect url
		$host = '';
		if (isset($this->authenticate_args['host']) && !empty($this->authenticate_args['host'])) {
			$host = $this->authenticate_args['host'];
		}
		else {
			// fallback (should never happen!)
			// note: can not use this way, if the main.inc.php config defines the host without port,
			// but the cookie holds the url with port, the cookie authentication won't work!
			error_log('using fallback mechanism for "host" connect url.');

			if (isset($_SESSION['storage_ssl']) && !empty($_SESSION['storage_ssl'])) {
				$host.= $_SESSION['storage_ssl'] . '://';
			}
			$host.= $_SESSION['storage_host'];
			if (isset($_SESSION['storage_port']) && !empty($_SESSION['storage_port']) && $_SESSION['storage_port'] != 0) {
				$host.= ':' . $_SESSION['storage_port'];
			}
		}

		$username = (string) $rcmail->user->data['username'];
		$previous = $username === ($this->authenticate_args['user'] ?? null) ? $this->remembered : null;
		if ($previous?->grace) {
			// stateful mode: another request already rotated the token inside the grace window.
			return;
		}
		$user_id = (int) ($rcmail->user->ID ?? 0);
		$this->write_persistent_cookie($username, (string) $host, (string) $_SESSION['password'],
			$user_id > 0 ? $user_id : null, $previous, $replace);
	}

	private function write_persistent_cookie(
		string $username, string $host, string $encrypted_password, ?int $user_id,
		?persistent_login_remembered $previous, bool $replace
	): ?UUIDv7 {
		try {
			$issued = $this->manager->write($username, $host, $encrypted_password, $user_id, $previous);
		}
		catch (persistent_login_cookie_exception $e) {
			error_log('unable to set persistent login cookie');
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_error, $username,
				client_id: $previous?->client_id);
			return null;
		}
		catch (persistent_login_jwt_exception | persistent_login_roaming_exception | \Random\RandomException $e) {
			error_log('unable to create persistent login token: ' . $e->getMessage());
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_error, $username,
				client_id: $previous?->client_id);
			return null;
		}

		if ($replace) {
			$this->cookie_replaced = true;
		}
		if ($replace || $previous === null) {
			$this->audit->record(persistent_login_audit_log_event_id::ev_session_created, $username,
				client_id: $issued->client_id, expires_at: $issued->expires);
		}
		return $issued->client_id;
	}

	/**
	 * removes the persistent cookie.
	 */
	function unset_persistent_cookie()
	{
		if (!$this->manager->cookie->remove()) {
			error_log('unable to remove persistent login cookie');
			return false;
		}
		return true;
	}

	/**
	 * checks whether the user has a persistent cookie.
	 */
	function is_persistent_cookie_available(): bool
	{
		return $this->manager->cookie->is_available();
	}

	protected function send_cookie(string $name, string $value, array $options): bool
	{
		return setcookie($name, $value, $options);
	}
}
