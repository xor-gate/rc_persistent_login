<?php
/**
 * Plugin which provides a persistent login functionality.
 * Also known as "remembery me" or "stay logged in" function.
 *
 * The login credentials are stored client-side in an encrypted and
 * authenticated JSON Web Token (JWE, dir + A256GCM). No database is used.
 *
 * @version @package_version@
 * @author insaneFactory, Manuel Freiholz
 * @website http://www.insanefactory.com/
*/
require_once __DIR__ . '/lib/persistent_login_session.php';
require_once __DIR__ . '/lib/persistent_login_audit_logger.php';
require_once __DIR__ . '/lib/persistent_login_audit_webhook.php';

class rc_persistent_login extends rcube_plugin
{
	const JWT_ISSUER = 'rc_persistent_login';
	const JWT_AUDIENCE = 'rc_persistent_login/auth';
	private const COOKIE_PREFIX = '__Host-';
	private const COOKIE_DEFAULT_NAME = 'plogin';
	private const PREFERENCES_SECTION = 'plogin_persistent_login';

	// registered tasks for this plugin.
	public $task = 'login|logout|mail|settings|addressbook|contacts';

	// name of the persistent authentication token cookie.
	private $cookie_name;

	// default expire time of cookie/token (in minutes; 3 days).
	const DEFAULT_EXPIRE_TIME_MIN = 4320;
	const DEFAULT_MAX_LIFETIME_DAYS = persistent_login_session::DEFAULT_MAX_LIFETIME_DAYS;
	const MAX_LIFETIME_DAYS = persistent_login_session::MAX_LIFETIME_DAYS;

	// expire time of cookie/token (in minutes).
	private $expire_time_min;
	private int $max_lifetime_days;

	private persistent_login_session $session;
	private ?persistent_login_audit_logger $audit_logger = null;
	private ?persistent_login_audit_webhook $audit_webhook = null;
	private bool $debug_enabled = false;

	// temporary variable to hold the login information from "authenticate()" method
	// to use it in a later called method (login_after())
	private $authenticate_args = array();

	private ?array $roaming_claims = null;
	private ?UUIDv7 $client_id = null;
	private bool $roaming_ip_changed = false;
	private bool $roaming_cookie_replaced = false;

	// temporary variable to hold the original _action parameter when trying to log in
	// using data from persisten cookie
	private $original_action;

	function init()
	{
		if (!rcube_utils::https_check(null, false)) {
			return;
		}

		$rcmail = rcmail::get_instance();

		// check whether the "global_config" plugin is available,
		// otherwise load the config manually.
		$plugins = (array) $rcmail->config->get('plugins', array());
		$plugins = array_flip($plugins);
		if (!isset($plugins['global_config'])) {
			$this->load_config();
		}

		// ip check
		// only allow plugin for users of a configured ip net mask
		$netmaskwl = $rcmail->config->get('plogin_netmask_whitelist', array());
		if (!empty($netmaskwl)) {
			$user_ip = $this->remote_addr();
			$found = false;
			for ($i = 0; $i < count($netmaskwl) && !$found; $i++) {
				if ($this->ip_in_range($user_ip, $netmaskwl[$i])) {
					$found = true;
					break;
				}
			}
			// abort plugin initialization
			if (!$found) {
				return;
			}
		}

		// load plugin configuration.
		$expire_time_min = $rcmail->config->get('plogin_expire_time_min', self::DEFAULT_EXPIRE_TIME_MIN);
		$this->expire_time_min = filter_var($expire_time_min, FILTER_VALIDATE_INT, array('options' => array('min_range' => 1)));
		if ($this->expire_time_min === false) {
			error_log('rc_persistent_login: invalid "plogin_expire_time_min", using default of ' . self::DEFAULT_EXPIRE_TIME_MIN . ' minutes');
			$this->expire_time_min = self::DEFAULT_EXPIRE_TIME_MIN;
		}
		$max_lifetime_days = filter_var(
			$rcmail->config->get('plogin_max_lifetime_days', self::DEFAULT_MAX_LIFETIME_DAYS),
			FILTER_VALIDATE_INT,
			array('options' => array('min_range' => 1, 'max_range' => self::MAX_LIFETIME_DAYS))
		);
		if ($max_lifetime_days === false) {
			error_log('rc_persistent_login: invalid "plogin_max_lifetime_days", using default of '
				. self::DEFAULT_MAX_LIFETIME_DAYS . ' days');
			$max_lifetime_days = self::DEFAULT_MAX_LIFETIME_DAYS;
		}
		$this->max_lifetime_days = $max_lifetime_days;
		$cookie_name = $rcmail->config->get('plogin_cookie_name', self::COOKIE_DEFAULT_NAME);
		// Accept legacy full names such as "__Host-plogin"; the prefix is always added below.
		if (is_string($cookie_name) && stripos($cookie_name, self::COOKIE_PREFIX) === 0) {
			$cookie_name = substr($cookie_name, strlen(self::COOKIE_PREFIX));
		}
		if (!is_string($cookie_name) || !preg_match('/\A(?!__)[A-Za-z0-9_.-]+\z/', $cookie_name)) {
			error_log('rc_persistent_login: invalid "plogin_cookie_name", using ' . self::COOKIE_DEFAULT_NAME);
			$cookie_name = self::COOKIE_DEFAULT_NAME;
		}
		$this->cookie_name = self::COOKIE_PREFIX . $cookie_name;

		$secret = $rcmail->config->get('plogin_secret', '');
		if (!is_string($secret) || strlen($secret) < persistent_login_jwt::MIN_SECRET_LEN) {
			error_log('rc_persistent_login disabled: "plogin_secret" is required and must be a string of at least '
				. persistent_login_jwt::MIN_SECRET_LEN . ' bytes');
			return;
		}
		try {
			$this->session = new persistent_login_session(
				new persistent_login_jwt($secret, self::JWT_ISSUER, self::JWT_AUDIENCE), $this->max_lifetime_days);
		}
		catch (persistent_login_jwt_exception $e) {
			// abort plugin initialization
			error_log('rc_persistent_login disabled: unable to initialize encryption: ' . $e->getMessage());
			return;
		}

		$filename = $rcmail->config->get('plogin_audit_log_file', '');
		$this->debug_enabled = $rcmail->config->get('plogin_debug_enable', false) === true;
		$this->audit_logger = null;
		if ($filename !== '') {
			try {
				if (!is_string($filename)) {
					throw new InvalidArgumentException('Audit log requires a local filename');
				}
				$this->audit_logger = new persistent_login_audit_logger($filename);
			}
			catch (InvalidArgumentException $e) {
				error_log('rc_persistent_login: invalid "plogin_audit_log_file"');
			}
		}
		$url = $rcmail->config->get('plogin_audit_log', '');
		$this->audit_webhook = null;
		if ($url !== '') {
			try {
				if (!is_string($url)) {
					throw new InvalidArgumentException('Invalid audit webhook URL');
				}
				$this->audit_webhook = new persistent_login_audit_webhook($url, $this->debug_enabled);
			}
			catch (InvalidArgumentException $e) {
				error_log('rc_persistent_login: invalid "plogin_audit_log" webhook URL');
			}
		}

		// login form modification hook.
		$this->add_hook('template_object_loginform', array($this,'persistent_login_loginform'));

		// register hooks.
		$this->add_hook('startup', array($this, 'startup'));
		$this->add_hook('unauthenticated', array($this, 'unauthenticated'));
		$this->add_hook('authenticate', array($this, 'authenticate'));
		$this->add_hook('login_after', array($this, 'login_after'));
		$this->add_hook('login_failed', array($this, 'login_failed'));
		$this->add_hook('logout_after', array($this, 'logout_after'));
		$this->add_hook('keep_alive', array($this, 'renew_persistent_cookie'));
		$this->add_hook('refresh', array($this, 'renew_persistent_cookie'));
		if ($this->debug_enabled) {
			$this->add_hook('preferences_sections_list', array($this, 'preferences_sections_list'));
			$this->add_hook('preferences_list', array($this, 'preferences_list'));
		}
		if ($this->debug_enabled && $this->has_audit_destination()) {
			$this->add_hook('ready', array($this, 'audit_mailbox_load'));
		}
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
		$this->roaming_claims = null;
		$this->client_id = null;
		$this->roaming_ip_changed = false;

		// check for auth_token cookie.
		if (!$this->is_persistent_cookie_available()) {
			return $args;
		}

		// --- identify user by cookie. ------------------------------------ //

		try {
			$remembered = $this->session->resume(
				$_COOKIE[$this->cookie_name], $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
		}
		catch (persistent_login_jwt_expired_exception $e) {
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_expired, $e->username);
			$this->audit(persistent_login_audit_log_event_id::ev_session_rejected, $e->username);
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

		$password = rcmail::get_instance()->decrypt($remembered['encrypted_password']);
		if (!is_string($password) || $password === '') {
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error,
				$remembered['user'], $remembered['client_id']);
			return $args;
		}

		// set login data.
		$args['user'] = $remembered['user'];
		$args['pass'] = $password;
		$args['host'] = $remembered['host'];
		$args['cookiecheck'] = false;
		$args['valid'] = true;
		$args['abort'] = false;
		$this->authenticate_args = $args;
		$this->roaming_claims = $remembered['roaming'];
		$this->client_id = $remembered['client_id'];
		$this->roaming_ip_changed = $remembered['rotated'];

		return $args;
	}

	function login_after($args)
	{
		$replace_cookie = $this->debug_enabled && $this->has_audit_destination()
			&& $this->roaming_claims !== null && $this->roaming_ip_changed;
		if ($this->debug_enabled && $this->roaming_claims !== null) {
			$this->audit_session_used($this->authenticate_args['user'], $this->roaming_ip_changed, $this->client_id);
		}
		if ($this->roaming_claims !== null || rcube_utils::get_input_value('_plogin', rcube_utils::INPUT_POST)) {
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
			$remembered = $this->session->resume(
				$_COOKIE[$this->cookie_name], $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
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

		$now = time();
		$expires = $now + $this->expire_time_min * 60;
		$renew_after = min($this->debug_enabled ? 60 : 86400, intdiv($remembered['expires'] - $remembered['issued_at'], 2));
		if ($remembered['expires'] <= $now || $expires <= $remembered['expires']
			|| $now - $remembered['issued_at'] < $renew_after
		) {
			return $args;
		}

		$mismatch = $this->active_login_mismatch($remembered['user'], $remembered['host']);
		if ($mismatch !== null) {
			error_log('rc_persistent_login: persistent cookie not renewed: ' . $mismatch);
			return $args;
		}

		$client_id = $this->write_persistent_cookie($remembered['user'], $remembered['host'],
			$remembered['encrypted_password'], $expires, $remembered['roaming'], $remembered['rotated'], $remembered['client_id']);
		if ($client_id !== null && $this->debug_enabled) {
			$this->audit(persistent_login_audit_log_event_id::ev_session_renewed, $remembered['user'],
				array('ip_changed' => $remembered['rotated']), $client_id);
		}
		return $args;
	}

	private function active_login_mismatch(string $username, string $endpoint): ?string
	{
		// Match the IMAP endpoint using the same normalization as Roundcube's login.
		$uri = rcube_utils::parse_host($endpoint);
		if (!$uri) {
			return 'invalid IMAP host';
		}

		[$host, $scheme, $port] = rcube_utils::parse_host_uri($uri, 143, 993);
		$ssl = in_array($scheme, array('ssl', 'imaps', 'tls'), true) ? $scheme : false;
		if ($username !== ($_SESSION['username'] ?? null)
			|| rcube_utils::idn_to_ascii($host) !== ($_SESSION['storage_host'] ?? null)
			|| $ssl !== ($_SESSION['storage_ssl'] ?? null)
			|| $port !== ($_SESSION['storage_port'] ?? null)
		) {
			return 'active login does not match';
		}
		return null;
	}

	public function preferences_sections_list(array $args): array
	{
		if (!$this->debug_enabled) {
			return $args;
		}
		$this->add_texts('localization');
		$args['list'][self::PREFERENCES_SECTION] = array(
			'id' => self::PREFERENCES_SECTION,
			'section' => $this->gettext('plogin_preferences'),
		);
		return $args;
	}

	public function preferences_list(array $args): array
	{
		if (!$this->debug_enabled || ($args['section'] ?? null) !== self::PREFERENCES_SECTION) {
			return $args;
		}

		// Roundcube also calls this hook when building the sections list.
		$remembered = ($args['current'] ?? null) === self::PREFERENCES_SECTION ? $this->current_remembered_session() : null;
		$expires = $remembered === null
			? htmlspecialchars($this->gettext('plogin_expire_time_unavailable'))
			: $this->format_time_entry($remembered['expires'], $this->expiry_description($remembered['expires']));
		$created = $remembered === null
			? htmlspecialchars($this->gettext('plogin_expire_time_unavailable'))
			: $this->format_time_entry($remembered['issued_at'], $this->creation_description($remembered['issued_at']));
		$client_id = $remembered['client_id'] ?? null;
		$args['blocks'][self::PREFERENCES_SECTION] = array(
			'name' => htmlspecialchars($this->gettext('plogin_preferences')),
			'options' => array(
				'plogin_client_id' => array(
					'title' => htmlspecialchars($this->gettext('plogin_client_id')),
					'content' => htmlspecialchars($client_id?->toString() ?? $this->gettext('plogin_client_id_unavailable')),
				),
				'plogin_client_created' => array(
					'title' => htmlspecialchars($this->gettext('plogin_client_created')),
					'content' => htmlspecialchars($client_id?->format(locale: $_SESSION['language'] ?? null)
						?? $this->gettext('plogin_client_id_unavailable')),
				),
				'plogin_created_time' => array(
					'title' => htmlspecialchars($this->gettext('plogin_created_time')),
					'content' => $created,
				),
				'plogin_expire_time' => array(
					'title' => htmlspecialchars($this->gettext('plogin_expire_time')),
					'content' => $expires,
				),
			),
		);
		return $args;
	}

	private function current_remembered_session(): ?array
	{
		$user = rcmail::get_instance()->user;
		if (empty($user->ID) || empty($_SESSION['user_id']) || !$this->is_persistent_cookie_available()) {
			return null;
		}

		try {
			$remembered = $this->session->resume(
				$_COOKIE[$this->cookie_name], $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
		}
		catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
			return null;
		}

		if ($remembered['expires'] <= time()
			|| $remembered['user'] !== ($user->data['username'] ?? null)
			|| $this->active_login_mismatch($remembered['user'], $remembered['host']) !== null
		) {
			return null;
		}
		return $remembered;
	}

	private function expiry_description(int $expires): string
	{
		$remaining = $expires - time();
		$label = match (true) {
			$remaining < 60 => 'plogin_expiry_within_minute',
			$remaining < 3600 => 'plogin_expiry_within_hour',
			$remaining < 86400 => 'plogin_expiry_later_today',
			$remaining < 7 * 86400 => 'plogin_expiry_after_today',
			$remaining < 14 * 86400 => 'plogin_expiry_after_week',
			$remaining < 31 * 86400 => 'plogin_expiry_few_weeks',
			default => 'plogin_expiry_over_month',
		};
		return $this->gettext($label);
	}

	private function creation_description(int $issued_at): string
	{
		$age = time() - $issued_at;
		$label = match (true) {
			$age < 60 => 'plogin_created_just_now',
			$age < 3600 => 'plogin_created_within_hour',
			$age < 86400 => 'plogin_created_today',
			$age < 7 * 86400 => 'plogin_created_few_days',
			$age < 14 * 86400 => 'plogin_created_over_week',
			$age < 31 * 86400 => 'plogin_created_few_weeks',
			default => 'plogin_created_over_month',
		};
		return $this->gettext($label);
	}

	private function format_time_entry(int $timestamp, string $description): string
	{
		return '<span title="' . htmlspecialchars(date('l, j F, H:i:s', $timestamp), ENT_QUOTES, 'UTF-8')
			. '">' . htmlspecialchars($description) . '</span>';
	}

	function audit_mailbox_load($args)
	{
		if (($args['task'] ?? null) !== 'mail'
			|| !in_array($args['action'] ?? '', array('', 'index'), true)
			|| ($_SERVER['REQUEST_METHOD'] ?? null) !== 'GET'
			|| !empty($_GET['_remote']) || !empty($_GET['_framed'])
			|| $this->roaming_cookie_replaced
			|| !$this->is_persistent_cookie_available()
		) {
			return $args;
		}

		$user = rcmail::get_instance()->user;
		if (empty($user->ID)) {
			return $args;
		}

		try {
			$remembered = $this->session->resume(
				$_COOKIE[$this->cookie_name], $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
		}
		catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
			error_log('rc_persistent_login: mailbox audit skipped: ' . $e->getMessage());
			return $args;
		}

		if ($remembered['user'] === ($user->data['username'] ?? null)) {
			$this->audit_session_used($remembered['user'], $remembered['rotated'], $remembered['client_id']);
			if ($remembered['rotated']) {
				if ($remembered['expires'] <= time()) {
					error_log('unable to replace persistent login cookie: token has expired');
					$this->audit(persistent_login_audit_log_event_id::ev_session_error, $remembered['user'],
						client_id: $remembered['client_id']);
				}
				else {
					$this->write_persistent_cookie($remembered['user'], $remembered['host'],
						$remembered['encrypted_password'], $remembered['expires'], $remembered['roaming'], true, $remembered['client_id']);
				}
			}
		}

		return $args;
	}

	function login_failed($args)
	{
		if ($this->roaming_claims !== null) {
			$this->roaming_claims = null;
			$this->reject_persistent_cookie(persistent_login_audit_log_event_id::ev_session_error,
				$this->authenticate_args['user'], $this->client_id);
		}

		return $args;
	}

	function logout_after($args)
	{
		$had_cookie = $this->is_persistent_cookie_available();
		$username = $args['user'] ?? null;
		$client_id = null;
		if ($had_cookie && $this->has_audit_destination() && is_string($username) && $username !== '') {
			try {
				$remembered = $this->session->resume(
					$_COOKIE[$this->cookie_name], $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
				if ($remembered['user'] === $username) {
					$client_id = $remembered['client_id'];
				}
			}
			catch (persistent_login_jwt_exception | persistent_login_session_roaming_exception $e) {
				// Logout removes unusable cookies too; they cannot identify the client.
			}
		}
		$removed = $this->unset_persistent_cookie();
		if ($had_cookie) {
			$this->audit(
				$removed ? persistent_login_audit_log_event_id::ev_session_destroy : persistent_login_audit_log_event_id::ev_session_error,
				$username, client_id: $client_id);
		}

		return $args;
	}

	private function audit_session_used(string $username, bool $ip_changed, ?UUIDv7 $client_id): void
	{
		$this->audit(persistent_login_audit_log_event_id::ev_session_used, $username, client_id: $client_id);
		if ($ip_changed) {
			$this->audit(persistent_login_audit_log_event_id::ev_session_used, $username, 'ip address changed', $client_id);
		}
	}

	private function has_audit_destination(): bool
	{
		return $this->audit_logger !== null || $this->audit_webhook !== null;
	}

	private function audit(
		persistent_login_audit_log_event_id $event, mixed $username, array|string $context = array(),
		?UUIDv7 $client_id = null, ?int $expires_at = null
	): void {
		if (!$this->has_audit_destination() || !is_string($username) || $username === '') {
			return;
		}
		$entry = new persistent_login_audit_log_entry(
			$event, $username, time(), $context, $client_id?->toString(), $expires_at
		);
		foreach (array($this->audit_logger, $this->audit_webhook) as $destination) {
			if ($destination === null) {
				continue;
			}
			try {
				$destination->log($entry);
			}
			catch (RuntimeException | JsonException $e) {
				error_log('rc_persistent_login: unable to write persistent login audit event (' . $event->value . ')'
					. ($destination instanceof persistent_login_audit_webhook ? ' to webhook: ' . $e->getMessage() : ''));
			}
		}
	}

	private function reject_persistent_cookie(persistent_login_audit_log_event_id $event, string $username, ?UUIDv7 $client_id = null): void
	{
		$this->unset_persistent_cookie();
		$this->audit($event, $username, client_id: $client_id);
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
	// private functions to handle tokens
	///////////////////////////////////////////////////////////////////////////

	/**
	 * Sets a new or updates the current persistent cookie to be used on the
	 * next auto-login.
	 */
	function set_persistent_cookie(bool $replace = false)
	{
		// prepare data for login via cookie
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

		$expires = time() + $this->expire_time_min * 60;
		$username = (string) $rcmail->user->data['username'];
		$client_id = $username === ($this->authenticate_args['user'] ?? null) ? $this->client_id : null;
		$this->write_persistent_cookie($username, (string) $host, (string) $_SESSION['password'],
			$expires, $this->roaming_claims, $replace, $client_id);
	}

	private function write_persistent_cookie(
		string $username, string $host, string $encrypted_password, int $expires, ?array $roaming, bool $replace, ?UUIDv7 $client_id
	): ?UUIDv7 {
		try {
			$issued_id = $client_id ?? (new UUIDv7())->create();
			$expires = min($expires, $this->session->absolute_expiration($issued_id)->getTimestamp());
			// the password is kept in Roundcube's session encryption format.
			$token = $this->session->issue(
				$username, $host, $encrypted_password,
				$expires, $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null, $roaming, $issued_id);
		}
		catch (persistent_login_jwt_exception | persistent_login_roaming_exception | \Random\RandomException $e) {
			error_log('unable to create persistent login token: ' . $e->getMessage());
			$this->audit(persistent_login_audit_log_event_id::ev_session_error, $username, client_id: $client_id);
			return null;
		}

		if (!$this->set_cookie($this->cookie_name, $token, $expires)) {
			error_log('unable to set persistent login cookie');
			$this->audit(persistent_login_audit_log_event_id::ev_session_error, $username, client_id: $client_id);
			return null;
		}
		if ($replace) {
			$this->roaming_cookie_replaced = true;
		}
		if ($replace || $roaming === null) {
			$this->audit(persistent_login_audit_log_event_id::ev_session_created, $username,
				client_id: $issued_id, expires_at: $expires);
		}
		return $issued_id;
	}

	/**
	 * removes the persistent cookie.
	 */
	function unset_persistent_cookie()
	{
		if (!$this->remove_cookie($this->cookie_name)) {
			error_log('unable to remove persistent login cookie');
			return false;
		}
		return true;
	}

	/**
	 * checks whether the user has a persistent cookie.
	 *
	 * @return bool
	 */
	function is_persistent_cookie_available()
	{
		return !empty($_COOKIE[$this->cookie_name]) && is_string($_COOKIE[$this->cookie_name]);
	}

	/**
	 * sets a cookie.
	 *
	 * @param $name
	 * @param $value
	 * @param $exp
	 * @return bool
	 */
	function set_cookie($name, $value, $exp = 0)
	{
		if (headers_sent()) {
			return false;
		}
		return $this->send_cookie($name, $value, array(
			'expires' => $exp,
			'path' => '/',
			'secure' => true,
			'httponly' => true,
			'samesite' => session_get_cookie_params()['samesite'],
		));
	}

	protected function send_cookie(string $name, string $value, array $options): bool
	{
		return setcookie($name, $value, $options);
	}

	/**
	 * removes/unsets a cookie.
	 *
	 * @param $name the name of the cookie.
	 * @return bool
	 */
	function remove_cookie($name)
	{
		return $this->set_cookie($name, '', time() - 60);
	}

	/**
	* Check if a given ip is in a network
	* @param  string $ip    IP to check in IPV4 format eg. 127.0.0.1
	* @param  string $range IP/CIDR netmask eg. 127.0.0.0/24, also 127.0.0.1 is accepted and /32 assumed
	* @return boolean true if the ip is in this range / false if not.
	* @source https://gist.github.com/tott/7684443
	*/
	function ip_in_range($ip, $range)
	{
		if (strpos($range, '/') === false) {
			$range .= '/32';
		}
		// $range is in IP/CIDR format eg 127.0.0.1/24
		list($range, $netmask) = explode('/', $range, 2);
		$range_decimal = ip2long($range);
		$ip_decimal = ip2long($ip);
		$wildcard_decimal = pow(2, (32 - $netmask)) - 1;
		$netmask_decimal = ~ $wildcard_decimal;
		return (($ip_decimal & $netmask_decimal) == ($range_decimal & $netmask_decimal));
	}

	function remote_addr()
	{
		if (isset($_SERVER["HTTP_X_FORWARDED_FOR"])) {
			return $_SERVER["HTTP_X_FORWARDED_FOR"];
		} else if (isset($_SERVER["REMOTE_ADDR"])) {
			return $_SERVER["REMOTE_ADDR"];
		}
		return "";
	}

}
