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
require_once __DIR__ . '/lib/persistent_login_jwt.php';
require_once __DIR__ . '/lib/persistent_login_roaming.php';

class rc_persistent_login extends rcube_plugin
{
	const JWT_ISSUER = 'rc_persistent_login';
	const JWT_AUDIENCE = 'rc_persistent_login/auth';

	// Roundcube's well-known default des_key; never accept it as JWT secret.
	const DEFAULT_DES_KEY = 'rcmail-!24ByteDESkey*Str';

	// registered tasks for this plugin.
	public $task = 'login|logout';

	// name of the persistent authentication token cookie.
	private $cookie_name;

	// default expire time of cookie/token (in minutes; 3 days).
	const DEFAULT_EXPIRE_TIME_MIN = 4320;

	// expire time of cookie/token (in minutes).
	private $expire_time_min;

	/** @var persistent_login_jwt */
	private $jwt;

	// temporary variable to hold the login information from "authenticate()" method
	// to use it in a later called method (login_after())
	private $authenticate_args = array();

	private ?array $roaming_claims = null;

	// temporary variable to hold the original _action parameter when trying to log in
	// using data from persisten cookie
	private $original_action;

	function init()
	{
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
		$this->cookie_name = $rcmail->config->get('plogin_cookie_name', '_pt');

		$secret = (string) $rcmail->config->get('plogin_secret', '');
		if ($secret === '') {
			$secret = (string) $rcmail->config->get('des_key', '');
			if ($secret === self::DEFAULT_DES_KEY) {
				$secret = '';
			}
		}
		try {
			$this->jwt = new persistent_login_jwt($secret, self::JWT_ISSUER, self::JWT_AUDIENCE);
		}
		catch (persistent_login_jwt_exception $e) {
			// abort plugin initialization
			error_log('rc_persistent_login disabled: no usable secret configured ("plogin_secret" or "des_key"): ' . $e->getMessage());
			return;
		}

		// login form modification hook.
		$this->add_hook('template_object_loginform', array($this,'persistent_login_loginform'));

		// register hooks.
		$this->add_hook('startup', array($this, 'startup'));
		$this->add_hook('authenticate', array($this, 'authenticate'));
		$this->add_hook('login_after', array($this, 'login_after'));
		$this->add_hook('login_failed', array($this, 'login_failed'));
		$this->add_hook('logout_after', array($this, 'logout_after'));
	}

	function startup($args)
	{
		// don't redirect anything but GET requests allowing roundcube
		// to handle redirecting to 'login' normally. most notably,
		// this may occur when 'session_lifetime' has expired during a
		// client refresh POST.
		if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] != 'GET') return $args;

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

	function authenticate($args)
	{
		$this->authenticate_args = $args;
		$this->roaming_claims = null;

		// check for auth_token cookie.
		if (!$this->is_persistent_cookie_available()) {
			return $args;
		}

		// --- identify user by cookie. ------------------------------------ //

		$claims = $this->get_persistent_cookie();
		if ($claims === null
			|| !isset($claims['host'], $claims['pwd'])
			|| !is_string($claims['host'])
			|| !is_string($claims['pwd'])
		) {
			$this->unset_persistent_cookie();
			return $args;
		}

		try {
			$roaming_claims = persistent_login_roaming::advance(
				$claims, $_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
		}
		catch (persistent_login_roaming_exception | \Random\RandomException $e) {
			error_log('rc_persistent_login: remembered login rejected: ' . $e->getMessage());
			$this->unset_persistent_cookie();
			return $args;
		}

		$password = rcmail::get_instance()->decrypt($claims['pwd']);
		if (!is_string($password) || $password === '') {
			$this->unset_persistent_cookie();
			return $args;
		}

		// set login data.
		$args['user'] = $claims['sub'];
		$args['pass'] = $password;
		$args['host'] = $claims['host'];
		$args['cookiecheck'] = false;
		$args['valid'] = true;
		$args['abort'] = false;
		$this->authenticate_args = $args;
		$this->roaming_claims = $roaming_claims;

		return $args;
	}

	function login_after($args)
	{
		if ($this->roaming_claims !== null || rcube_utils::get_input_value('_plogin', rcube_utils::INPUT_POST)) {
			$this->set_persistent_cookie();
		}
		// restore the user requested action unless it's an action
		// that's not compatible with the 'mail' task, which is always
		// set by roundcube after login
		if (isset($this->original_action) && $this->original_action != 'keep-alive') {
			$args['action'] = $this->original_action;
		}
		return $args;
	}

	function login_failed($args)
	{
		if ($this->roaming_claims !== null) {
			$this->roaming_claims = null;
			$this->unset_persistent_cookie();
		}

		return $args;
	}

	function logout_after($args)
	{
		// delete the persistent token cookie.
		$this->unset_persistent_cookie();

		return $args;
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
	 * Decrypts and validates the JWT stored in the cookie.
	 *
	 * @return array|null the validated claims, or null if invalid.
	 */
	function get_persistent_cookie()
	{
		try {
			return $this->jwt->decode($_COOKIE[$this->cookie_name]);
		}
		catch (persistent_login_jwt_exception $e) {
			return null;
		}
	}

	/**
	 * Sets a new or updates the current persistent cookie to be used on the
	 * next auto-login.
	 */
	function set_persistent_cookie()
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

		try {
			$roaming_claims = $this->roaming_claims ?? persistent_login_roaming::initialize(
				$_SERVER['REMOTE_ADDR'] ?? null, $_SERVER['HTTP_USER_AGENT'] ?? null);
			// the password is kept in Roundcube's session encryption format.
			$token = $this->jwt->encode(array(
				'sub' => (string) $rcmail->user->data['username'],
				'host' => (string) $host,
				'pwd' => (string) $_SESSION['password'],
				'exp' => $expires,
			) + $roaming_claims);
		}
		catch (persistent_login_jwt_exception | persistent_login_roaming_exception | \Random\RandomException $e) {
			error_log('unable to create persistent login token: ' . $e->getMessage());
			return;
		}

		if (!$this->set_cookie($this->cookie_name, $token, $expires)) {
			error_log('unable to set persistent login cookie');
		}
	}

	/**
	 * removes the persistent cookie.
	 */
	function unset_persistent_cookie()
	{
		if (!$this->remove_cookie($this->cookie_name)) {
			error_log('unable to remove persistent login cookie');
		}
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
		if (class_exists('rcube_utils')) {
			rcube_utils::setcookie($name, $value, $exp);
		} else {
			rcmail::get_instance()->setcookie($name, $value, $exp);
		}
		return true;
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
