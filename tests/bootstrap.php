<?php
/**
 * Minimal Roundcube stubs so the plugin can be tested without Roundcube.
 */

class rcube_plugin
{
	public $task;
	public $hooks = array();
	public $config_loaded = false;

	public function __construct($api = null)
	{
	}

	public function load_config($fname = 'config.inc.php')
	{
		$this->config_loaded = true;
		return true;
	}

	public function add_hook($hook, $callback)
	{
		$this->hooks[$hook] = $callback;
	}

	public function add_texts($dir, $add2client = false)
	{
	}

	public function include_stylesheet($fn)
	{
	}

	public function include_script($fn)
	{
	}
}

class rcube_config_stub
{
	public $values = array();

	public function get($name, $default = null)
	{
		return array_key_exists($name, $this->values) ? $this->values[$name] : $default;
	}
}

class rcube_user_stub
{
	public $ID = 42;
	public $data = array('username' => 'alice@example.org');
}

class rcmail
{
	private static $instance;

	public $config;
	public $user;

	public static function get_instance()
	{
		if (!self::$instance) {
			self::reset();
		}
		return self::$instance;
	}

	public static function reset()
	{
		self::$instance = new self();
		self::$instance->config = new rcube_config_stub();
		self::$instance->user = new rcube_user_stub();
	}

	// Reversible fake of Roundcube's session encryption.
	public function encrypt($clear)
	{
		return 'enc:' . base64_encode($clear);
	}

	public function decrypt($cipher)
	{
		if (!is_string($cipher) || strpos($cipher, 'enc:') !== 0) {
			return false;
		}
		return base64_decode(substr($cipher, 4), true);
	}

	public function get_dbh()
	{
		throw new LogicException('database access is not allowed');
	}
}

class rcube_utils
{
	const INPUT_POST = 2;

	public static function https_check($port = null, $use_https = true)
	{
		return ($_SERVER['HTTPS'] ?? '') === 'on';
	}

	public static function get_input_value($fname, $source)
	{
		return isset($_POST[$fname]) ? $_POST[$fname] : null;
	}
}

require_once __DIR__ . '/../rc_persistent_login.php';

class persistent_login_plugin_stub extends rc_persistent_login
{
	public static $cookies = array();

	protected function send_cookie(string $name, string $value, array $options): bool
	{
		self::$cookies[] = array('name' => $name, 'value' => $value, 'exp' => $options['expires'], 'options' => $options);
		return true;
	}
}
