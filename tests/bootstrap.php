<?php
/**
 * Minimal Roundcube stubs so the plugin can be tested without Roundcube.
 */

class rcube_plugin
{
	public $task;
	public $hooks = array();
	public $actions = array();
	public $scripts = array();
	public $config_loaded = false;
	private array $labels = array();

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

	public function register_action($action, $callback)
	{
		$this->actions[$action] = $callback;
	}

	public function add_texts($dir, $add2client = false)
	{
		$labels = array();
		require __DIR__ . '/../' . $dir . '/en_US.inc';
		$this->labels += $labels;
	}

	public function gettext($name)
	{
		return $this->labels[$name] ?? $name;
	}

	public function include_stylesheet($fn)
	{
	}

	public function include_script($fn)
	{
		$this->scripts[] = $fn;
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

class rcube_output_stub
{
	public array $redirects = array();
	public array $messages = array();
	public int $sent = 0;

	public function show_message(string $message, string $type = 'notice'): void
	{
		$this->messages[] = array($message, $type);
	}

	public function send(): void
	{
		++$this->sent;
	}

	public function redirect(array $params, int $delay, bool $secure): void
	{
		$this->redirects[] = $params;
	}
}

class rcmail
{
	private static $instance;

	public $config;
	public $user;
	public $task = 'mail';
	public bool $request_valid = true;
	public rcube_output_stub $output;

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
		self::$instance->output = new rcube_output_stub();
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

	public function check_request($mode = rcube_utils::INPUT_POST): bool
	{
		return $this->request_valid;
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

	public static function parse_host(string $host): string
	{
		return $host;
	}

	public static function parse_host_uri(string $uri, int $plain_port, int $ssl_port): array
	{
		$url = parse_url($uri);
		$scheme = $url['scheme'] ?? null;
		return array($url['host'] ?? $uri, $scheme, $url['port'] ??
			(in_array($scheme, array('ssl', 'imaps'), true) ? $ssl_port : $plain_port));
	}

	public static function idn_to_ascii(string $host): string
	{
		return $host;
	}
}

require_once __DIR__ . '/../rc_persistent_login.php';

class persistent_login_plugin_stub extends rc_persistent_login
{
	public static $cookies = array();
	public static ?persistent_login_memory_store $store = null;

	protected function create_session_store(): persistent_login_session_store
	{
		return self::$store ??= new persistent_login_memory_store();
	}

	protected function send_cookie(string $name, string $value, array $options): bool
	{
		self::$cookies[] = array('name' => $name, 'value' => $value, 'exp' => $options['expires'], 'options' => $options);
		return true;
	}
}
