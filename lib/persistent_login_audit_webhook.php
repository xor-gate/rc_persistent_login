<?php

require_once __DIR__ . '/persistent_login_audit_destination.php';

final class persistent_login_audit_webhook implements persistent_login_audit_destination
{
	public function __construct(private readonly string $url, bool $debug_enabled = false)
	{
		$parts = parse_url($url);
		$scheme = is_array($parts) ? strtolower($parts['scheme'] ?? '') : '';
		if (!filter_var($url, FILTER_VALIDATE_URL)
			|| preg_match('/[\x00-\x20\x7f]/', $url)
			|| !isset($parts['host'])
			|| isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
			|| ($scheme !== 'https' && !($debug_enabled && $scheme === 'http'))
		) {
			throw new InvalidArgumentException('Invalid audit webhook URL');
		}
	}

	public function destination_type(): string
	{
		return 'webhook';
	}

	public function log(persistent_login_audit_log_entry $entry): void
	{
		$record = json_encode($entry, JSON_THROW_ON_ERROR);
		$context = stream_context_create(array(
			'http' => array(
				'method' => 'POST',
				'header' => "Content-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\n",
				'content' => $record,
				'timeout' => 3,
				'ignore_errors' => true,
				'follow_location' => 0,
				'max_redirects' => 0,
			),
			'ssl' => array('verify_peer' => true, 'verify_peer_name' => true),
		));
		$response = @fopen($this->url, 'rb', false, $context);
		if ($response === false) {
			throw new RuntimeException('Unable to deliver audit webhook');
		}
		try {
			$headers = stream_get_meta_data($response)['wrapper_data'] ?? array();
			$status = 0;
			foreach ($headers as $header) {
				if (preg_match('/\AHTTP\/\S+ (\d{3})(?:\s|$)/i', $header, $match)) {
					$status = (int) $match[1];
				}
			}
			if ($status < 200 || $status >= 300) {
				throw new RuntimeException($status === 0 ? 'Invalid webhook response' : 'Webhook returned HTTP ' . $status);
			}
		}
		finally {
			fclose($response);
		}
	}
}
