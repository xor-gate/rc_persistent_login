<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_audit.php';

class PersistentLoginAuditTest extends TestCase
{
	private array $files = array();

	protected function tearDown(): void
	{
		foreach ($this->files as $file) {
			if (is_file($file)) {
				unlink($file);
			}
		}
	}

	private function tempFile(): string
	{
		$file = tempnam(sys_get_temp_dir(), 'plogin-audit-dispatch-');
		$this->assertNotFalse($file);
		$this->files[] = $file;
		return $file;
	}

	public function testFromConfigBuildsExpectedDestinationsAndDeduplicates(): void
	{
		$first = $this->tempFile();
		$second = $this->tempFile();

		$audit = persistent_login_audit::from_config(array(
			$first,
			'https://example.org/audit',
			$first,
			$second,
			'https://example.org/audit',
		));

		$this->assertTrue($audit->is_enabled());
		$this->assertSame('audit', $audit->destination_type());
		$destinations = $audit->destinations();
		$this->assertCount(3, $destinations);
		$this->assertInstanceOf(persistent_login_audit_logger::class, $destinations[0]);
		$this->assertInstanceOf(persistent_login_audit_webhook::class, $destinations[1]);
		$this->assertInstanceOf(persistent_login_audit_logger::class, $destinations[2]);

		$entry = new persistent_login_audit_log_entry(
			persistent_login_audit_log_event_id::ev_session_created,
			'alice@example.org',
			1234567890
		);
		$file_only = persistent_login_audit::from_config(array($first, $first, $second));
		$file_only->log($entry);

		$this->assertCount(1, (new persistent_login_audit_logger($first))->log_fetch_last_entries(10));
		$this->assertCount(1, (new persistent_login_audit_logger($second))->log_fetch_last_entries(10));
	}

	public function testDispatcherIsolatesDestinationFailures(): void
	{
		$received = array();
		$failing = new class implements persistent_login_audit_destination {
			public function destination_type(): string
			{
				return 'mock';
			}

			public function log(persistent_login_audit_log_entry $entry): void
			{
				throw new RuntimeException('boom');
			}
		};
		$recording = new class($received) implements persistent_login_audit_destination {
			public function __construct(private array &$received)
			{
			}

			public function destination_type(): string
			{
				return 'memory';
			}

			public function log(persistent_login_audit_log_entry $entry): void
			{
				$this->received[] = $entry;
			}
		};

		$errors = $this->tempFile();
		$previous = ini_set('error_log', $errors);
		try {
			$audit = new persistent_login_audit($failing, $recording);
			$entry = new persistent_login_audit_log_entry(
				persistent_login_audit_log_event_id::ev_session_used,
				'alice@example.org',
				1234567890
			);
			$audit->log($entry);

			$this->assertSame(array($entry), $received);
			$this->assertStringContainsString(
				'unable to write persistent login audit event (ev_session_used) to mock: boom',
				file_get_contents($errors)
			);
		}
		finally {
			ini_set('error_log', $previous);
		}
	}
}
