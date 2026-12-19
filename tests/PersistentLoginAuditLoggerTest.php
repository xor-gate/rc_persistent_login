<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../lib/persistent_login_audit_logger.php';

class PersistentLoginAuditLoggerTest extends TestCase
{
	private string $filename;
	private persistent_login_audit_logger $logger;
	private const LIBRARY = __DIR__ . '/../lib/persistent_login_audit_logger.php';

	protected function setUp(): void
	{
		$filename = tempnam(sys_get_temp_dir(), 'plogin-audit-');
		$this->assertNotFalse($filename);
		$this->filename = $filename;
		$this->logger = new persistent_login_audit_logger($filename);
	}

	protected function tearDown(): void
	{
		if (isset($this->filename) && is_file($this->filename)) {
			unlink($this->filename);
		}
	}

	public function testRoundTripsJsonLinesAndReadsExactTailAcrossChunks(): void
	{
		$records = array();
		foreach (persistent_login_audit_log_event_id::cases() as $index => $event) {
			$context = $index === 3 ? array('message' => str_repeat("é\n", 5000), 'detail' => array('ok' => true)) : array();
			if ($event === persistent_login_audit_log_event_id::ev_session_used) {
				$context = 'mailbox loaded';
			}
			$records[] = $entry = new persistent_login_audit_log_entry($event, "line\nbreak", $index, $context);
			$this->logger->log($entry);
		}
		$lines = file($this->filename);
		$this->assertCount(count($records), $lines);
		$this->assertSame(
			array('event_id' => 'ev_session_created', 'username' => "line\nbreak", 'timestamp' => 0),
			json_decode($lines[0], true, flags: JSON_THROW_ON_ERROR)
		);
		$this->assertIsObject(json_decode($lines[3], flags: JSON_THROW_ON_ERROR)->context);
		$this->assertEquals(array_reverse(array_slice($records, -4)), $this->logger->log_fetch_last_entries(4));
		$this->assertEquals(array_reverse($records), $this->logger->log_fetch_last_entries(99));
	}

	public function testEmptyMissingAndZeroLimitDoNotReadOrCreateRecords(): void
	{
		$this->assertSame(array(), $this->logger->log_fetch_last_entries(1));
		unlink($this->filename);
		$this->assertSame(array(), $this->logger->log_fetch_last_entries(1));
		$this->assertFileDoesNotExist($this->filename);
		file_put_contents($this->filename, 'unterminated');
		$this->assertSame(array(), $this->logger->log_fetch_last_entries(0));
		$this->expectException(InvalidArgumentException::class);
		$this->logger->log_fetch_last_entries(-1);
	}

	public function testRoundTripsNewestExactUsernameMatchesAcrossChunks(): void
	{
		$event = persistent_login_audit_log_event_id::ev_session_used;
		$first = new persistent_login_audit_log_entry(persistent_login_audit_log_event_id::ev_session_created, 'alice', 1);
		$second = new persistent_login_audit_log_entry($event, 'alice', 2, array('detail' => str_repeat('x', 17000)));
		$other = new persistent_login_audit_log_entry($event, 'Alice', 3, client_id: '017f22e2-79b0-7cc3-98c4-dc0c0c07398f');
		$third = new persistent_login_audit_log_entry(persistent_login_audit_log_event_id::ev_session_created, 'alice', 4,
			client_id: str_repeat('ab', 16), expires_at: 300);
		foreach (array(
			$first,
			$second,
			$other,
			$third,
			new persistent_login_audit_log_entry($event, 'alice@example.org', 5),
		) as $entry) {
			$this->logger->log($entry);
		}

		$reader = new persistent_login_audit_logger($this->filename);
		$this->assertEquals(array($third, $second), $reader->log_fetch_last_entries(2, 'alice'));
		$this->assertEquals(array($third, $second, $first), $reader->log_fetch_last_entries(10, 'alice'));
		$this->assertEquals(array($other), $reader->log_fetch_last_entries(10, 'Alice'));
		$this->assertSame(array(), $reader->log_fetch_last_entries(10, 'bob'));
	}

	public function testCorruptionOutsideTheRequestedTailDoesNotPreventReading(): void
	{
		file_put_contents($this->filename, "[]\n");
		$entry = new persistent_login_audit_log_entry(persistent_login_audit_log_event_id::ev_session_used, 'alice', 123);
		$this->logger->log($entry);
		$this->assertEquals(array($entry), $this->logger->log_fetch_last_entries(1));
		$this->expectException(UnexpectedValueException::class);
		$this->logger->log_fetch_last_entries(2);
	}

	public function testUnterminatedRecordIsRejectedEvenIfItIsValidJson(): void
	{
		file_put_contents($this->filename, '{"event_id":"ev_session_used","username":"alice","timestamp":1}');
		$this->expectException(UnexpectedValueException::class);
		$this->logger->log_fetch_last_entries(1);
	}

	#[DataProvider('invalidFields')]
	public function testEntryRejectsInvalidFields(array $fields): void
	{
		$this->expectException(UnexpectedValueException::class);
		persistent_login_audit_log_entry::fromJson(json_encode($fields + array(
			'event_id' => 'ev_session_used', 'username' => 'alice', 'timestamp' => 1,
		), JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));
	}

	public static function invalidFields(): array
	{
		return array(
			'unknown event' => array(array('event_id' => 'unknown')),
			'numeric username' => array(array('username' => 1)),
			'null timestamp' => array(array('timestamp' => null)),
			'string timestamp' => array(array('timestamp' => '1')),
			'float timestamp' => array(array('timestamp' => 1.0)),
			'list context' => array(array('context' => array('item'))),
			'uppercase client ID' => array(array('client_id' => str_repeat('A', 32))),
			'short client ID' => array(array('client_id' => str_repeat('a', 31))),
			'null client ID' => array(array('client_id' => null)),
			'uppercase UUIDv7 client ID' => array(array('client_id' => '017F22E2-79B0-7CC3-98C4-DC0C0C07398F')),
			'UUIDv4 client ID' => array(array('client_id' => '017f22e2-79b0-4cc3-98c4-dc0c0c07398f')),
			'string expiry' => array(array('expires_at' => '300')),
		);
	}

	public function testTimestampDisplayBoundariesAndTimezone(): void
	{
		$timestamp = (new DateTimeImmutable('2026-12-14T09:05:07Z'))->getTimestamp();
		$entry = new persistent_login_audit_log_entry(persistent_login_audit_log_event_id::ev_session_used, 'alice', $timestamp);
		foreach (array(
			-1 => 'in the future', 0 => 'today', 86399 => 'today', 86400 => 'last day',
			604799 => 'last day', 604800 => 'last week', 2591999 => 'last week', 2592000 => 'last month',
			31535999 => 'last month', 31536000 => 'over a year ago',
		) as $age => $expected) {
			$this->assertSame($expected, $entry->format_relative_time($timestamp + $age));
		}
		$this->assertSame('Monday, 14 December, 09:05:07 UTC', $entry->format_datetime());
		$this->assertSame('Sunday, 13 December, 23:05:07 HST', $entry->format_datetime(new DateTimeZone('Pacific/Honolulu')));
	}

	public function testReadingDirectoryFailsInsteadOfReturningAnEmptyLog(): void
	{
		$this->expectException(RuntimeException::class);
		(new persistent_login_audit_logger(dirname($this->filename)))->log_fetch_last_entries(1);
	}

	public function testConcurrentWritersProduceEveryRecordExactlyOnce(): void
	{
		$script = <<<'PHP'
			require $argv[1];
			$logger = new persistent_login_audit_logger($argv[2]);
			fgets(STDIN);
			for ($i = 0; $i < 20; ++$i) {
				$logger->log(new persistent_login_audit_log_entry(
					persistent_login_audit_log_event_id::ev_session_used, "$argv[3]:$i", time(),
					array('payload' => str_repeat($argv[3], 17000))));
			}
			PHP;
		$workers = $statuses = array();
		try {
			foreach (range(0, 3) as $worker) {
				$process = proc_open(
					array(PHP_BINARY, '-r', $script, self::LIBRARY, $this->filename, (string) $worker),
					array(0 => array('pipe', 'r')), $pipes);
				$this->assertIsResource($process);
				$workers[] = array($process, $pipes[0]);
			}
		}
		finally {
			foreach ($workers as [, $stdin]) {
				fclose($stdin);
			}
			foreach ($workers as [$process]) {
				$statuses[] = proc_close($process);
			}
		}
		$this->assertSame(array(0, 0, 0, 0), $statuses);
		$entries = $this->logger->log_fetch_last_entries(81);
		$this->assertCount(80, $entries);
		$expected = array();
		foreach (range(0, 3) as $worker) {
			foreach (range(0, 19) as $index) {
				$expected[] = "$worker:$index";
			}
		}
		$this->assertEqualsCanonicalizing($expected, array_column($entries, 'username'));
		foreach ($entries as $entry) {
			$this->assertSame(str_repeat($entry->username[0], 17000), $entry->context['payload']);
		}
	}

	public function testReaderWaitsForWriterToCompleteRecord(): void
	{
		$script = <<<'PHP'
			require $argv[1];
			echo "ready\n";
			$logger = new persistent_login_audit_logger($argv[2]);
			echo $logger->log_fetch_last_entries(1)[0]->username, "\n";
			PHP;
		$file = fopen($this->filename, 'ab');
		$this->assertIsResource($file);
		$process = null;
		try {
			$this->assertTrue(flock($file, LOCK_EX));
			fwrite($file, '{"event_id":"ev_session_used","username":"al');
			fflush($file);
			$process = proc_open(array(PHP_BINARY, '-r', $script, self::LIBRARY, $this->filename),
				array(1 => array('pipe', 'w')), $pipes);
			$this->assertIsResource($process);
			stream_set_timeout($pipes[1], 5);
			$this->assertSame("ready\n", fgets($pipes[1]));
			$read = array($pipes[1]);
			$write = $except = null;
			$this->assertSame(0, stream_select($read, $write, $except, 0, 200000));
			fwrite($file, "ice\",\"timestamp\":1}\n");
			fflush($file);
			$this->assertTrue(flock($file, LOCK_UN));
			$this->assertSame("alice\n", fgets($pipes[1]));
		}
		finally {
			fclose($file);
			if (is_resource($process)) {
				fclose($pipes[1]);
				proc_close($process);
			}
		}
	}
}
