<?php

require_once __DIR__ . '/persistent_login_audit_destination.php';

final class persistent_login_audit_logger implements persistent_login_audit_destination
{
	private const READ_SIZE = 8192;

	public function __construct(private readonly string $filename)
	{
		if (trim($filename) === '' || str_contains($filename, "\0") || str_contains($filename, '://')) {
			throw new InvalidArgumentException('Audit log requires a local filename');
		}
	}

	public function destination_type(): string
	{
		return 'file';
	}

	public function log(persistent_login_audit_log_entry $entry): void
	{
		$record = json_encode($entry, JSON_THROW_ON_ERROR) . "\n";
		$file = $this->open('ab', LOCK_EX);
		try {
			for ($offset = 0, $length = strlen($record); $offset < $length; $offset += $written) {
				$written = @fwrite($file, substr($record, $offset));
				if (!$written) {
					throw new RuntimeException('Unable to write audit log');
				}
			}
			if (!@fflush($file)) {
				throw new RuntimeException('Unable to flush audit log');
			}
		}
		finally {
			fclose($file);
		}
	}

	/**
	 * @param ?string $username Exact username to match, or null for all users.
	 * @return list<persistent_login_audit_log_entry> Newest matching entries first.
	 */
	public function log_fetch_last_entries(int $limit, ?string $username = null): array
	{
		if ($limit < 0) {
			throw new InvalidArgumentException('Audit log limit cannot be negative');
		}
		if ($limit === 0 || ($file = $this->open('rb', LOCK_SH)) === null) {
			return array();
		}

		try {
			$stat = @fstat($file);
			if ($stat === false) {
				throw new RuntimeException('Unable to determine audit log size');
			}
			$offset = $stat['size'];
			if ($offset === 0) {
				return array();
			}

			$entries = array();
			$fragments = array();
			$last_chunk = true;
			while ($offset > 0) {
				$length = min($offset, self::READ_SIZE);
				$offset -= $length;
				if (@fseek($file, $offset) !== 0 || ($chunk = @fread($file, $length)) === false || strlen($chunk) !== $length) {
					throw new RuntimeException('Unable to read audit log');
				}
				if ($last_chunk) {
					if (!str_ends_with($chunk, "\n")) {
						throw new UnexpectedValueException('Unterminated audit log record');
					}
					$chunk = substr($chunk, 0, -1);
					$last_chunk = false;
				}

				$parts = explode("\n", $chunk);
				for ($i = count($parts) - 1; $i > 0; --$i) {
					$fragments[] = $parts[$i];
					$entry = persistent_login_audit_log_entry::fromJson(implode(array_reverse($fragments)));
					if ($username === null || $entry->username === $username) {
						$entries[] = $entry;
						if (count($entries) === $limit) {
							return $entries;
						}
					}
					$fragments = array();
				}
				$fragments[] = $parts[0];
			}
			$entry = persistent_login_audit_log_entry::fromJson(implode(array_reverse($fragments)));
			if ($username === null || $entry->username === $username) {
				$entries[] = $entry;
			}
			return $entries;
		}
		finally {
			fclose($file);
		}
	}

	/** @return resource|null */
	private function open(string $mode, int $lock)
	{
		clearstatcache(true, $this->filename);
		if ($mode === 'rb' && $this->is_missing()) {
			return null;
		}
		if (@file_exists($this->filename) && !@is_file($this->filename)) {
			throw new RuntimeException('Audit log is not a regular file');
		}
		$file = @fopen($this->filename, $mode);
		if ($file === false) {
			throw new RuntimeException('Unable to open audit log');
		}
		if (!@flock($file, $lock)) {
			fclose($file);
			throw new RuntimeException('Unable to lock audit log');
		}
		return $file;
	}

	private function is_missing(): bool
	{
		$path = $this->filename;
		while (@lstat($path) === false) {
			$parent = dirname($path);
			if ($parent === $path) {
				return false;
			}
			if (@is_dir($parent)) {
				return @is_executable($parent);
			}
			$path = $parent;
		}
		return false;
	}
}
