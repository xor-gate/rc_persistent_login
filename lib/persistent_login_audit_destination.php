<?php

require_once __DIR__ . '/persistent_login_audit_log_entry.php';

/**
 * Common destination contract for persistent login audit event sinks.
 */
interface persistent_login_audit_destination
{
	public function destination_type(): string;

	public function log(persistent_login_audit_log_entry $entry): void;
}
