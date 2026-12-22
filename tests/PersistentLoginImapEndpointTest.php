<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/bootstrap.php';

class PersistentLoginImapEndpointTest extends TestCase
{
	public function testNormalizeAppliesDefaultPortsAndLowercase(): void
	{
		$this->assertSame(array('host' => 'imap.example.org', 'ssl' => 'ssl', 'port' => 993),
			persistent_login_imap_endpoint::normalize('ssl://IMAP.Example.org'));
		$this->assertSame(array('host' => 'imap.example.org', 'ssl' => false, 'port' => 143),
			persistent_login_imap_endpoint::normalize('imap.example.org'));
		$this->assertSame(array('host' => 'imap.example.org', 'ssl' => 'tls', 'port' => 1143),
			persistent_login_imap_endpoint::normalize('tls://imap.example.org:1143'));
	}

	#[DataProvider('malformedEndpoints')]
	public function testNormalizeRejectsMalformedEndpoints(string $endpoint): void
	{
		$this->assertNull(persistent_login_imap_endpoint::normalize($endpoint));
	}

	public static function malformedEndpoints(): array
	{
		return array(
			'empty' => array(''),
			'newline' => array("imap.example.org\n"),
			'non IMAP scheme' => array('https://imap.example.org'),
			'scheme without host' => array('ssl://'),
		);
	}

	#[DataProvider('allowedHosts')]
	public function testIsAllowed(string $endpoint, mixed $configured, bool $expected): void
	{
		$this->assertSame($expected, persistent_login_imap_endpoint::is_allowed($endpoint, $configured));
	}

	public static function allowedHosts(): array
	{
		return array(
			'free host mode' => array('ssl://any.example.org:993', '', true),
			'null config' => array('ssl://any.example.org:993', null, true),
			'string match' => array('ssl://imap.example.org:993', 'ssl://imap.example.org', true),
			'port differs' => array('ssl://imap.example.org:994', 'ssl://imap.example.org', false),
			'list match' => array('imap.example.org', array('other.example.org', 'imap.example.org'), true),
			'map key match' => array('ssl://imap.example.org:993', array('ssl://imap.example.org' => 'Example'), true),
			'not configured' => array('ssl://evil.example.org:993', array('ssl://imap.example.org'), false),
			'malformed endpoint' => array('https://imap.example.org', '', false),
		);
	}

	public function testActiveLoginMismatch(): void
	{
		$session = array('username' => 'alice', 'storage_host' => 'IMAP.example.org', 'storage_ssl' => 'ssl', 'storage_port' => 993);
		$this->assertNull(persistent_login_imap_endpoint::active_login_mismatch('alice', 'ssl://imap.example.org', $session));
		$this->assertSame('active login does not match',
			persistent_login_imap_endpoint::active_login_mismatch('bob', 'ssl://imap.example.org', $session));
		$this->assertSame('active login does not match',
			persistent_login_imap_endpoint::active_login_mismatch('alice', 'ssl://imap.example.org:994', $session));
		$this->assertSame('active login does not match',
			persistent_login_imap_endpoint::active_login_mismatch('alice', 'ssl://imap.example.org', array()));
		$this->assertSame('invalid IMAP host',
			persistent_login_imap_endpoint::active_login_mismatch('alice', '', $session));
	}
}
