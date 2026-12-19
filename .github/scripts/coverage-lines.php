<?php

$report = simplexml_load_file($argv[1], SimpleXMLElement::class, LIBXML_NONET);
$metrics = $report === false ? null : $report->project->metrics;
$covered = filter_var((string) ($metrics['coveredstatements'] ?? ''), FILTER_VALIDATE_INT,
	array('options' => array('min_range' => 0)));
$total = filter_var((string) ($metrics['statements'] ?? ''), FILTER_VALIDATE_INT,
	array('options' => array('min_range' => 1)));

if ($covered === false || $total === false || $covered > $total) {
	fwrite(STDERR, "Clover report is missing valid line coverage counts.\n");
	exit(1);
}

printf("covered=%d\ntotal=%d\n", $covered, $total);
