<?php
$host = $_GET['host'] ?? '';
$output = shell_exec('ping -c 1 ' . $host);
echo $output; // VULN:CWE-78
