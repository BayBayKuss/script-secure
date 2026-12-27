<?php
$host = $_GET['host'] ?? '';
$output = shell_exec('ping -c 1 ' . $host); // VULN:CWE-78
echo $output;
?>
