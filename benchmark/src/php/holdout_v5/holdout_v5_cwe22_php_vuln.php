<?php
$name = $_GET['name'] ?? '';
$path = __DIR__ . '/storage/' . $name;
readfile($path); // VULN:CWE-22
?>
