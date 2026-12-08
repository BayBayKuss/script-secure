<?php
$name = $_GET['name'] ?? 'guest';
echo '<h1>Welcome ' . $name . '</h1>'; // VULN:CWE-79
