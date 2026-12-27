<?php
$email = $_GET['email'] ?? '';
$result = $mysqli->query("SELECT id FROM users WHERE email='" . $email . "'"); // VULN:CWE-89
?>
