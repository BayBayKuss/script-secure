<?php
$email = $_GET['email'] ?? '';
$sql = "SELECT id,email FROM users WHERE email = '$email'";
return $pdo->query($sql)->fetchAll(); // VULN:CWE-89
