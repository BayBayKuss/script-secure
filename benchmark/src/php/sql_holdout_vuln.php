<?php
$email = $_GET['email'] ?? '';
$sql = "SELECT id, email FROM users WHERE email = '$email'";
$result = $pdo->query($sql); // VULN:CWE-89
