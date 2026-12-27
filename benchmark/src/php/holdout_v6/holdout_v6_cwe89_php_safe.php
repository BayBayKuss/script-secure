<?php
$email = $_GET['email'] ?? '';
$stmt = $mysqli->prepare('SELECT id FROM users WHERE email = ?');
$stmt->bind_param('s', $email); $stmt->execute();
?>
