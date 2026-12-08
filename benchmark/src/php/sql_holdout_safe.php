<?php
$email = $_GET['email'] ?? '';
$stmt = $pdo->prepare('SELECT id, email FROM users WHERE email = ?');
$stmt->execute([$email]);
$result = $stmt->fetchAll();
