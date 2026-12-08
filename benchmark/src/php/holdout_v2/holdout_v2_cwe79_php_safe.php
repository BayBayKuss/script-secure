<?php
$name = $_GET['name'] ?? 'guest';
echo '<h1>Welcome ' . htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</h1>';
