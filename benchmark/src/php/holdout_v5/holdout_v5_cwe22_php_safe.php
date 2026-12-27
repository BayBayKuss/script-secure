<?php
$root = realpath(__DIR__ . '/storage');
$path = realpath($root . DIRECTORY_SEPARATOR . ($_GET['name'] ?? ''));
if ($path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) { http_response_code(400); exit; }
readfile($path);
?>
