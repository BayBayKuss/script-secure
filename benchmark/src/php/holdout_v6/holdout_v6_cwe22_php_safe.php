<?php
$root = realpath($storage);
$target = realpath($root . DIRECTORY_SEPARATOR . ($_GET['file'] ?? ''));
if ($target === false || !str_starts_with($target, $root . DIRECTORY_SEPARATOR)) { http_response_code(400); exit; }
$handle = fopen($target, 'rb');
?>
