<?php
$root = realpath('/srv/reports');
$target = realpath($root . DIRECTORY_SEPARATOR . basename($_GET['name'] ?? ''));
if ($target === false || !str_starts_with($target, $root . DIRECTORY_SEPARATOR)) { http_response_code(404); exit; }
readfile($target);
