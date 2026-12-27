<?php
$host = $_GET['host'] ?? '';
if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/', $host)) { http_response_code(400); exit; }
$process = proc_open(['ping', '-c', '1', '--', $host], [1 => ['pipe', 'w']], $pipes);
echo stream_get_contents($pipes[1]);
?>
