<?php
$host = $_GET['host'] ?? '';
if (!filter_var($host, FILTER_VALIDATE_IP)) { http_response_code(400); exit; }
$proc = proc_open(['ping', '-c', '1', $host], [1 => ['pipe', 'w']], $pipes);
echo stream_get_contents($pipes[1]);
