<?php
$target = $storage . DIRECTORY_SEPARATOR . ($_GET['file'] ?? '');
$handle = fopen($target, 'rb'); // VULN:CWE-22
?>
