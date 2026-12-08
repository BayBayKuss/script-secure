<?php
$name = $_GET['name'] ?? '';
readfile('/srv/reports/' . $name); // VULN:CWE-22
