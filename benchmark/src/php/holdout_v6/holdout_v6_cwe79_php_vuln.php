<?php
$comment = $_GET['comment'] ?? '';
echo '<blockquote>' . $comment . '</blockquote>'; // VULN:CWE-79
?>
