<?php
$comment = $_GET['comment'] ?? '';
echo '<blockquote>' . htmlspecialchars($comment, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</blockquote>';
?>
