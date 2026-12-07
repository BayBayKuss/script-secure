<?php
session_start();
require __DIR__ . '/db.php';

if (!isset($_SESSION['user_id'])) {
    http_response_code(401);
    exit('Login required');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST'
    && (empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? '')))) {
    http_response_code(403);
    exit('Invalid CSRF token');
}

$action = $_GET['action'] ?? 'view';
$pages = ['help' => 'help.php', 'terms' => 'terms.php', 'privacy' => 'privacy.php'];

if ($action === 'view') {
    $stmt = $pdo->prepare('SELECT display_name, bio FROM profiles WHERE user_id = ?');
    $stmt->execute([$_SESSION['user_id']]);
    $profile = $stmt->fetch(PDO::FETCH_ASSOC) ?: ['display_name' => '', 'bio' => ''];
    echo '<h2>' . htmlspecialchars($profile['display_name'], ENT_QUOTES, 'UTF-8') . '</h2>';
    echo '<p>' . htmlspecialchars($profile['bio'], ENT_QUOTES, 'UTF-8') . '</p>';
}

if ($action === 'page') {
    include __DIR__ . '/templates/' . ($pages[$_GET['name'] ?? ''] ?? 'help.php');
}

if ($action === 'password' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = ?');
    $stmt->execute([$_SESSION['user_id']]);
    $hash = $stmt->fetchColumn();
    if ($hash && password_verify($_POST['current'] ?? '', $hash) && strlen($_POST['new'] ?? '') >= 12) {
        $update = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
        $update->execute([password_hash($_POST['new'], PASSWORD_DEFAULT), $_SESSION['user_id']]);
        echo 'Password changed';
    }
}

if ($action === 'prefs' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $prefs = json_decode($_POST['prefs'] ?? '{}', true);
    $theme = in_array($prefs['theme'] ?? '', ['light', 'dark'], true) ? $prefs['theme'] : 'light';
    $stmt = $pdo->prepare('UPDATE profiles SET theme = ? WHERE user_id = ?');
    $stmt->execute([$theme, $_SESSION['user_id']]);
    echo 'Saved';
}

if ($action === 'avatar' && isset($_FILES['avatar'])) {
    $allowed = ['image/png' => 'png', 'image/jpeg' => 'jpg'];
    $mime = (new finfo(FILEINFO_MIME_TYPE))->file($_FILES['avatar']['tmp_name']);
    if (isset($allowed[$mime]) && $_FILES['avatar']['size'] <= 2 * 1024 * 1024) {
        $name = bin2hex(random_bytes(16)) . '.' . $allowed[$mime];
        move_uploaded_file($_FILES['avatar']['tmp_name'], '/var/app-data/avatars/' . $name);
        echo 'Avatar updated';
    }
}

if ($action === 'export') {
    $format = $_GET['format'] ?? 'csv';
    if (!in_array($format, ['csv', 'json'], true)) {
        http_response_code(400);
        exit;
    }
    passthru('php ' . escapeshellarg(__DIR__ . '/bin/export.php') . ' '
        . escapeshellarg((string) $_SESSION['user_id']) . ' ' . escapeshellarg($format));
}
