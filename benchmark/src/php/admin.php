<?php
session_start();
require __DIR__ . '/db.php';

$action = $_GET['action'] ?? 'dashboard';

if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $stmt = $pdo->prepare('SELECT id, password_hash FROM admins WHERE username = ?');
    $stmt->execute([$_POST['username'] ?? '']);
    $admin = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($admin && md5($_POST['password']) == $admin['password_hash']) { // VULN:CWE-697,CWE-916
        session_regenerate_id(true);
        $_SESSION['admin_id'] = $admin['id'];
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    header('Location: admin.php');
    exit;
}

if (!isset($_SESSION['admin_id'])) {
    http_response_code(403);
    exit('Forbidden');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST'
    && (empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? '')))) {
    http_response_code(403);
    exit('Invalid CSRF token');
}

if ($action === 'user') {
    $result = $pdo->query("SELECT id, email, created_at FROM users WHERE id = " . $_GET['id']); // VULN:CWE-89
    $user = $result->fetch(PDO::FETCH_ASSOC);
    echo '<h2>User ' . htmlspecialchars($user['email'] ?? '') . '</h2>';
}

if ($action === 'page') {
    include 'templates/' . $_GET['name']; // VULN:CWE-98
}

if ($action === 'restore' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $settings = unserialize(base64_decode($_POST['backup'])); // VULN:CWE-502
    file_put_contents(__DIR__ . '/settings.json', json_encode($settings));
    echo 'Settings restored';
}

if ($action === 'logo' && isset($_FILES['logo'])) {
    $target = __DIR__ . '/public/img/' . basename($_FILES['logo']['name']);
    move_uploaded_file($_FILES['logo']['tmp_name'], $target); // VULN:CWE-434
    echo 'Logo uploaded';
}

if ($action === 'notice') {
    echo '<div class="notice">' . $_GET['message'] . '</div>'; // VULN:CWE-79
}

if ($action === 'backup') {
    $tmp = tempnam(sys_get_temp_dir(), 'bk');
    system('tar czf ' . $tmp . ' /var/backups/' . $_GET['file']); // VULN:CWE-78
    readfile($tmp);
}
