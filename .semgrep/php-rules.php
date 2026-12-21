<?php
// Test cases for .semgrep/php-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.

// ---- php-sql-built-with-string-operations
function sqli($pdo, $mysqli, $conn, $id, $name) {
    // ruleid: php-sql-built-with-string-operations
    $pdo->query("SELECT * FROM users WHERE id = " . $id);
    // ruleid: php-sql-built-with-string-operations
    $mysqli->query("DELETE FROM orders WHERE name = '$name'");
    // ruleid: php-sql-built-with-string-operations
    mysqli_query($conn, "UPDATE users SET name = '" . $name . "' WHERE id = 1");
    // ruleid: php-sql-built-with-string-operations
    $pdo->prepare(sprintf("SELECT * FROM t WHERE a = '%s'", $name));
    // ok: php-sql-built-with-string-operations
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    // ok: php-sql-built-with-string-operations
    $pdo->query("SELECT COUNT(*) FROM users");
    // ok: php-sql-built-with-string-operations
    $pdo->query("SELECT * FROM " . "users");
}

// ---- php-xss-request-data-echoed
function xss() {
    // ruleid: php-xss-request-data-echoed
    echo "Hello " . $_GET["name"];
    $q = $_REQUEST["q"];
    // ruleid: php-xss-request-data-echoed
    printf("<p>%s</p>", $q);
    // ok: php-xss-request-data-echoed
    echo "Hello " . htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");
    // ok: php-xss-request-data-echoed
    echo intval($_GET["page"]);
}

// ---- php-include-from-request-data
function inclusion() {
    // ruleid: php-include-from-request-data
    include $_GET["page"] . ".php";
    $tpl = $_POST["tpl"];
    // ruleid: php-include-from-request-data
    require_once "templates/" . $tpl;
    // ok: php-include-from-request-data
    include "templates/" . basename($_GET["page"]) . ".php";
    // ok: php-include-from-request-data
    require_once __DIR__ . "/config.php";
}

// ---- php-command-from-request-data
function commands() {
    $host = $_GET["host"];
    // ruleid: php-command-from-request-data
    system("ping -c 1 " . $host);
    // ruleid: php-command-from-request-data
    shell_exec("convert " . $_POST["file"] . " out.png");
    // ok: php-command-from-request-data
    system("ping -c 1 " . escapeshellarg($host));
    // ok: php-command-from-request-data
    exec("uptime");
}

// ---- php-unserialize-request-data
function objects() {
    // ruleid: php-unserialize-request-data
    $cart = unserialize($_COOKIE["cart"]);
    // ruleid: php-unserialize-request-data
    $data = unserialize(file_get_contents("php://input"));
    // ok: php-unserialize-request-data
    $safe = unserialize($_COOKIE["cart"], ["allowed_classes" => false]);
    // ok: php-unserialize-request-data
    $json = json_decode($_COOKIE["cart"], true);
}

// ---- php-weak-session-cookie
// ruleid: php-weak-session-cookie
ini_set("session.cookie_httponly", 0);
// ruleid: php-weak-session-cookie
session_set_cookie_params(["lifetime" => 0, "secure" => false, "httponly" => true]);
// ruleid: php-weak-session-cookie
setcookie("remember", $token);
// ok: php-weak-session-cookie
ini_set("session.cookie_secure", 1);
// ok: php-weak-session-cookie
setcookie("remember", $token, ["expires" => 0, "secure" => true, "httponly" => true, "samesite" => "Lax"]);

// ---- php-state-change-without-csrf-check
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $id = (int) $_POST["id"];
    // ruleid: php-state-change-without-csrf-check
    $pdo->exec("DELETE FROM posts WHERE id = 42");
}
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    if (!hash_equals($_SESSION["csrf"], $_POST["csrf"] ?? "")) {
        exit;
    }
    // ok: php-state-change-without-csrf-check
    $pdo->exec("DELETE FROM posts WHERE id = 42");
}
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    verify_csrf_token();
    // ok: php-state-change-without-csrf-check
    $pdo->exec("UPDATE posts SET hidden = 1");
}

// ---- php-hardcoded-credentials
// ruleid: php-hardcoded-credentials
$db_password = "s3cret-lab-value";
// ruleid: php-hardcoded-credentials
define("DB_PASSWORD", "s3cret-lab-value");
// ruleid: php-hardcoded-credentials
$pdo = new PDO("mysql:host=localhost;dbname=shop", "shop", "s3cret-lab-value");
// ok: php-hardcoded-credentials
$db_password = getenv("DB_PASSWORD");
// ok: php-hardcoded-credentials
$pdo = new PDO($dsn, $user, getenv("DB_PASSWORD"));
// ok: php-hardcoded-credentials
$password = "";

// ---- php-laravel-raw-sql-with-request-data
function laravel($request, $query) {
    $sort = $request->input('sort');
    // ruleid: php-laravel-raw-sql-with-request-data
    $query->orderByRaw($sort);
    // ruleid: php-laravel-raw-sql-with-request-data
    DB::select("SELECT * FROM users WHERE name = '" . $request->get('name') . "'");
    // ok: php-laravel-raw-sql-with-request-data
    DB::select("SELECT * FROM users WHERE name = ?", [$request->get('name')]);
    // ok: php-laravel-raw-sql-with-request-data
    $query->orderByRaw('created_at desc');
}

// ---- php-symfony-process-from-shell-string
function symfony($file) {
    // ruleid: php-symfony-process-from-shell-string
    Process::fromShellCommandline('convert ' . $file . ' out.png')->run();
    // ok: php-symfony-process-from-shell-string
    Process::fromShellCommandline('ls -la')->run();
    // ok: php-symfony-process-from-shell-string
    (new Process(['convert', $file, 'out.png']))->run();
}

// ---- php-wordpress-query-without-prepare
function wordpress($id, $name) {
    global $wpdb;
    // ruleid: php-wordpress-query-without-prepare
    $wpdb->get_results("SELECT * FROM {$wpdb->prefix}orders WHERE id = " . $id);
    // ruleid: php-wordpress-query-without-prepare
    $wpdb->query("DELETE FROM wp_posts WHERE post_title = '$name'");
    // ok: php-wordpress-query-without-prepare
    $wpdb->get_results($wpdb->prepare("SELECT * FROM wp_orders WHERE id = %d", $id));
}

// ---- php-wordpress-handler-without-nonce
function shop_save_settings() {
    // ruleid: php-wordpress-handler-without-nonce
    update_option('shop_banner', sanitize_text_field($_POST['banner']));
    wp_die();
}
function shop_save_settings_safe() {
    check_ajax_referer('shop_settings');
    if (!current_user_can('manage_options')) { wp_die(); }
    // ok: php-wordpress-handler-without-nonce
    update_option('shop_banner', sanitize_text_field($_POST['banner']));
}
function shop_read_settings() {
    // ok: php-wordpress-handler-without-nonce
    return get_option('shop_banner');
}
