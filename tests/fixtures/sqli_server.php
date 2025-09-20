<?php
/**
 * SQLi test sunucusu
 * Basit SQLi testleri için PDO kullanır
 */

// CORS headers
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

// OPTIONS request için
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// Content-Type
header('Content-Type: text/html; charset=UTF-8');

// Database setup
try {
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    
    // Test tablosu oluştur
    $pdo->exec("CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT,
        email TEXT,
        password TEXT
    )");
    
    // Test verileri ekle
    $stmt = $pdo->prepare("INSERT OR IGNORE INTO users (id, username, email, password) VALUES (?, ?, ?, ?)");
    $stmt->execute([1, 'admin', 'admin@test.com', 'password123']);
    $stmt->execute([2, 'user1', 'user1@test.com', 'userpass']);
    $stmt->execute([3, 'testuser', 'test@example.com', 'testpass']);
    
} catch (PDOException $e) {
    die("Database error: " . $e->getMessage());
}

// Router
$requestUri = $_SERVER['REQUEST_URI'];
$path = parse_url($requestUri, PHP_URL_PATH);

switch ($path) {
    case '/user.php':
        handleUserQuery($pdo);
        break;
    case '/login.php':
        handleLogin($pdo);
        break;
    case '/search.php':
        handleSearch($pdo);
        break;
    default:
        handleDefault();
        break;
}

function handleUserQuery(PDO $pdo): void
{
    $id = $_GET['id'] ?? '';
    
    if (empty($id)) {
        echo json_encode(['error' => 'ID parameter required']);
        return;
    }
    
    try {
        // Vulnerable query - SQLi test için
        $query = "SELECT * FROM users WHERE id = " . $id;
        $stmt = $pdo->query($query);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user) {
            echo json_encode($user);
        } else {
            echo json_encode(['error' => 'User not found']);
        }
        
    } catch (PDOException $e) {
        // SQL hatalarını göster (test için)
        echo json_encode(['error' => $e->getMessage()]);
    }
}

function handleLogin(PDO $pdo): void
{
    $username = $_GET['username'] ?? '';
    $password = $_GET['password'] ?? '';
    
    if (empty($username) || empty($password)) {
        echo json_encode(['error' => 'Username and password required']);
        return;
    }
    
    try {
        // Vulnerable query
        $query = "SELECT * FROM users WHERE username = '" . $username . "' AND password = '" . $password . "'";
        $stmt = $pdo->query($query);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user) {
            echo json_encode(['success' => true, 'user' => $user]);
        } else {
            echo json_encode(['success' => false, 'message' => 'Invalid credentials']);
        }
        
    } catch (PDOException $e) {
        echo json_encode(['error' => $e->getMessage()]);
    }
}

function handleSearch(PDO $pdo): void
{
    $search = $_GET['search'] ?? '';
    
    if (empty($search)) {
        echo json_encode(['error' => 'Search parameter required']);
        return;
    }
    
    try {
        // Vulnerable query
        $query = "SELECT * FROM users WHERE username LIKE '%" . $search . "%' OR email LIKE '%" . $search . "%'";
        $stmt = $pdo->query($query);
        $users = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode(['users' => $users]);
        
    } catch (PDOException $e) {
        echo json_encode(['error' => $e->getMessage()]);
    }
}

function handleDefault(): void
{
    echo "<!DOCTYPE html>\n";
    echo "<html>\n";
    echo "<head><title>SQLi Test Server</title></head>\n";
    echo "<body>\n";
    echo "<h1>Mini WebSec Scanner SQLi Test Server</h1>\n";
    echo "<p>Available endpoints:</p>\n";
    echo "<ul>\n";
    echo "<li><a href='/user.php?id=1'>/user.php?id=1</a></li>\n";
    echo "<li><a href='/login.php?username=admin&password=password123'>/login.php?username=admin&password=password123</a></li>\n";
    echo "<li><a href='/search.php?search=admin'>/search.php?search=admin</a></li>\n";
    echo "</ul>\n";
    echo "<p>Test SQLi payloads:</p>\n";
    echo "<ul>\n";
    echo "<li><a href='/user.php?id=1' OR '1'='1'>/user.php?id=1' OR '1'='1</a></li>\n";
    echo "<li><a href='/login.php?username=admin' OR '1'='1&password=anything'>/login.php?username=admin' OR '1'='1&password=anything</a></li>\n";
    echo "</ul>\n";
    echo "</body>\n";
    echo "</html>\n";
}
