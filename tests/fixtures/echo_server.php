<?php
/**
 * XSS test sunucusu
 * Echo parametrelerini response'da döndürür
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

// Router
$requestUri = $_SERVER['REQUEST_URI'];
$path = parse_url($requestUri, PHP_URL_PATH);

switch ($path) {
    case '/echo.php':
        handleEcho();
        break;
    case '/echo_reflected.php':
        handleReflectedEcho();
        break;
    case '/echo_stored.php':
        handleStoredEcho();
        break;
    default:
        handleDefault();
        break;
}

function handleEcho(): void
{
    $name = $_GET['name'] ?? 'Guest';
    $message = $_GET['message'] ?? '';
    
    echo "<!DOCTYPE html>\n";
    echo "<html>\n";
    echo "<head><title>Echo Test</title></head>\n";
    echo "<body>\n";
    echo "<h1>Echo Test Server</h1>\n";
    echo "<p>Hello, " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "!</p>\n";
    
    if (!empty($message)) {
        echo "<p>Message: " . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . "</p>\n";
    }
    
    // Vulnerable echo (XSS test için)
    if (isset($_GET['vulnerable']) && $_GET['vulnerable'] === 'true') {
        echo "<p>Vulnerable output: " . ($_GET['vuln_param'] ?? '') . "</p>\n";
    }
    
    echo "</body>\n";
    echo "</html>\n";
}

function handleReflectedEcho(): void
{
    $search = $_GET['search'] ?? '';
    
    echo "<!DOCTYPE html>\n";
    echo "<html>\n";
    echo "<head><title>Search Results</title></head>\n";
    echo "<body>\n";
    echo "<h1>Search Results</h1>\n";
    echo "<p>You searched for: " . $search . "</p>\n"; // Vulnerable
    echo "<p>No results found.</p>\n";
    echo "</body>\n";
    echo "</html>\n";
}

function handleStoredEcho(): void
{
    // Basit session-based storage
    session_start();
    
    if (!isset($_SESSION['messages'])) {
        $_SESSION['messages'] = [];
    }
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $message = $_POST['message'] ?? '';
        if (!empty($message)) {
            $_SESSION['messages'][] = $message;
        }
    }
    
    echo "<!DOCTYPE html>\n";
    echo "<html>\n";
    echo "<head><title>Stored Messages</title></head>\n";
    echo "<body>\n";
    echo "<h1>Stored Messages</h1>\n";
    
    if (!empty($_SESSION['messages'])) {
        echo "<ul>\n";
        foreach ($_SESSION['messages'] as $message) {
            echo "<li>" . $message . "</li>\n"; // Vulnerable
        }
        echo "</ul>\n";
    } else {
        echo "<p>No messages stored.</p>\n";
    }
    
    echo "<form method='POST'>\n";
    echo "<input type='text' name='message' placeholder='Enter message'>\n";
    echo "<button type='submit'>Add Message</button>\n";
    echo "</form>\n";
    echo "</body>\n";
    echo "</html>\n";
}

function handleDefault(): void
{
    echo "<!DOCTYPE html>\n";
    echo "<html>\n";
    echo "<head><title>Test Server</title></head>\n";
    echo "<body>\n";
    echo "<h1>Mini WebSec Scanner Test Server</h1>\n";
    echo "<p>Available endpoints:</p>\n";
    echo "<ul>\n";
    echo "<li><a href='/echo.php?name=Test'>/echo.php?name=Test</a></li>\n";
    echo "<li><a href='/echo_reflected.php?search=test'>/echo_reflected.php?search=test</a></li>\n";
    echo "<li><a href='/echo_stored.php'>/echo_stored.php</a></li>\n";
    echo "</ul>\n";
    echo "</body>\n";
    echo "</html>\n";
}
