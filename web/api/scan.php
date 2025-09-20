<?php
/**
 * Web API Endpoint for Security Scanner
 * Handles AJAX requests from the web interface
 */

// CORS headers
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
header('Content-Type: application/json; charset=utf-8');

// Handle preflight requests
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

// Only allow POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

// Include the scanner classes
require_once __DIR__ . '/../../vendor/autoload.php';

use MiniWebSecScanner\Analyzer;
use MiniWebSecScanner\Reporter;

class WebScannerAPI
{
    private array $allowedDomains = [];
    private int $maxTimeout = 30;
    private int $maxPayloads = 50;

    public function __construct()
    {
        // Security configuration
        $this->loadSecurityConfig();
    }

    private function loadSecurityConfig(): void
    {
        // Load allowed domains from config file if exists
        $configFile = __DIR__ . '/../../config/security.json';
        if (file_exists($configFile)) {
            $config = json_decode(file_get_contents($configFile), true);
            $this->allowedDomains = $config['allowed_domains'] ?? [];
            $this->maxTimeout = $config['max_timeout'] ?? 30;
            $this->maxPayloads = $config['max_payloads'] ?? 50;
        }
    }

    public function handleRequest(): void
    {
        try {
            // Get and validate input
            $input = $this->getInput();
            $this->validateInput($input);

            // Security checks
            $this->performSecurityChecks($input);

            // Perform scan
            $results = $this->performScan($input);

            // Return results
            $this->sendResponse($results);

        } catch (Exception $e) {
            $this->sendError($e->getMessage());
        }
    }

    private function getInput(): array
    {
        $input = json_decode(file_get_contents('php://input'), true);
        
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new Exception('Geçersiz JSON formatı');
        }

        return $input;
    }

    private function validateInput(array $input): void
    {
        // Required fields
        if (empty($input['target'])) {
            throw new Exception('Hedef URL gereklidir');
        }

        if (empty($input['checks']) || !is_array($input['checks'])) {
            throw new Exception('En az bir güvenlik testi seçmelisiniz');
        }

        // Validate URL
        if (!filter_var($input['target'], FILTER_VALIDATE_URL)) {
            throw new Exception('Geçersiz URL formatı');
        }

        // Validate checks
        $allowedChecks = ['xss', 'sqli'];
        foreach ($input['checks'] as $check) {
            if (!in_array($check, $allowedChecks)) {
                throw new Exception('Geçersiz güvenlik testi: ' . $check);
            }
        }

        // Validate timeout
        if (isset($input['timeout'])) {
            $timeout = (int)$input['timeout'];
            if ($timeout < 1 || $timeout > $this->maxTimeout) {
                throw new Exception("Zaman aşımı 1-{$this->maxTimeout} saniye arasında olmalıdır");
            }
        }

        // Validate custom payloads
        if (!empty($input['payloads'])) {
            $payloads = explode(',', $input['payloads']);
            if (count($payloads) > $this->maxPayloads) {
                throw new Exception("Maksimum {$this->maxPayloads} özel payload kullanabilirsiniz");
            }
        }
    }

    private function performSecurityChecks(array $input): void
    {
        $target = $input['target'];
        $parsedUrl = parse_url($target);

        // Check if domain is allowed (if restrictions are configured)
        if (!empty($this->allowedDomains)) {
            $domain = $parsedUrl['host'] ?? '';
            $allowed = false;
            
            foreach ($this->allowedDomains as $allowedDomain) {
                if ($domain === $allowedDomain || str_ends_with($domain, '.' . $allowedDomain)) {
                    $allowed = true;
                    break;
                }
            }
            
            if (!$allowed) {
                throw new Exception('Bu domain için tarama izni yok: ' . $domain);
            }
        }
        // If allowedDomains is empty, allow all domains

        // Private IP check disabled for flexibility
        // Uncomment the following lines if you want to restrict private IPs:
        /*
        $host = $parsedUrl['host'] ?? '';
        if ($this->isPrivateIP($host)) {
            if (!in_array($host, ['localhost', '127.0.0.1', '::1'])) {
                throw new Exception('Özel IP adreslerine tarama yapılamaz');
            }
        }
        */

        // Rate limiting (simple implementation)
        $this->checkRateLimit($target);
    }

    private function isPrivateIP(string $host): bool
    {
        // Check for private IP ranges
        $privateRanges = [
            '10.0.0.0/8',
            '172.16.0.0/12',
            '192.168.0.0/16',
            '127.0.0.0/8'
        ];

        $ip = gethostbyname($host);
        if ($ip === $host) {
            return false; // Not an IP
        }

        foreach ($privateRanges as $range) {
            if ($this->ipInRange($ip, $range)) {
                return true;
            }
        }

        return false;
    }

    private function ipInRange(string $ip, string $range): bool
    {
        list($subnet, $bits) = explode('/', $range);
        $ip = ip2long($ip);
        $subnet = ip2long($subnet);
        $mask = -1 << (32 - $bits);
        $subnet &= $mask;
        return ($ip & $mask) === $subnet;
    }

    private function checkRateLimit(string $target): void
    {
        $rateLimitFile = __DIR__ . '/../../tmp/rate_limit.json';
        $now = time();
        $window = 300; // 5 minutes
        $maxRequests = 10; // Max 10 requests per 5 minutes per target

        // Load existing rate limit data
        $rateData = [];
        if (file_exists($rateLimitFile)) {
            $rateData = json_decode(file_get_contents($rateLimitFile), true) ?: [];
        }

        // Clean old entries
        foreach ($rateData as $url => $timestamps) {
            $rateData[$url] = array_filter($timestamps, function($timestamp) use ($now, $window) {
                return ($now - $timestamp) < $window;
            });
            
            if (empty($rateData[$url])) {
                unset($rateData[$url]);
            }
        }

        // Check current target
        if (!isset($rateData[$target])) {
            $rateData[$target] = [];
        }

        if (count($rateData[$target]) >= $maxRequests) {
            throw new Exception('Bu hedef için çok fazla istek gönderildi. Lütfen 5 dakika bekleyin.');
        }

        // Add current request
        $rateData[$target][] = $now;

        // Save rate limit data
        if (!is_dir(dirname($rateLimitFile))) {
            mkdir(dirname($rateLimitFile), 0755, true);
        }
        file_put_contents($rateLimitFile, json_encode($rateData));
    }

    private function performScan(array $input): array
    {
        $analyzer = new Analyzer();
        $results = $analyzer->scan(
            $input['target'],
            $input['checks'],
            $input['payloads'] ?? null,
            (int)($input['timeout'] ?? 10)
        );

        $reporter = new Reporter();
        return [
            'target' => $input['target'],
            'scanned_at' => date('c'),
            'results' => $results,
            'scan_duration' => $this->getScanDuration(),
            'total_tests' => count($results)
        ];
    }

    private function getScanDuration(): float
    {
        // This would be implemented to track actual scan duration
        return 0.0;
    }

    private function sendResponse(array $data): void
    {
        http_response_code(200);
        echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    }

    private function sendError(string $message): void
    {
        http_response_code(400);
        echo json_encode([
            'error' => $message,
            'timestamp' => date('c')
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    }
}

// Handle the request
try {
    $api = new WebScannerAPI();
    $api->handleRequest();
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode([
        'error' => 'Sunucu hatası: ' . $e->getMessage(),
        'timestamp' => date('c')
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
}
