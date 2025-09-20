<?php
/**
 * Mini Web Uygulaması Güvenlik Scanner
 * CLI giriş noktası
 */

require_once __DIR__ . '/vendor/autoload.php';

use MiniWebSecScanner\Analyzer;
use MiniWebSecScanner\Reporter;

class ScannerCLI
{
    private array $options = [];
    private array $defaults = [
        'timeout' => 10,
        'output' => 'json',
        'checks' => 'xss,sqli'
    ];

    public function __construct()
    {
        $this->parseArguments();
    }

    private function parseArguments(): void
    {
        $shortopts = "t:c:p:o:h";
        $longopts = [
            "target:",
            "checks:",
            "payloads:",
            "timeout:",
            "output:",
            "help"
        ];

        $options = getopt($shortopts, $longopts);

        if (isset($options['h']) || isset($options['help'])) {
            $this->showHelp();
            exit(0);
        }

        $this->options = array_merge($this->defaults, $options);

        // Gerekli parametreleri kontrol et
        if (empty($this->options['target'])) {
            fwrite(STDERR, "Hata: --target parametresi gereklidir.\n");
            $this->showHelp();
            exit(2);
        }
    }

    private function showHelp(): void
    {
        echo "Mini Web Uygulaması Güvenlik Scanner\n";
        echo "Kullanım: php scanner.php --target=<url> [seçenekler]\n\n";
        echo "Seçenekler:\n";
        echo "  --target=<url>     Hedef URL (zorunlu)\n";
        echo "  --checks=<list>    Kontrol edilecek zafiyet türleri (varsayılan: xss,sqli)\n";
        echo "  --payloads=<list>  Özel payload listesi (virgülle ayrılmış)\n";
        echo "  --timeout=<saniye> İstek zaman aşımı (varsayılan: 10)\n";
        echo "  --output=<format>  Çıktı formatı: json (varsayılan)\n";
        echo "  --help, -h         Bu yardım mesajını göster\n\n";
        echo "Örnek:\n";
        echo "  php scanner.php --target='http://localhost:8000/echo.php?name=test' --checks=xss\n";
        echo "  php scanner.php --target='http://localhost:8001/user.php?id=1' --checks=sqli --payloads=\"' OR '1'='1\"\n\n";
        echo "UYARI: Bu araç yalnızca izin verilen test hedeflerinde kullanılmalıdır!\n";
    }

    public function run(): void
    {
        try {
            $analyzer = new Analyzer();
            $results = $analyzer->scan(
                $this->options['target'],
                explode(',', $this->options['checks']),
                $this->options['payloads'] ?? null,
                (int)$this->options['timeout']
            );

            $reporter = new Reporter();
            $output = $reporter->generateReport($this->options['target'], $results, $this->options['output']);

            echo $output . "\n";
            exit(0);

        } catch (Exception $e) {
            fwrite(STDERR, "Hata: " . $e->getMessage() . "\n");
            exit(2);
        }
    }
}

// CLI çalıştırma
if (php_sapi_name() === 'cli') {
    $scanner = new ScannerCLI();
    $scanner->run();
}
