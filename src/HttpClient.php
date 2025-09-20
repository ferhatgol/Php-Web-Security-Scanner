<?php
/**
 * HTTP Client sınıfı
 * Web istekleri için basit HTTP client
 */

namespace MiniWebSecScanner;

class HttpClient
{
    private int $timeout;
    private array $headers;

    public function __construct(int $timeout = 10)
    {
        $this->timeout = $timeout;
        $this->headers = [
            'User-Agent: MiniWebSecScanner/1.0',
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.5',
            'Accept-Encoding: gzip, deflate',
            'Connection: keep-alive'
        ];
    }

    /**
     * GET isteği gönder
     */
    public function get(string $url): array
    {
        return $this->makeRequest('GET', $url);
    }

    /**
     * POST isteği gönder
     */
    public function post(string $url, array $data = []): array
    {
        return $this->makeRequest('POST', $url, $data);
    }

    /**
     * HTTP isteği yap
     */
    private function makeRequest(string $method, string $url, array $data = []): array
    {
        $ch = curl_init();
        
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => false,
            CURLOPT_HTTPHEADER => $this->headers,
            CURLOPT_HEADER => true,
            CURLOPT_USERAGENT => 'MiniWebSecScanner/1.0'
        ]);

        if ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POST, true);
            if (!empty($data)) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
            }
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);
        
        curl_close($ch);

        if ($response === false) {
            throw new \Exception("HTTP isteği başarısız: " . $error);
        }

        // Header ve body'yi ayır
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $headers = substr($response, 0, $headerSize);
        $body = substr($response, $headerSize);

        return [
            'status_code' => $httpCode,
            'headers' => $headers,
            'body' => $body,
            'url' => $url
        ];
    }

    /**
     * URL'den parametreleri çıkar
     */
    public function extractParameters(string $url): array
    {
        $parsed = parse_url($url);
        $params = [];
        
        if (isset($parsed['query'])) {
            parse_str($parsed['query'], $params);
        }
        
        return $params;
    }

    /**
     * URL'de parametre değerini değiştir
     */
    public function replaceParameter(string $url, string $param, string $value): string
    {
        $parsed = parse_url($url);
        $params = $this->extractParameters($url);
        
        $params[$param] = $value;
        
        $query = http_build_query($params);
        $newUrl = $parsed['scheme'] . '://' . $parsed['host'];
        
        if (isset($parsed['port'])) {
            $newUrl .= ':' . $parsed['port'];
        }
        
        if (isset($parsed['path'])) {
            $newUrl .= $parsed['path'];
        }
        
        if (!empty($query)) {
            $newUrl .= '?' . $query;
        }
        
        if (isset($parsed['fragment'])) {
            $newUrl .= '#' . $parsed['fragment'];
        }
        
        return $newUrl;
    }
}
