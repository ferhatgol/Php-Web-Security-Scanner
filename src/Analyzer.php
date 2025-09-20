<?php
/**
 * Güvenlik açığı analiz motoru
 * XSS ve SQLi tespiti yapar
 */

namespace MiniWebSecScanner;

class Analyzer
{
    private HttpClient $httpClient;
    private Payloads $payloads;

    public function __construct()
    {
        $this->httpClient = new HttpClient();
        $this->payloads = new Payloads();
    }

    /**
     * Ana tarama fonksiyonu
     */
    public function scan(string $target, array $checks, ?string $customPayloads = null, int $timeout = 10): array
    {
        $this->httpClient = new HttpClient($timeout);
        $results = [];

        foreach ($checks as $check) {
            $check = trim($check);
            switch (strtolower($check)) {
                case 'xss':
                    $results = array_merge($results, $this->scanXss($target, $customPayloads));
                    break;
                case 'sqli':
                    $results = array_merge($results, $this->scanSqli($target, $customPayloads));
                    break;
            }
        }

        return $results;
    }

    /**
     * XSS taraması
     */
    private function scanXss(string $target, ?string $customPayloads = null): array
    {
        $results = [];
        $payloads = $this->payloads->getPayloads('xss', $customPayloads);
        $parameters = $this->httpClient->extractParameters($target);

        foreach ($parameters as $param => $value) {
            foreach ($payloads as $payload) {
                $testUrl = $this->httpClient->replaceParameter($target, $param, $payload);
                
                try {
                    $response = $this->httpClient->get($testUrl);
                    $vulnerability = $this->detectXss($response['body'], $payload);
                    
                    if ($vulnerability['found']) {
                        $results[] = [
                            'parameter' => $param,
                            'payload' => $payload,
                            'vulnerability' => 'xss',
                            'evidence' => $vulnerability['evidence'],
                            'confidence' => $vulnerability['confidence']
                        ];
                    }
                } catch (\Exception $e) {
                    // Hata durumunda devam et
                    continue;
                }
            }
        }

        return $results;
    }

    /**
     * SQLi taraması
     */
    private function scanSqli(string $target, ?string $customPayloads = null): array
    {
        $results = [];
        $payloads = $this->payloads->getPayloads('sqli', $customPayloads);
        $parameters = $this->httpClient->extractParameters($target);

        foreach ($parameters as $param => $value) {
            foreach ($payloads as $payload) {
                $testUrl = $this->httpClient->replaceParameter($target, $param, $payload);
                
                try {
                    $response = $this->httpClient->get($testUrl);
                    $vulnerability = $this->detectSqli($response['body'], $payload);
                    
                    if ($vulnerability['found']) {
                        $results[] = [
                            'parameter' => $param,
                            'payload' => $payload,
                            'vulnerability' => 'sqli',
                            'evidence' => $vulnerability['evidence'],
                            'confidence' => $vulnerability['confidence']
                        ];
                    }
                } catch (\Exception $e) {
                    // Hata durumunda devam et
                    continue;
                }
            }
        }

        return $results;
    }

    /**
     * XSS tespiti
     */
    private function detectXss(string $response, string $payload): array
    {
        $found = false;
        $evidence = '';
        $confidence = 'low';

        // HTML entity decode
        $decodedPayload = html_entity_decode($payload, ENT_QUOTES, 'UTF-8');
        $urlDecodedPayload = urldecode($payload);

        // Payload'ın response'da bulunup bulunmadığını kontrol et
        if (strpos($response, $payload) !== false) {
            $found = true;
            $evidence = "Payload response'da bulundu: " . substr($payload, 0, 50) . "...";
            $confidence = 'high';
        } elseif (strpos($response, $decodedPayload) !== false) {
            $found = true;
            $evidence = "Decoded payload response'da bulundu: " . substr($decodedPayload, 0, 50) . "...";
            $confidence = 'high';
        } elseif (strpos($response, $urlDecodedPayload) !== false) {
            $found = true;
            $evidence = "URL decoded payload response'da bulundu: " . substr($urlDecodedPayload, 0, 50) . "...";
            $confidence = 'medium';
        }

        // Script tag kontrolü
        if (preg_match('/<script[^>]*>.*?' . preg_quote($payload, '/') . '.*?<\/script>/is', $response)) {
            $found = true;
            $evidence = "Script tag içinde payload bulundu";
            $confidence = 'high';
        }

        return [
            'found' => $found,
            'evidence' => $evidence,
            'confidence' => $confidence
        ];
    }

    /**
     * SQLi tespiti
     */
    private function detectSqli(string $response, string $payload): array
    {
        $found = false;
        $evidence = '';
        $confidence = 'low';

        // SQL hata mesajları
        $sqlErrors = [
            'mysql_fetch_array',
            'mysql_fetch_assoc',
            'mysql_fetch_row',
            'mysql_num_rows',
            'mysql_query',
            'mysql_result',
            'mysql_select_db',
            'mysql_error',
            'Warning: mysql_',
            'MySQL Error',
            'MySQL Error:',
            'mysql error',
            'ORA-01756',
            'ORA-00933',
            'ORA-00936',
            'Microsoft OLE DB Provider for ODBC Drivers',
            'Microsoft OLE DB Provider for SQL Server',
            'Unclosed quotation mark',
            'Incorrect syntax near',
            'SQLServer JDBC Driver',
            'SQLException',
            'SQLite error',
            'SQLite3::query',
            'PostgreSQL query failed',
            'Warning: pg_',
            'pg_query()',
            'pg_exec()',
            'valid MySQL result',
            'check the manual that corresponds to your MySQL server version',
            'MySqlClient.',
            'PostgreSQL query failed: ERROR:',
            'Warning: pg_query():',
            'Warning: pg_exec():',
            'valid PostgreSQL result',
            'Npgsql.',
            'Warning: ibase_',
            'Warning: odbc_',
            'Warning: oci_',
            'Warning: sqlite_',
            'SQLite3::',
            'SQLSTATE[',
            'PDOException',
            'PDO::',
            'SQLite error:',
            'SQLite3 error:',
            'SQL syntax error',
            'syntax error',
            'unexpected end of SQL command',
            'SQL command not properly ended',
            'invalid character',
            'not a valid identifier',
            'invalid number',
            'invalid relational operator',
            'invalid character in identifier',
            'invalid character in expression',
            'invalid number in expression',
            'invalid relational operator in expression',
            'invalid character in identifier',
            'invalid number in identifier',
            'invalid relational operator in identifier',
            'invalid character in expression',
            'invalid number in expression',
            'invalid relational operator in expression'
        ];

        foreach ($sqlErrors as $error) {
            if (stripos($response, $error) !== false) {
                $found = true;
                $evidence = "SQL hata mesajı tespit edildi: " . $error;
                $confidence = 'high';
                break;
            }
        }

        // Boolean-based tespit (basit)
        if (!$found && (strpos($payload, "1' AND '1'='1") !== false || strpos($payload, "1' AND '1'='2") !== false)) {
            // Bu durumda response'ları karşılaştırmak gerekir, şimdilik basit kontrol
            if (strlen($response) > 0) {
                $found = true;
                $evidence = "Boolean-based SQLi şüphesi (response analizi gerekli)";
                $confidence = 'medium';
            }
        }

        return [
            'found' => $found,
            'evidence' => $evidence,
            'confidence' => $confidence
        ];
    }
}
