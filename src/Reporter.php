<?php
/**
 * Rapor üretici sınıfı
 * JSON formatında rapor oluşturur
 */

namespace MiniWebSecScanner;

class Reporter
{
    /**
     * Rapor oluştur
     */
    public function generateReport(string $target, array $results, string $format = 'json'): string
    {
        $report = [
            'target' => $target,
            'scanned_at' => date('c'), // ISO 8601 format
            'results' => $results
        ];

        switch (strtolower($format)) {
            case 'json':
                return $this->generateJsonReport($report);
            case 'text':
                return $this->generateTextReport($report);
            default:
                return $this->generateJsonReport($report);
        }
    }

    /**
     * JSON rapor oluştur
     */
    private function generateJsonReport(array $report): string
    {
        $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
        
        if ($json === false) {
            throw new \Exception('JSON rapor oluşturulamadı: ' . json_last_error_msg());
        }
        
        return $json;
    }

    /**
     * Metin raporu oluştur
     */
    private function generateTextReport(array $report): string
    {
        $output = "=== Mini Web Uygulaması Güvenlik Scanner Raporu ===\n";
        $output .= "Hedef: " . $report['target'] . "\n";
        $output .= "Taranma Tarihi: " . $report['scanned_at'] . "\n";
        $output .= "Bulunan Zafiyet Sayısı: " . count($report['results']) . "\n\n";

        if (empty($report['results'])) {
            $output .= "Hiçbir güvenlik açığı tespit edilmedi.\n";
        } else {
            foreach ($report['results'] as $index => $result) {
                $output .= "--- Zafiyet #" . ($index + 1) . " ---\n";
                $output .= "Parametre: " . $result['parameter'] . "\n";
                $output .= "Zafiyet Türü: " . strtoupper($result['vulnerability']) . "\n";
                $output .= "Payload: " . $result['payload'] . "\n";
                $output .= "Kanıt: " . $result['evidence'] . "\n";
                $output .= "Güven Seviyesi: " . $result['confidence'] . "\n\n";
            }
        }

        return $output;
    }

    /**
     * Rapor istatistikleri
     */
    public function getReportStats(array $results): array
    {
        $stats = [
            'total' => count($results),
            'xss' => 0,
            'sqli' => 0,
            'high_confidence' => 0,
            'medium_confidence' => 0,
            'low_confidence' => 0
        ];

        foreach ($results as $result) {
            switch ($result['vulnerability']) {
                case 'xss':
                    $stats['xss']++;
                    break;
                case 'sqli':
                    $stats['sqli']++;
                    break;
            }

            switch ($result['confidence']) {
                case 'high':
                    $stats['high_confidence']++;
                    break;
                case 'medium':
                    $stats['medium_confidence']++;
                    break;
                case 'low':
                    $stats['low_confidence']++;
                    break;
            }
        }

        return $stats;
    }
}
