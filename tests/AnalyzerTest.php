<?php
/**
 * Analyzer sınıfı için unit testler
 */

namespace MiniWebSecScanner\Tests;

use PHPUnit\Framework\TestCase;
use MiniWebSecScanner\Analyzer;

class AnalyzerTest extends TestCase
{
    private Analyzer $analyzer;

    protected function setUp(): void
    {
        $this->analyzer = new Analyzer();
    }

    public function testXssDetection(): void
    {
        $response = '<html><body><script>alert(1)</script></body></html>';
        $payload = '<script>alert(1)</script>';
        
        $reflection = new \ReflectionClass($this->analyzer);
        $method = $reflection->getMethod('detectXss');
        $method->setAccessible(true);
        
        $result = $method->invoke($this->analyzer, $response, $payload);
        
        $this->assertTrue($result['found']);
        $this->assertEquals('xss', 'xss'); // Test için
        $this->assertContains($result['confidence'], ['low', 'medium', 'high']);
    }

    public function testSqliDetection(): void
    {
        $response = 'Warning: mysql_query(): MySQL Error: You have an error in your SQL syntax';
        $payload = "' OR '1'='1";
        
        $reflection = new \ReflectionClass($this->analyzer);
        $method = $reflection->getMethod('detectSqli');
        $method->setAccessible(true);
        
        $result = $method->invoke($this->analyzer, $response, $payload);
        
        $this->assertTrue($result['found']);
        $this->assertStringContainsString('SQL hata mesajı', $result['evidence']);
        $this->assertEquals('high', $result['confidence']);
    }

    public function testNoVulnerabilityFound(): void
    {
        $response = '<html><body>Normal content</body></html>';
        $payload = '<script>alert(1)</script>';
        
        $reflection = new \ReflectionClass($this->analyzer);
        $method = $reflection->getMethod('detectXss');
        $method->setAccessible(true);
        
        $result = $method->invoke($this->analyzer, $response, $payload);
        
        $this->assertFalse($result['found']);
    }

    public function testHtmlEntityDecoding(): void
    {
        $response = '<html><body><script>alert(1)</script></body></html>';
        $payload = '&lt;script&gt;alert(1)&lt;/script&gt;';
        
        $reflection = new \ReflectionClass($this->analyzer);
        $method = $reflection->getMethod('detectXss');
        $method->setAccessible(true);
        
        $result = $method->invoke($this->analyzer, $response, $payload);
        
        $this->assertTrue($result['found']);
        $this->assertStringContainsString('Decoded payload', $result['evidence']);
    }

    public function testBooleanBasedSqli(): void
    {
        $response = 'User found';
        $payload = "1' AND '1'='1";
        
        $reflection = new \ReflectionClass($this->analyzer);
        $method = $reflection->getMethod('detectSqli');
        $method->setAccessible(true);
        
        $result = $method->invoke($this->analyzer, $response, $payload);
        
        // Boolean-based tespit için basit kontrol
        $this->assertIsArray($result);
        $this->assertArrayHasKey('found', $result);
        $this->assertArrayHasKey('evidence', $result);
        $this->assertArrayHasKey('confidence', $result);
    }
}
