<?php
/**
 * Payloads sınıfı için unit testler
 */

namespace MiniWebSecScanner\Tests;

use PHPUnit\Framework\TestCase;
use MiniWebSecScanner\Payloads;

class PayloadsTest extends TestCase
{
    private Payloads $payloads;

    protected function setUp(): void
    {
        $this->payloads = new Payloads();
    }

    public function testGetXssPayloads(): void
    {
        $payloads = $this->payloads->getXssPayloads();
        
        $this->assertIsArray($payloads);
        $this->assertNotEmpty($payloads);
        $this->assertContains('<script>alert(1)</script>', $payloads);
        $this->assertContains('<img src=x onerror=alert(1)>', $payloads);
    }

    public function testGetSqliPayloads(): void
    {
        $payloads = $this->payloads->getSqliPayloads();
        
        $this->assertIsArray($payloads);
        $this->assertNotEmpty($payloads);
        $this->assertContains("' OR '1'='1", $payloads);
        $this->assertContains("' OR 1=1--", $payloads);
    }

    public function testCreateCustomPayloads(): void
    {
        $customPayloads = "payload1,payload2,payload3";
        $result = $this->payloads->createCustomPayloads($customPayloads);
        
        $this->assertEquals(['payload1', 'payload2', 'payload3'], $result);
    }

    public function testGetPayloadsWithType(): void
    {
        $xssPayloads = $this->payloads->getPayloads('xss');
        $sqliPayloads = $this->payloads->getPayloads('sqli');
        
        $this->assertIsArray($xssPayloads);
        $this->assertIsArray($sqliPayloads);
        $this->assertNotEmpty($xssPayloads);
        $this->assertNotEmpty($sqliPayloads);
    }

    public function testGetPayloadsWithCustom(): void
    {
        $customPayloads = "test1,test2";
        $result = $this->payloads->getPayloads('xss', $customPayloads);
        
        $this->assertEquals(['test1', 'test2'], $result);
    }

    public function testUrlEncode(): void
    {
        $payload = '<script>alert(1)</script>';
        $encoded = $this->payloads->urlEncode($payload);
        
        $this->assertEquals(urlencode($payload), $encoded);
    }

    public function testHtmlEncode(): void
    {
        $payload = '<script>alert(1)</script>';
        $encoded = $this->payloads->htmlEncode($payload);
        
        $this->assertEquals(htmlentities($payload, ENT_QUOTES, 'UTF-8'), $encoded);
    }

    public function testDoubleEncode(): void
    {
        $payload = 'test';
        $encoded = $this->payloads->doubleEncode($payload);
        
        $this->assertEquals(urlencode(urlencode($payload)), $encoded);
    }

    public function testEmptyCustomPayloads(): void
    {
        $result = $this->payloads->createCustomPayloads('');
        
        $this->assertEquals([''], $result);
    }

    public function testInvalidPayloadType(): void
    {
        $result = $this->payloads->getPayloads('invalid');
        
        $this->assertEquals([], $result);
    }
}
