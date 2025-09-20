# 🛡️ PHP Web Security Scanner

[![PHP Version](https://img.shields.io/badge/PHP-8.0%2B-blue.svg)](https://php.net)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Web Interface](https://img.shields.io/badge/Web%20Interface-Available-orange.svg)](#-web-arayüzü)
[![CLI Support](https://img.shields.io/badge/CLI-Supported-purple.svg)](#-cli-kullanımı)
[![GitHub Stars](https://img.shields.io/github/stars/ferhatgol/Php-Web-Security-Scanner.svg?style=social&label=Star)](https://github.com/ferhatgol/Php-Web-Security-Scanner)
[![GitHub Forks](https://img.shields.io/github/forks/ferhatgol/Php-Web-Security-Scanner.svg?style=social&label=Fork)](https://github.com/ferhatgol/Php-Web-Security-Scanner)

Modern, kullanıcı dostu web güvenlik tarayıcısı. XSS ve SQL Injection zafiyetlerini tespit eder.

## ✨ Özellikler

- 🌐 **Modern Web Arayüzü** - Yazılım bilgisi gerektirmez
- 💻 **CLI Desteği** - Komut satırından kullanım
- 🔍 **XSS Tespiti** - 13 farklı payload türü
- 🗄️ **SQL Injection Tespiti** - Error-based, Boolean-based, Time-based
- 📊 **3 Export Formatı** - JSON, HTML, TXT
- 📱 **Responsive Tasarım** - Mobil uyumlu
- ⚡ **Hızlı Tarama** - Optimize edilmiş algoritmalar
- 🎨 **Modern UI** - Turuncu vurgu rengi ile profesyonel görünüm

## ⚠️ ÖNEMLİ GÜVENLİK UYARISI

> **🚨 Bu araç yalnızca izin verilen test hedeflerinde kullanılmalıdır!**

- ❌ İzinsiz tarama yasa dışıdır ve etik dışıdır
- ✅ Sadece kendi uygulamalarınızda veya açıkça izin verilen hedeflerde kullanın
- 🧪 Test için `tests/fixtures/` dizinindeki sunucuları kullanın
- 🚫 Gerçek üretim sistemlerinde izinsiz tarama yapmayın

## 🚀 Hızlı Başlangıç

### Gereksinimler

- PHP 8.0 veya üzeri
- cURL extension
- PDO extension

### Kurulum

```bash
# Repository'yi klonlayın
git clone https://github.com/ferhatgol/mini-web-security-scanner.git
cd mini-web-security-scanner

# Bağımlılıkları yükleyin
composer install
```

### 🌐 Web Arayüzü (Önerilen)

```bash
# Web sunucusunu başlatın
php -S localhost:8080 -t web/

# Tarayıcıda açın
# http://localhost:8080
```

**Web Arayüzü Avantajları:**
- ✅ Yazılım bilgisi gerektirmez
- ✅ Modern, responsive tasarım
- ✅ Gerçek zamanlı sonuçlar
- ✅ 3 farklı export formatı
- ✅ Güvenlik önlemleri
- ✅ Mobil uyumlu

### 💻 CLI Kullanımı

```bash
# XSS taraması
php scanner.php --target="http://localhost:8000/echo.php?name=test" --checks=xss

# SQLi taraması
php scanner.php --target="http://localhost:8001/user.php?id=1" --checks=sqli

# Her iki tarama türü
php scanner.php --target="http://localhost:8000/test.php?param=value" --checks=xss,sqli

# Özel payload'lar
php scanner.php --target="http://localhost:8000/test.php?param=value" --checks=xss --payloads="<script>alert(1)</script>,<img src=x onerror=alert(1)>"

# Zaman aşımı ayarla
php scanner.php --target="http://localhost:8000/test.php?param=value" --checks=xss --timeout=15
```

## 📋 CLI Parametreleri

| Parametre | Açıklama | Varsayılan |
|-----------|----------|------------|
| `--target=<url>` | Hedef URL (zorunlu) | - |
| `--checks=<list>` | Kontrol edilecek zafiyet türleri | `xss,sqli` |
| `--payloads=<list>` | Özel payload listesi (virgülle ayrılmış) | - |
| `--timeout=<saniye>` | İstek zaman aşımı | `10` |
| `--output=<format>` | Çıktı formatı | `json` |
| `--help, -h` | Yardım mesajını göster | - |

## 🧪 Test Etme

### Unit Testler

```bash
# Tüm testleri çalıştır
vendor/bin/phpunit

# Coverage raporu oluştur
vendor/bin/phpunit --coverage-html coverage
```

### Functional Testler

#### 1. XSS Test Sunucusu

```bash
# Echo sunucusunu başlat
php -S localhost:8000 tests/fixtures/echo_server.php

# XSS taraması yap
php scanner.php --target="http://localhost:8000/echo.php?name=<script>alert(1)</script>" --checks=xss --output=json
```

#### 2. SQLi Test Sunucusu

```bash
# SQLi sunucusunu başlat
php -S localhost:8001 tests/fixtures/sqli_server.php

# SQLi taraması yap
php scanner.php --target="http://localhost:8001/user.php?id=1" --checks=sqli --payloads="' OR '1'='1" --output=json
```

### Test Sunucuları

- **Echo Server** (`tests/fixtures/echo_server.php`): XSS testleri için
  - `/echo.php?name=value` - Echo parametresi
  - `/echo_reflected.php?search=value` - Reflected XSS
  - `/echo_stored.php` - Stored XSS

- **SQLi Server** (`tests/fixtures/sqli_server.php`): SQLi testleri için
  - `/user.php?id=1` - User query
  - `/login.php?username=admin&password=pass` - Login query
  - `/search.php?search=term` - Search query

## 📊 Çıktı Formatları

### JSON Format

```json
{
    "target": "http://localhost:8000/echo.php?name=test",
    "scanned_at": "2024-01-15T10:30:00+00:00",
    "results": [
        {
            "parameter": "name",
            "payload": "<script>alert(1)</script>",
            "vulnerability": "xss",
            "evidence": "Payload response'da bulundu: <script>alert(1)</script>...",
            "confidence": "high"
        }
    ]
}
```

### HTML Format

Modern, profesyonel görünümlü HTML raporu:
- 🎨 Turuncu vurgu rengi ile tasarım
- 📱 Responsive layout
- 🏷️ Zafiyet türüne göre renk kodları
- 📊 Güven seviyesi göstergeleri

### TXT Format

```
=== Mini Web Güvenlik Scanner Raporu ===
Hedef: http://localhost:8000/echo.php?name=test
Taranma Tarihi: 2024-01-15T10:30:00+00:00
Bulunan Zafiyet Sayısı: 1

--- Zafiyet #1 ---
Parametre: name
Zafiyet Türü: XSS
Payload: <script>alert(1)</script>
Kanıt: Payload response'da bulundu...
Güven Seviyesi: Yüksek
```

## 🔍 Tespit Teknikleri

### XSS Tespiti

- ✅ Payload'ın response'da bulunması
- ✅ HTML entity decode kontrolü
- ✅ URL decode kontrolü
- ✅ Script tag içinde payload kontrolü

### SQLi Tespiti

- ✅ **Error-based**: SQL hata mesajlarını tespit eder
- ✅ **Boolean-based**: Basit boolean kontrolü
- ⚠️ **Time-based**: CI ortamında flaky olabilir, dikkatli kullanın

> **Not**: Time-based SQLi testleri network gecikmeleri nedeniyle CI ortamında güvenilir olmayabilir. Error-based ve boolean-based teknikler önerilir.

## 📁 Proje Yapısı

```
mini-web-security-scanner/
├── 📄 scanner.php              # CLI giriş noktası
├── 📁 src/
│   ├── 📄 HttpClient.php       # HTTP istekleri
│   ├── 📄 Payloads.php         # Payload yönetimi
│   ├── 📄 Analyzer.php         # Güvenlik açığı analizi
│   └── 📄 Reporter.php         # Rapor üretimi
├── 🌐 web/                     # Web Arayüzü
│   ├── 📄 index.html           # Ana sayfa
│   ├── 📁 assets/
│   │   ├── 📄 css/style.css    # Modern CSS
│   │   └── 📄 js/app.js        # JavaScript
│   └── 📁 api/
│       └── 📄 scan.php         # API endpoint
├── 📁 config/
│   └── 📄 security.json        # Güvenlik ayarları
├── 📁 tests/
│   ├── 📄 AnalyzerTest.php     # Unit testler
│   ├── 📄 PayloadsTest.php     # Unit testler
│   └── 📁 fixtures/
│       ├── 📄 echo_server.php  # XSS test sunucusu
│       └── 📄 sqli_server.php  # SQLi test sunucusu
├── 📄 composer.json            # Bağımlılıklar
├── 📄 phpunit.xml             # Test konfigürasyonu
├── 📄 .gitignore              # Git ignore kuralları
├── 📄 LICENSE                 # MIT Lisansı
└── 📄 README.md               # Bu dosya
```

## 🛠️ Geliştirme

### Yeni Payload Ekleme

`src/Payloads.php` dosyasında yeni payload'lar ekleyebilirsiniz:

```php
private array $xssPayloads = [
    // Mevcut payload'lar...
    '<script>alert("XSS")</script>', // Yeni payload
];
```

### Yeni Tespit Tekniği

`src/Analyzer.php` dosyasında yeni tespit teknikleri ekleyebilirsiniz.

## 📈 Performans

- ⚡ **Hızlı Tarama**: Optimize edilmiş algoritmalar
- 🔄 **Paralel İstekler**: Çoklu payload testleri
- 💾 **Bellek Optimizasyonu**: Düşük bellek kullanımı
- 🌐 **Network Optimizasyonu**: Timeout ve retry mekanizmaları

## 🔒 Güvenlik

- 🛡️ **Rate Limiting**: Aşırı istek koruması
- 🚫 **Private IP Koruması**: Yerel ağ koruması
- ✅ **Input Validation**: Girdi doğrulama
- 🔐 **CORS Koruması**: Cross-origin koruması

## 📱 Responsive Tasarım

- 📱 **Mobil Uyumlu**: Tüm cihazlarda mükemmel görünüm
- 🖥️ **Desktop Optimized**: Büyük ekranlar için optimize
- 🎨 **Modern UI**: Turuncu vurgu rengi ile profesyonel tasarım
- ⚡ **Hızlı Yükleme**: Optimize edilmiş CSS/JS

## 🤝 Katkıda Bulunma

1. 🍴 Fork yapın
2. 🌿 Feature branch oluşturun (`git checkout -b feature/amazing-feature`)
3. 💾 Commit yapın (`git commit -m 'Add amazing feature'`)
4. 📤 Push yapın (`git push origin feature/amazing-feature`)
5. 🔄 Pull Request oluşturun

## 🐛 Sorun Bildirimi

GitHub Issues kullanarak sorun bildirebilirsiniz:
- 🐛 Bug raporları
- 💡 Özellik istekleri
- 📖 Dokümantasyon iyileştirmeleri

## 📄 Lisans

Bu proje MIT lisansı altında lisanslanmıştır. Detaylar için [LICENSE](LICENSE) dosyasına bakın.

## 🙏 Teşekkürler

- [PHPUnit](https://phpunit.de/) - Test framework
- [Composer](https://getcomposer.org/) - Bağımlılık yönetimi
- [Inter Font](https://rsms.me/inter/) - Modern tipografi

---

<div align="center">

**⭐ Bu projeyi beğendiyseniz yıldız vermeyi unutmayın!**

[![GitHub stars](https://img.shields.io/github/stars/ferhatgol/Php-Web-Security-Scanner.svg?style=social&label=Star)](https://github.com/ferhatgol/Php-Web-Security-Scanner)
[![GitHub forks](https://img.shields.io/github/forks/ferhatgol/Php-Web-Security-Scanner.svg?style=social&label=Fork)](https://github.com/ferhatgol/Php-Web-Security-Scanner)

**🚨 Unutmayın**: Bu araç sadece eğitim ve test amaçlıdır. İzinsiz tarama yapmayın!

</div>
