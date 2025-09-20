/**
 * Mini Web Güvenlik Scanner - Frontend JavaScript
 */

class WebSecurityScanner {
    constructor() {
        this.currentResults = null;
        this.init();
    }

    init() {
        this.bindEvents();
        this.setupFormValidation();
    }

    bindEvents() {
        // Form submission
        document.getElementById('scannerForm').addEventListener('submit', (e) => {
            e.preventDefault();
            this.startScan();
        });

        // Simple button click for testing
        document.querySelector('.scan-button').addEventListener('click', (e) => {
            if (e.target.type === 'submit') return; // Let form handle it
            
            const url = document.getElementById('target-url').value;
            const xss = document.getElementById('xss-test').checked;
            const sql = document.getElementById('sql-test').checked;
            const timeout = document.getElementById('timeout').value;
            const payloads = document.getElementById('custom-payloads').value;
            
            if (url === "") {
                alert("Lütfen bir hedef URL girin!");
                return;
            }
            
            // Start actual scan
            this.startScan();
        });

        // Modal events
        document.getElementById('showHelp').addEventListener('click', (e) => {
            e.preventDefault();
            this.showModal('helpModal');
        });

        document.getElementById('showAbout').addEventListener('click', (e) => {
            e.preventDefault();
            this.showModal('aboutModal');
        });

        document.getElementById('closeHelp').addEventListener('click', () => {
            this.hideModal('helpModal');
        });

        document.getElementById('closeAbout').addEventListener('click', () => {
            this.hideModal('aboutModal');
        });


        // Results actions
        document.getElementById('exportJson').addEventListener('click', () => {
            this.exportResults('json');
        });

        document.getElementById('exportHtml').addEventListener('click', () => {
            this.exportResults('html');
        });

        document.getElementById('exportTxt').addEventListener('click', () => {
            this.exportResults('text');
        });

        document.getElementById('newScan').addEventListener('click', () => {
            this.resetForm();
        });

        // Close modal on outside click
        document.querySelectorAll('.modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.hideModal(modal.id);
                }
            });
        });

        // Close modal on Escape key
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                document.querySelectorAll('.modal').forEach(modal => {
                    if (modal.style.display === 'block') {
                        this.hideModal(modal.id);
                    }
                });
            }
        });
    }

    setupFormValidation() {
        const targetUrl = document.getElementById('targetUrl');
        
        targetUrl.addEventListener('input', () => {
            this.validateUrl(targetUrl.value);
        });

        // Real-time URL validation
        targetUrl.addEventListener('blur', () => {
            if (targetUrl.value && !this.isValidUrl(targetUrl.value)) {
                this.showFieldError(targetUrl, 'Geçerli bir URL girin (örn: https://example.com)');
            } else {
                this.clearFieldError(targetUrl);
            }
        });
    }

    validateUrl(url) {
        if (!url) return true;
        return this.isValidUrl(url);
    }

    isValidUrl(string) {
        try {
            const url = new URL(string);
            return url.protocol === 'http:' || url.protocol === 'https:';
        } catch (_) {
            return false;
        }
    }

    showFieldError(field, message) {
        this.clearFieldError(field);
        const errorDiv = document.createElement('div');
        errorDiv.className = 'field-error';
        errorDiv.style.color = '#e74c3c';
        errorDiv.style.fontSize = '0.9rem';
        errorDiv.style.marginTop = '5px';
        errorDiv.textContent = message;
        field.parentNode.appendChild(errorDiv);
        field.style.borderColor = '#e74c3c';
    }

    clearFieldError(field) {
        const existingError = field.parentNode.querySelector('.field-error');
        if (existingError) {
            existingError.remove();
        }
        field.style.borderColor = '#e1e8ed';
    }

    async startScan() {
        const form = document.getElementById('scannerForm');
        const formData = new FormData(form);
        
        // Validate form
        if (!this.validateForm(formData)) {
            return;
        }

        // Prepare scan data
        const scanData = {
            target: formData.get('target'),
            checks: formData.getAll('checks[]'),
            timeout: parseInt(formData.get('timeout')) || 10,
            payloads: formData.get('payloads') || null
        };

        // Show loading state
        this.setLoadingState(true);

        try {
            const response = await fetch('api/scan.php', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(scanData)
            });

            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }

            const results = await response.json();
            this.currentResults = results;
            this.displayResults(results);

        } catch (error) {
            console.error('Scan error:', error);
            this.showError('Tarama sırasında bir hata oluştu: ' + error.message);
        } finally {
            this.setLoadingState(false);
        }
    }

    validateForm(formData) {
        const target = formData.get('target');
        const checks = formData.getAll('checks[]');

        if (!target || !target.trim()) {
            this.showError('Hedef URL gereklidir');
            return false;
        }

        if (!this.isValidUrl(target)) {
            this.showError('Geçerli bir URL girin');
            return false;
        }

        if (checks.length === 0) {
            this.showError('En az bir güvenlik testi seçmelisiniz');
            return false;
        }

        return true;
    }

    setLoadingState(loading) {
        const button = document.getElementById('scanButton');
        const buttonText = button.querySelector('span');
        const spinner = button.querySelector('.loading-spinner');

        if (loading) {
            button.disabled = true;
            buttonText.textContent = 'Tarama Yapılıyor...';
            spinner.style.display = 'inline-block';
        } else {
            button.disabled = false;
            buttonText.textContent = 'Güvenlik Taraması Başlat';
            spinner.style.display = 'none';
        }
    }

    displayResults(results) {
        const container = document.getElementById('resultsContainer');
        const content = document.getElementById('resultsContent');
        const stats = document.getElementById('resultsStats');

        // Show results container
        container.style.display = 'block';
        container.scrollIntoView({ behavior: 'smooth' });

        // Calculate and display stats
        const statsData = this.calculateStats(results.results);
        this.displayStats(stats, statsData);

        // Display vulnerabilities
        if (results.results && results.results.length > 0) {
            content.innerHTML = results.results.map((vuln, index) => 
                this.createVulnerabilityCard(vuln, index)
            ).join('');
        } else {
            content.innerHTML = this.createNoResultsCard();
        }
    }

    calculateStats(results) {
        const stats = {
            total: results.length,
            xss: 0,
            sqli: 0,
            high: 0,
            medium: 0,
            low: 0
        };

        results.forEach(result => {
            if (result.vulnerability === 'xss') stats.xss++;
            if (result.vulnerability === 'sqli') stats.sqli++;
            if (result.confidence === 'high') stats.high++;
            if (result.confidence === 'medium') stats.medium++;
            if (result.confidence === 'low') stats.low++;
        });

        return stats;
    }

    displayStats(container, stats) {
        container.innerHTML = `
            <div class="stat-item total">
                <i class="fas fa-bug"></i> Toplam: ${stats.total}
            </div>
            <div class="stat-item xss">
                <i class="fas fa-code"></i> XSS: ${stats.xss}
            </div>
            <div class="stat-item sqli">
                <i class="fas fa-database"></i> SQLi: ${stats.sqli}
            </div>
            <div class="stat-item high">
                <i class="fas fa-exclamation-triangle"></i> Yüksek: ${stats.high}
            </div>
            <div class="stat-item medium">
                <i class="fas fa-exclamation-circle"></i> Orta: ${stats.medium}
            </div>
            <div class="stat-item low">
                <i class="fas fa-info-circle"></i> Düşük: ${stats.low}
            </div>
        `;
    }

    createVulnerabilityCard(vuln, index) {
        const typeIcon = vuln.vulnerability === 'xss' ? 'fa-code' : 'fa-database';
        const typeClass = vuln.vulnerability;
        const confidenceClass = vuln.confidence;
        
        return `
            <div class="vulnerability-card ${typeClass}">
                <div class="vulnerability-header">
                    <div class="vulnerability-type ${typeClass}">
                        <i class="fas ${typeIcon}"></i>
                        ${vuln.vulnerability.toUpperCase()} Zafiyeti
                    </div>
                    <div class="confidence-badge ${confidenceClass}">
                        ${this.getConfidenceText(vuln.confidence)}
                    </div>
                </div>
                
                <div class="vulnerability-details">
                    <div class="detail-row">
                        <span class="detail-label">Parametre:</span>
                        <span class="detail-value">${this.escapeHtml(vuln.parameter)}</span>
                    </div>
                    
                    <div class="detail-row">
                        <span class="detail-label">Payload:</span>
                        <div class="payload-display">${this.escapeHtml(vuln.payload)}</div>
                    </div>
                    
                    <div class="detail-row">
                        <span class="detail-label">Kanıt:</span>
                        <div class="evidence-text">${this.escapeHtml(vuln.evidence)}</div>
                    </div>
                </div>
            </div>
        `;
    }

    createNoResultsCard() {
        return `
            <div class="no-results">
                <i class="fas fa-shield-alt"></i>
                <h3>Tebrikler!</h3>
                <p>Seçilen testlerde herhangi bir güvenlik açığı tespit edilmedi.</p>
                <p>Ancak bu, sitenizin tamamen güvenli olduğu anlamına gelmez. Kapsamlı güvenlik testleri için profesyonel araçlar kullanmanızı öneririz.</p>
            </div>
        `;
    }

    getConfidenceText(confidence) {
        const texts = {
            'high': 'Yüksek',
            'medium': 'Orta',
            'low': 'Düşük'
        };
        return texts[confidence] || confidence;
    }

    exportResults(format) {
        if (!this.currentResults) {
            this.showError('İndirilecek sonuç bulunamadı');
            return;
        }

        let content, filename, mimeType;

        if (format === 'json') {
            content = JSON.stringify(this.currentResults, null, 2);
            filename = `security-scan-${this.getCurrentDate()}.json`;
            mimeType = 'application/json';
        } else if (format === 'html') {
            content = this.formatResultsAsHtml(this.currentResults);
            filename = `security-scan-${this.getCurrentDate()}.html`;
            mimeType = 'text/html';
        } else {
            content = this.formatResultsAsText(this.currentResults);
            filename = `security-scan-${this.getCurrentDate()}.txt`;
            mimeType = 'text/plain';
        }

        this.downloadFile(content, filename, mimeType);
    }

    formatResultsAsText(results) {
        let text = `=== Mini Web Güvenlik Scanner Raporu ===\n`;
        text += `Hedef: ${results.target}\n`;
        text += `Taranma Tarihi: ${results.scanned_at}\n`;
        text += `Bulunan Zafiyet Sayısı: ${results.results.length}\n\n`;

        if (results.results.length === 0) {
            text += `Hiçbir güvenlik açığı tespit edilmedi.\n`;
        } else {
            results.results.forEach((result, index) => {
                text += `--- Zafiyet #${index + 1} ---\n`;
                text += `Parametre: ${result.parameter}\n`;
                text += `Zafiyet Türü: ${result.vulnerability.toUpperCase()}\n`;
                text += `Payload: ${result.payload}\n`;
                text += `Kanıt: ${result.evidence}\n`;
                text += `Güven Seviyesi: ${this.getConfidenceText(result.confidence)}\n\n`;
            });
        }

        return text;
    }

    formatResultsAsHtml(results) {
        let html = `<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Güvenlik Tarama Raporu</title>
    <style>
        body { font-family: 'Inter', Arial, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; border-radius: 12px; padding: 30px; box-shadow: 0 10px 30px rgba(0,0,0,0.1); }
        .header { text-align: center; margin-bottom: 30px; border-bottom: 2px solid #e67e22; padding-bottom: 20px; }
        .header h1 { color: #333; margin: 0; font-size: 2rem; }
        .header p { color: #777; margin: 10px 0 0 0; }
        .summary { background: #f8f9fa; padding: 20px; border-radius: 8px; margin-bottom: 30px; }
        .summary h2 { color: #333; margin-top: 0; }
        .summary-item { display: flex; justify-content: space-between; margin-bottom: 10px; }
        .summary-item strong { color: #e67e22; }
        .vulnerability { background: #fff; border-left: 4px solid #e74c3c; padding: 20px; margin-bottom: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .vulnerability.xss { border-left-color: #e74c3c; }
        .vulnerability.sqli { border-left-color: #e67e22; }
        .vulnerability-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px; }
        .vulnerability-type { font-size: 1.2rem; font-weight: bold; color: #e74c3c; }
        .vulnerability.sqli .vulnerability-type { color: #e67e22; }
        .confidence { background: #fef2f2; color: #dc2626; padding: 4px 8px; border-radius: 4px; font-size: 0.8rem; font-weight: bold; }
        .confidence.medium { background: #fff7ed; color: #ea580c; }
        .confidence.low { background: #f0fdf4; color: #16a34a; }
        .detail-row { margin-bottom: 8px; }
        .detail-label { font-weight: bold; color: #333; display: inline-block; width: 100px; }
        .detail-value { color: #666; }
        .payload { background: #1e293b; color: #f1f5f9; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 0.9rem; margin-top: 5px; word-break: break-all; }
        .evidence { background: #f8f9fa; padding: 10px; border-radius: 6px; border-left: 3px solid #e67e22; margin-top: 5px; font-size: 0.9rem; color: #666; }
        .no-results { text-align: center; padding: 40px; color: #16a34a; }
        .no-results h3 { color: #16a34a; margin-bottom: 10px; }
        .footer { text-align: center; margin-top: 30px; padding-top: 20px; border-top: 1px solid #e0e0e0; color: #777; font-size: 0.9rem; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Mini Web Güvenlik Scanner</h1>
            <p>Güvenlik Tarama Raporu</p>
        </div>
        
        <div class="summary">
            <h2>📊 Tarama Özeti</h2>
            <div class="summary-item">
                <span>Hedef URL:</span>
                <strong>${results.target}</strong>
            </div>
            <div class="summary-item">
                <span>Taranma Tarihi:</span>
                <strong>${results.scanned_at}</strong>
            </div>
            <div class="summary-item">
                <span>Bulunan Zafiyet:</span>
                <strong>${results.results.length} adet</strong>
            </div>
        </div>`;

        if (results.results.length === 0) {
            html += `
        <div class="no-results">
            <h3>✅ Güvenlik Açığı Bulunamadı</h3>
            <p>Hedef web sitesinde herhangi bir güvenlik açığı tespit edilmedi.</p>
        </div>`;
        } else {
            results.results.forEach((result, index) => {
                html += `
        <div class="vulnerability ${result.vulnerability}">
            <div class="vulnerability-header">
                <div class="vulnerability-type">${result.vulnerability.toUpperCase()} Zafiyeti</div>
                <div class="confidence ${result.confidence}">${this.getConfidenceText(result.confidence)}</div>
            </div>
            <div class="detail-row">
                <span class="detail-label">Parametre:</span>
                <span class="detail-value">${result.parameter}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Payload:</span>
                <div class="payload">${result.payload}</div>
            </div>
            <div class="detail-row">
                <span class="detail-label">Kanıt:</span>
                <div class="evidence">${result.evidence}</div>
            </div>
        </div>`;
            });
        }

        html += `
        <div class="footer">
            <p>Bu rapor Mini Web Güvenlik Scanner tarafından oluşturulmuştur.</p>
            <p>© 2025 Mini Web Güvenlik Tarayıcı. Tüm hakları saklıdır.</p>
        </div>
    </div>
</body>
</html>`;

        return html;
    }

    downloadFile(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    getCurrentDate() {
        const now = new Date();
        return now.toISOString().slice(0, 19).replace(/:/g, '-');
    }

    resetForm() {
        document.getElementById('scannerForm').reset();
        document.getElementById('resultsContainer').style.display = 'none';
        this.currentResults = null;
        
        // Scroll to top
        window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    showModal(modalId) {
        document.getElementById(modalId).style.display = 'block';
        document.body.style.overflow = 'hidden';
    }

    hideModal(modalId) {
        document.getElementById(modalId).style.display = 'none';
        document.body.style.overflow = 'auto';
    }


    showError(message) {
        // Create error notification
        const notification = document.createElement('div');
        notification.className = 'error-notification';
        notification.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: #e74c3c;
            color: white;
            padding: 15px 20px;
            border-radius: 8px;
            box-shadow: 0 5px 15px rgba(231, 76, 60, 0.3);
            z-index: 1001;
            max-width: 400px;
            animation: slideInRight 0.3s ease;
        `;
        
        notification.innerHTML = `
            <div style="display: flex; align-items: center; gap: 10px;">
                <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M10.29 3.86L1.82 18.02c-.63 1.1-.06 2.45 1.12 2.45h16.48c1.18 0 1.75-1.35 1.12-2.45L13.71 3.86c-.63-1.1-2.07-1.1-2.7-.01z"></path>
                    <line x1="12" y1="9" x2="12" y2="13"></line>
                    <line x1="12" y1="17" x2="12" y2="17"></line>
                </svg>
                <span>${message}</span>
                <button onclick="this.parentElement.parentElement.remove()" style="background: none; border: none; color: white; cursor: pointer; margin-left: auto;">
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <line x1="18" y1="6" x2="6" y2="18"></line>
                        <line x1="6" y1="6" x2="18" y2="18"></line>
                    </svg>
                </button>
            </div>
        `;
        
        document.body.appendChild(notification);
        
        // Auto remove after 5 seconds
        setTimeout(() => {
            if (notification.parentNode) {
                notification.remove();
            }
        }, 5000);
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

// Add CSS for animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideInRight {
        from {
            transform: translateX(100%);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }
`;
document.head.appendChild(style);

// Initialize the application when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new WebSecurityScanner();
});
