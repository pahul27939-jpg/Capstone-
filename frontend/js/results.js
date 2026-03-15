// Results rendering
function renderResults(scanResponse) {
    const container = document.getElementById('results');
    
    container.innerHTML = `
        <div class="verdict-badge">
            ${renderVerdictBadge(scanResponse.verdict)}
        </div>
        
        <div class="threat-meter">
            <div class="meter-label">
                <span>Threat Score</span>
                <span>${scanResponse.threat_score}/100</span>
            </div>
            ${renderThreatMeter(scanResponse.threat_score, scanResponse.verdict)}
        </div>
        
        <div class="channels">
            ${renderAIChannel(scanResponse.ai_result)}
            ${renderVirusTotal(scanResponse.vt_result)}
            ${renderGoogleSB(scanResponse.gsb_result)}
        </div>
        
        <div class="explanation">
            <h3>Analysis Explanation</h3>
            <p>${scanResponse.fusion_explanation}</p>
        </div>
    `;
    
    container.classList.remove('hidden');
    
    // Animate meters
    animateCountUp(document.querySelector('.meter-label span:last-child'), scanResponse.threat_score);
    animateMeters();
}

function renderVerdictBadge(verdict) {
    const classes = {
        'SAFE': 'safe',
        'SUSPICIOUS': 'suspicious', 
        'PHISHING': 'phishing',
        'MALWARE': 'malware'
    };
    
    return `<div class="badge ${classes[verdict] || 'safe'}">${verdict}</div>`;
}

function renderThreatMeter(score, verdict) {
    const classes = {
        'SAFE': 'safe',
        'SUSPICIOUS': 'suspicious',
        'PHISHING': 'phishing', 
        'MALWARE': 'malware'
    };
    
    return `
        <div class="meter-bar">
            <div class="meter-fill ${classes[verdict] || 'safe'}" style="width: 0%"></div>
        </div>
    `;
}

function renderAIChannel(aiResult) {
    const probs = aiResult.probabilities;
    
    return `
        <div class="channel">
            <h3>🤖 AI Model Analysis</h3>
            <div class="prob-bars">
                <div class="prob-bar">
                    <div class="prob-fill benign" style="width: 0%"></div>
                    <div class="prob-label">Benign<br>${(probs.Benign * 100).toFixed(1)}%</div>
                </div>
                <div class="prob-bar">
                    <div class="prob-fill phishing" style="width: 0%"></div>
                    <div class="prob-label">Phishing<br>${(probs.Phishing * 100).toFixed(1)}%</div>
                </div>
                <div class="prob-bar">
                    <div class="prob-fill malware" style="width: 0%"></div>
                    <div class="prob-label">Malware<br>${(probs.Malware * 100).toFixed(1)}%</div>
                </div>
            </div>
            <p><strong>Prediction:</strong> ${aiResult.prediction}</p>
        </div>
    `;
}

function renderVirusTotal(vtResult) {
    return `
        <div class="channel">
            <h3>🔍 VirusTotal Scan</h3>
            <p><strong>Detection:</strong> ${vtResult.malicious}/${vtResult.total_engines} engines</p>
            <p><strong>Suspicious:</strong> ${vtResult.suspicious}</p>
            <p><strong>Harmless:</strong> ${vtResult.harmless}</p>
            <p><a href="${vtResult.scan_url}" target="_blank">View Full Report</a></p>
        </div>
    `;
}

function renderGoogleSB(gsbResult) {
    if (gsbResult.is_safe) {
        return `
            <div class="channel">
                <h3>🛡️ Google Safe Browsing</h3>
                <p style="color: #00ff88;">✅ No threats detected</p>
            </div>
        `;
    } else {
        return `
            <div class="channel">
                <h3>🛡️ Google Safe Browsing</h3>
                <p style="color: #ff3b5c;">⚠️ Threats detected: ${gsbResult.threat_types.join(', ')}</p>
            </div>
        `;
    }
}

function animateMeters() {
    // Animate threat meter
    const threatFill = document.querySelector('.meter-fill');
    if (threatFill) {
        const score = parseInt(document.querySelector('.meter-label span:last-child').textContent);
        threatFill.style.width = `${score}%`;
    }
    
    // Animate probability bars
    document.querySelectorAll('.prob-fill').forEach(fill => {
        const label = fill.querySelector('.prob-label');
        if (label) {
            const percent = parseFloat(label.textContent.match(/(\d+\.\d+)%/)[1]);
            fill.style.width = `${percent}%`;
        }
    });
}

function animateCountUp(element, target) {
    let current = 0;
    const increment = target / 50;
    const timer = setInterval(() => {
        current += increment;
        if (current >= target) {
            current = target;
            clearInterval(timer);
        }
        element.textContent = Math.round(current) + '/100';
    }, 20);
}