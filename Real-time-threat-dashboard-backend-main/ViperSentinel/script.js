// ============================================================
// VIPER SENTINEL - script.js (Clean, Real-Data Only Build)
// ============================================================

// --- Tab Management ---
const navItems = document.querySelectorAll('.nav-item');
const tabContents = document.querySelectorAll('.tab-content');

navItems.forEach(item => {
    item.addEventListener('click', () => {
        const tabId = item.getAttribute('data-tab');
        navItems.forEach(i => i.classList.remove('active'));
        item.classList.add('active');
        tabContents.forEach(c => c.classList.remove('active'));
        const tab = document.getElementById(tabId);
        if (tab) tab.classList.add('active');
    });
});

// --- Theme Management ---
const themeDots = document.querySelectorAll('.theme-dot');
themeDots.forEach(dot => {
    dot.addEventListener('click', () => {
        const theme = dot.getAttribute('data-theme') || dot.title.toLowerCase();
        document.body.className = `theme-${theme}`;
        themeDots.forEach(d => d.classList.remove('active'));
        dot.classList.add('active');
        showNotification(`${theme.toUpperCase()} Teması Aktif`, 'success');
    });
});


// --- Real-Time Clock ---
function updateClock() {
    const el = document.getElementById('current-time');
    if (el) el.textContent = new Date().toLocaleTimeString();
}
setInterval(updateClock, 1000);
updateClock();

// --- CPU Chart ---
const ctx = document.getElementById('cpuChart').getContext('2d');
let cpuData = Array(20).fill(0);
const cpuChart = new Chart(ctx, {
    type: 'line',
    data: {
        labels: Array(20).fill(''),
        datasets: [{
            data: cpuData,
            borderColor: '#00d2ff',
            borderWidth: 2,
            pointRadius: 0,
            fill: true,
            backgroundColor: 'rgba(0, 210, 255, 0.05)',
            tension: 0.4
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
            y: { display: false, min: 0, max: 100 },
            x: { display: false }
        }
    }
});

// --- Network Protocol Chart ---
const netCtx = document.getElementById('networkChart').getContext('2d');
const networkChart = new Chart(netCtx, {
    type: 'bar',
    data: {
        labels: ['TCP', 'UDP', 'HTTP', 'DNS', 'OTHER'],
        datasets: [{
            data: [0, 0, 0, 0, 0],
            backgroundColor: ['#00d2ff', '#00ffaa', '#ffc800', '#ff3e3e', '#888']
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: {
            x: { grid: { display: false }, ticks: { color: '#555' } },
            y: { ticks: { color: '#ccc' } }
        }
    }
});

// --- Real-Time Data from Backend ---
let lastScanResult = null;
let lastRiskLevel = 'LOW';
let isInitialLoad = true;

async function pollStatus() {
    try {
        const res = await fetch('/api/status');
        if (!res.ok) return;
        const data = await res.json();
        renderDashboard(data);
        
        if (isInitialLoad) {
            const loader = document.getElementById('initial-loader');
            if (loader) loader.classList.add('hidden');
            isInitialLoad = false;
        }
    } catch (e) {
        // Backend offline - silently wait
    }
}

function renderDashboard(data) {
    if (!data) return;
    try {
        // CPU Chart
        if (data.cpu !== undefined && cpuChart) {
            cpuData.push(data.cpu || 0);
            cpuData.shift();
            cpuChart.update('none');
        }

        // RAM & NET
        const ramEl = document.getElementById('ram-val');
        const netEl = document.getElementById('net-val');
        if (ramEl) ramEl.textContent = `${(data.ram || 0).toFixed(1)}%`;
        if (netEl) netEl.textContent = `${((data.net_io || 0) / 1024 / 1024).toFixed(2)} MB`;

        // Status text
        const statusEl = document.querySelector('.status-text');
        if (statusEl) {
            statusEl.textContent = data.status || 'SECURE';
            statusEl.style.color = data.status === 'SECURE' ? '#00ffaa' : (data.status === 'ELEVATED' ? 'orange' : '#ff3e3e');
        }

        // Risk Gauge
        if (data.risk_score !== undefined) updateRiskGauge(data.risk_score, data.risk_level);

        // Anomaly logging
        if (data.cpu > 80) addLog(`Yüksek CPU: ${data.cpu.toFixed(1)}%`, 'ANOMALY', 'HIGH', 'İzleniyor');
        if (data.ram > 90) addLog('RAM Kritik Seviyede!', 'SYSTEM', 'CRITICAL', 'Uyarı');
        if (data.risk_level === 'CRITICAL') addLog(`Risk Skoru Kritik: ${data.risk_score}`, 'ALERT', 'CRITICAL', 'Aktif');

        // Top Processes
        const processList = document.getElementById('process-list');
        if (processList && data.top_processes) {
            processList.innerHTML = data.top_processes.map(p => `
                <div class="p-item">
                    <span class="p-name">${p.name || '?'}</span>
                    <span class="p-pid">PID: ${p.pid}</span>
                    <span class="p-mem">${(p.memory_percent || 0).toFixed(1)}% MEM</span>
                </div>
            `).join('');
        }

        // Network Connections
        const netBody = document.getElementById('network-body');
        if (netBody && data.network_conns) {
            netBody.innerHTML = data.network_conns.map(c => `
                <tr>
                    <td>${c.laddr}</td>
                    <td>${c.raddr}</td>
                    <td><span style="font-size:12px; margin-right:5px; font-family:monospace;">${c.flag || '🌐'}</span> ${c.country || 'Unknown'}</td>
                    <td><span class="sev-badge ${c.status === 'ESTABLISHED' ? 'low' : 'info'}">${c.status}</span></td>
                </tr>
            `).join('');
        }

        // Network Sniffing Stats
        if (data.network_stats && networkChart) {
            const s = data.network_stats;
            networkChart.data.datasets[0].data = [s.TCP, s.UDP, s.HTTP, s.DNS, s.OTHER];
            networkChart.update('none');
        }

        // Open Ports
        const portsBody = document.getElementById('ports-body');
        if (portsBody && data.open_ports) {
            portsBody.innerHTML = data.open_ports.map(p => `
                <tr>
                    <td><span style="font-family:'JetBrains Mono'; color:var(--accent-blue); font-weight:bold;">${p.port}</span></td>
                    <td>${p.description}</td>
                    <td><span class="sev-badge ${p.is_dangerous ? 'critical' : 'low'}">${p.is_dangerous ? 'DANGEROUS' : 'SAFE'}</span></td>
                </tr>
            `).join('');
        }

        // Health Monitor
        const vtDot = document.getElementById('vt-status');
        if (vtDot) {
            vtDot.className = (data.vt_configured) ? 'dot online' : 'dot offline';
        }

        // Process Tree (Behavioral Tab)
        const behaviorTab = document.getElementById('behavior');
        if (behaviorTab && data.process_tree && data.process_tree.length > 0) {
            behaviorTab.innerHTML = `
                <div class="panel">
                    <div class="panel-header"><i data-lucide="share-2"></i> SİSTEM İŞLEM HİYERARŞİSİ (GERÇEK ZAMANLI)</div>
                    <div class="tree-container">
                        ${data.process_tree.map(parent => `
                            <div class="tree-group">
                                <div class="tree-node parent">
                                    <span class="node-icon"><i data-lucide="cpu"></i></span>
                                    <span class="node-name">${parent.name} <span class="node-pid">(PID: ${parent.pid})</span></span>
                                </div>
                                <div class="tree-branch">
                                    ${(parent.children || []).map(child => `
                                        <div class="tree-node child">
                                            <span class="node-icon"><i data-lucide="terminal"></i></span>
                                            <span class="node-name">${child.name} <span class="node-pid">(PID: ${child.pid})</span></span>
                                        </div>
                                    `).join('')}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            `;
            if (window.lucide) window.lucide.createIcons();
        }

        // Intelligence Feed
        const intelList = document.getElementById('intel-list');
        if (intelList && data.intel_feed) {
            intelList.innerHTML = data.intel_feed.map(i => `
                <div class="intel-item ${i.severity}">
                    <h5>${i.title}</h5>
                    <div class="meta">
                        <span>SEV: ${i.severity}</span>
                        <span>${i.date}</span>
                    </div>
                </div>
            `).join('');
        }

        // Registry Persistence
        const regBody = document.getElementById('reg-body');
        if (regBody && data.registry_persistence) {
            regBody.innerHTML = data.registry_persistence.map(r => `
                <tr>
                    <td><span style="font-weight:bold; color:#ccc;">${r.name}</span></td>
                    <td><span style="font-size:10px; color:#666;">${r.path}</span></td>
                    <td><span class="sev-badge info">${r.location}</span></td>
                </tr>
            `).join('');
        }

        // SIEM Logs
        const siemBody = document.getElementById('siem-body');
        if (siemBody && data.event_logs) {
            siemBody.innerHTML = data.event_logs.map(l => `
                <tr>
                    <td><span style="font-size:11px; color:#888;">${l.time}</span></td>
                    <td><span style="font-family:'JetBrains Mono'; color:var(--accent-blue); font-weight:bold;">${l.event_id}</span></td>
                    <td><span style="color:${l.description.includes('FAILED') ? 'var(--accent-red)' : '#ccc'};">${l.description}</span></td>
                    <td>${l.source}</td>
                </tr>
            `).join('');
        }

        // Toasts
        if (data.risk_level === 'CRITICAL' && lastRiskLevel !== 'CRITICAL') {
            showNotification('KRİTİK TEHDİT TESPİT EDİLDİ!', 'error');
            new Audio('https://www.soundjay.com/buttons/beep-01a.mp3').play().catch(() => {});
        }
        lastRiskLevel = data.risk_level;

    } catch (err) {
        console.error("Dashboard Render Error:", err);
    }
}
// --- Log Persistence: Load from backend on startup ---
async function loadHistoricalLogs() {
    try {
        const res = await fetch('/api/logs?limit=20');
        if (!res.ok) return;
        const logs = await res.json();
        if (logs && logs.length > 0) {
            // Merge with current logs (avoid duplicates)
            logs.forEach(l => {
                systemLogs.push({
                    ts: l.timestamp,
                    name: l.name,
                    type: l.type,
                    sev: l.severity,
                    status: l.status
                });
            });
            systemLogs = systemLogs.slice(0, 30);
            renderLogs();
        }
    } catch(e) { /* Backend offline */ }
}
loadHistoricalLogs();


let systemLogs = [
    { ts: new Date().toLocaleTimeString(), name: 'Viper Engine', type: 'SERVICE', sev: 'LOW', status: 'Aktif' },
    { ts: new Date().toLocaleTimeString(), name: 'Sistem İzleme', type: 'INFO', sev: 'LOW', status: 'Çalışıyor' }
];

function addLog(name, type, sev, status) {
    systemLogs.unshift({ ts: new Date().toLocaleTimeString(), name, type, sev, status });
    if (systemLogs.length > 12) systemLogs.pop();
    renderLogs();
    // Persist to backend (fire-and-forget)
    fetch('/api/logs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, type, severity: sev, status })
    }).catch(() => {});
}

function renderLogs() {
    const body = document.getElementById('threat-body');
    if (!body) return;
    body.innerHTML = systemLogs.map(t => `
        <tr>
            <td>${t.ts}</td>
            <td><span style="font-weight:600">${t.name}</span></td>
            <td>${t.type}</td>
            <td><span class="sev-badge ${t.sev.toLowerCase()}">${t.sev}</span></td>
            <td>${t.status}</td>
        </tr>
    `).join('');
}
renderLogs();

function showNotification(msg, type = 'info') {
    const container = document.getElementById('notification-container');
    if (!container) return;
    container.textContent = msg;
    container.style.display = 'block';
    container.style.borderLeftColor = type === 'error' ? 'var(--accent-red)' : 'var(--accent-blue)';
    
    // Animation
    container.animate([
        { transform: 'translateY(100%)', opacity: 0 },
        { transform: 'translateY(0)', opacity: 1 }
    ], { duration: 300, easing: 'ease-out' });

    setTimeout(() => {
        container.animate([
            { transform: 'translateY(0)', opacity: 1 },
            { transform: 'translateY(100%)', opacity: 0 }
        ], { duration: 300, easing: 'ease-in' }).onfinish = () => {
            container.style.display = 'none';
        };
    }, 4000);
}

// --- MITRE ATT&CK Matrix ---
const mitreData = [
    { tactic: 'Initial Access', tech: 'Spearphishing' },
    { tactic: 'Execution', tech: 'Command & Scripting' },
    { tactic: 'Persistence', tech: 'Registry Run Keys' },
    { tactic: 'Privilege Esc', tech: 'Process Injection' },
    { tactic: 'Defense Evasion', tech: 'Indicator Removal' },
    { tactic: 'Credential Access', tech: 'OS Credential Dump' },
    { tactic: 'Discovery', tech: 'System Info Discovery' },
    { tactic: 'Lateral Movement', tech: 'Remote Services' }
];

function renderMitre(detectedTactics = []) {
    const grid = document.getElementById('mitre-grid');
    if (!grid) return;
    grid.innerHTML = mitreData.map(t => {
        const isDetected = detectedTactics.includes(t.tactic);
        return `
            <div class="mitre-item ${isDetected ? 'detected' : ''}">
                <h4>${t.tactic}</h4>
                <p>${t.technique || t.tech}</p>
            </div>
        `;
    }).join('');
}
renderMitre();

// --- Search Logic ---
const searchInput = document.querySelector('.search-bar input');
if (searchInput) {
    searchInput.addEventListener('input', (e) => {
        const term = e.target.value.toLowerCase();
        if (!term) return;
        
        // Search in SIEM logs
        const logs = document.querySelectorAll('#siem-body tr');
        logs.forEach(row => {
            const text = row.textContent.toLowerCase();
            row.style.display = text.includes(term) ? '' : 'none';
        });
        
        // If searching and not on SIEM tab, maybe show a hint
        if (term.length > 2) {
            console.log("Searching for:", term);
        }
    });
}

// --- Upload Logic (Improved) ---
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');

if (dropZone && fileInput) {
    dropZone.addEventListener('click', () => fileInput.click());
    
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length > 0) handleFiles(e.target.files);
    });

    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.style.borderColor = 'var(--accent-blue)';
        dropZone.style.background = 'rgba(0,210,255,0.05)';
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.style.borderColor = 'var(--border-color)';
        dropZone.style.background = 'transparent';
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.style.borderColor = 'var(--border-color)';
        dropZone.style.background = 'transparent';
        handleFiles(e.dataTransfer.files);
    });
}

function handleFiles(files) {
    if (files.length > 0) {
        analyzeFile(files[0]);
        if (fileInput) fileInput.value = '';
    }
}

// --- Real File Analysis Engine ---
async function analyzeFile(file) {
    // Switch to Static Analysis tab
    document.querySelector('[data-tab="static"]').click();

    const mVals = document.querySelectorAll('.m-val');
    if (mVals[0]) mVals[0].textContent = file.name;
    if (mVals[2]) mVals[2].textContent = file.name.split('.').pop().toUpperCase() || 'UNKNOWN';
    if (mVals[3]) mVals[3].textContent = (file.size / 1024).toFixed(2) + ' KB';

    // Real SHA-256
    const arrayBuffer = await file.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
    const hashHex = Array.from(new Uint8Array(hashBuffer))
        .map(b => b.toString(16).padStart(2, '0')).join('');
    if (mVals[1]) {
        const vtUrl = `https://www.virustotal.com/gui/file/${hashHex}`;
        mVals[1].innerHTML = `<a href="${vtUrl}" target="_blank" title="VirusTotal'da Ara" style="color:var(--accent-blue);text-decoration:none;font-family:'JetBrains Mono',monospace;font-size:10px;word-break:break-all;">${hashHex} <span style="color:#0af;font-size:9px;">[VT ↗]</span></a>`;
    }

    // Real Shannon Entropy
    const uint8 = new Uint8Array(arrayBuffer);
    const freq = new Array(256).fill(0);
    for (let byte of uint8) freq[byte]++;
    let entropy = 0;
    for (let f of freq) {
        if (f > 0) {
            const p = f / uint8.length;
            entropy -= p * Math.log2(p);
        }
    }

    // Entropy bars (32 chunks)
    const entropyViz = document.getElementById('entropy-viz');
    if (entropyViz) {
        entropyViz.innerHTML = '';
        const chunkSize = Math.max(1, Math.ceil(uint8.length / 32));
        for (let i = 0; i < 32; i++) {
            const chunk = uint8.slice(i * chunkSize, (i + 1) * chunkSize);
            if (chunk.length === 0) break;
            const cf = new Array(256).fill(0);
            for (let b of chunk) cf[b]++;
            let ce = 0;
            for (let f of cf) {
                if (f > 0) { const p = f / chunk.length; ce -= p * Math.log2(p); }
            }
            const bar = document.createElement('div');
            bar.className = 'entropy-bar';
            const h = (ce / 8) * 100;
            bar.style.height = h + '%';
            bar.style.background = h > 70 ? 'var(--accent-red)' : 'var(--accent-blue)';
            entropyViz.appendChild(bar);
        }
    }

    // Real ASCII string extraction
    const stringsList = document.getElementById('strings-list');
    if (stringsList) {
        stringsList.innerHTML = '';
        let found = 0;
        let cur = '';
        for (let i = 0; i < Math.min(uint8.length, 50000); i++) {
            const c = uint8[i];
            if (c >= 32 && c <= 126) {
                cur += String.fromCharCode(c);
            } else {
                if (cur.length >= 4) {
                    const p = document.createElement('p');
                    p.textContent = cur;
                    stringsList.appendChild(p);
                    found++;
                }
                cur = '';
            }
            if (found >= 100) break;
        }
        if (found === 0) stringsList.innerHTML = '<p>Okunabilir string bulunamadı.</p>';
    }

    // MITRE - detect based on real heuristics
    const detectedTactics = [];
    const nameLower = file.name.toLowerCase();
    if (entropy > 7) detectedTactics.push('Defense Evasion'); // High entropy = packed/encrypted
    if (nameLower.includes('setup') || nameLower.includes('install')) detectedTactics.push('Initial Access');
    if (nameLower.includes('reg') || nameLower.includes('run')) detectedTactics.push('Persistence');
    if (nameLower.includes('crack') || nameLower.includes('hack')) {
        detectedTactics.push('Execution', 'Defense Evasion', 'Discovery');
    }
    renderMitre(detectedTactics);

    // Log the scan
    const riskLevel = entropy > 6.5 ? 'HIGH' : (entropy > 5 ? 'MEDIUM' : 'LOW');
    addLog(`Dosya Analizi: ${file.name}`, 'SCAN', riskLevel, 'Tamamlandı');

    // Store base result first
    lastScanResult = {
        filename: file.name,
        sha256: hashHex,
        size_bytes: file.size,
        size_kb: (file.size / 1024).toFixed(2),
        entropy: entropy.toFixed(4),
        timestamp: new Date().toLocaleString(),
        detected_mitre_tactics: detectedTactics,
        status: 'ANALYZED',
        heuristic: null
    };

    const btn = document.getElementById('btn-download');
    if (btn) btn.style.display = 'flex';
    const btnPdf = document.getElementById('btn-pdf');
    if (btnPdf) btnPdf.style.display = 'flex';
    if (window.lucide) window.lucide.createIcons();

    // === BACKEND HEURISTIC SCAN ===
    // Upload file to backend for server-side keyword detection
    const formData = new FormData();
    formData.append('file', file);
    try {
        const scanRes = await fetch('/api/scan_upload', { method: 'POST', body: formData });
        if (scanRes.ok) {
            const scanData = await scanRes.json();
            lastScanResult.heuristic = scanData;
            // Render heuristic results below strings
            renderHeuristicResults(scanData);
        }
    } catch(e) { /* backend offline, frontend analysis is enough */ }
}

function renderHeuristicResults(scanData) {
    const stringsList = document.getElementById('strings-list');
    if (!stringsList || !scanData) return;

    const heuristic = (scanData.reports || []).find(r => r.type === 'Heuristic Engine');
    const peHeader  = (scanData.reports || []).find(r => r.type === 'PE Header Analysis');
    const signature = (scanData.reports || []).find(r => r.type === 'Signature Detection');
    const yaraRes   = (scanData.reports || []).find(r => r.type === 'YARA Engine');

    // --- YARA Results Block ---
    if (yaraRes && yaraRes.count > 0) {
        const yaraDiv = document.createElement('div');
        yaraDiv.style.cssText = `margin-top:16px;padding:12px;background:rgba(255,200,0,0.1);border-radius:6px;border:1px solid #ffc800;`;
        yaraDiv.innerHTML = `
            <div style="font-weight:bold;color:#ffc800;font-size:11px;margin-bottom:8px;letter-spacing:0.1em;">
                🛡️ YARA KURAL EŞLEŞMESİ
            </div>
            ${yaraRes.matches.map(m => `<div style="color:white;font-size:12px;font-weight:bold;margin-bottom:4px;">🎯 ${m}</div>`).join('')}
            <div style="color:#aaa;font-size:10px;">Tespit Edilen Kalıplar: ${yaraRes.count}</div>
        `;
        stringsList.appendChild(yaraDiv);
    }

    // --- Signature Detection Block ---
    if (signature && signature.match_found) {
        const sigDiv = document.createElement('div');
        sigDiv.style.cssText = `margin-top:16px;padding:12px;background:rgba(255,62,62,0.15);border-radius:6px;border:1px solid #ff3e3e;box-shadow: 0 0 15px rgba(255,62,62,0.3);`;
        sigDiv.innerHTML = `
            <div style="font-weight:bold;color:#ff3e3e;font-size:12px;margin-bottom:8px;letter-spacing:0.1em;display:flex;align-items:center;gap:8px;">
                <i data-lucide="shield-alert"></i> 🚨 İMZA EŞLEŞMESİ (ZARARLI)
            </div>
            <div style="color:white;font-size:14px;font-weight:bold;margin-bottom:4px;">${signature.threat_name}</div>
            <div style="color:#aaa;font-size:10px;">Yöntem: ${signature.method}</div>
        `;
        stringsList.appendChild(sigDiv);
        if (window.lucide) window.lucide.createIcons();
    }

    // --- Heuristic Results Block ---
    if (heuristic) {
        const detected = heuristic.detected_strings || [];
        const score = heuristic.threat_score || 0;
        const risk = heuristic.risk_level || 'LOW';
        const riskColors = { CRITICAL: '#ff3e3e', HIGH: 'orange', MEDIUM: '#ffc800', LOW: '#00ffaa' };
        const color = riskColors[risk] || '#00ffaa';

        const hDiv = document.createElement('div');
        hDiv.style.cssText = `margin-top:16px;padding:12px;background:rgba(255,255,255,0.03);border-radius:6px;border-left:3px solid ${color};`;
        hDiv.innerHTML = `
            <div style="font-weight:bold;color:${color};font-size:11px;margin-bottom:8px;letter-spacing:0.1em;">
                ⚠ BACKEND HEURİSTİK MOTORU | Risk: ${risk} (Skor: ${score}/100)
            </div>
            ${detected.length > 0
                ? detected.map(s => `<div style="padding:3px 0;font-family:'JetBrains Mono',monospace;font-size:11px;color:#ff8c00;">⛔ ${s}</div>`).join('')
                : `<div style="color:#00ffaa;font-size:11px;">✅ Şüpheli string bulunamadı.</div>`
            }
        `;
        stringsList.appendChild(hDiv);
    }

    // --- PE Header Block ---
    if (peHeader && peHeader.is_pe) {
        const peDiv = document.createElement('div');
        peDiv.style.cssText = `margin-top:12px;padding:12px;background:rgba(0,210,255,0.04);border-radius:6px;border-left:3px solid var(--accent-blue);`;
        const susImports = peHeader.suspicious_imports || [];
        peDiv.innerHTML = `
            <div style="font-weight:bold;color:var(--accent-blue);font-size:11px;margin-bottom:8px;letter-spacing:0.1em;">
                🔬 PE HEADER ANALİZİ
            </div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;font-size:11px;font-family:'JetBrains Mono',monospace;margin-bottom:8px;">
                <span style="color:#666;">Mimari:</span><span style="color:#ccc;">${peHeader.machine || 'N/A'}</span>
                <span style="color:#666;">Derleme Tarihi:</span><span style="color:#ccc;">${peHeader.compile_time || 'N/A'}</span>
                <span style="color:#666;">Section'lar:</span><span style="color:#ccc;">${(peHeader.sections || []).join(', ') || 'N/A'}</span>
                <span style="color:#666;">DLL Import'ları:</span><span style="color:#ccc;">${(peHeader.imports || []).join(', ') || 'Yok'}</span>
            </div>
            ${susImports.length > 0 ? `
                <div style="color:orange;font-size:11px;font-weight:bold;margin-bottom:4px;">⚠ Tehlikeli API Çağrıları:</div>
                ${susImports.map(s => `<div style="color:#ff8c00;font-size:11px;font-family:'JetBrains Mono',monospace;">⛔ ${s}</div>`).join('')}
            ` : `<div style="color:#00ffaa;font-size:11px;">✅ Tehlikeli API import'u bulunamadı.</div>`}
        `;
        stringsList.appendChild(peDiv);
    }

    // --- VirusTotal Query Button ---
    if (lastScanResult && lastScanResult.sha256) {
        const vtDiv = document.createElement('div');
        vtDiv.style.cssText = `margin-top:12px;`;
        vtDiv.innerHTML = `
            <button id="btn-vt-check" style="background:linear-gradient(135deg,#1a6cff,#0047cc);color:white;border:none;padding:10px 20px;border-radius:4px;cursor:pointer;font-weight:bold;font-size:12px;width:100%;display:flex;align-items:center;justify-content:center;gap:8px;transition:0.3s;">
                🦠 VirusTotal'da Sorgula (${lastScanResult.sha256.slice(0,12)}...)
            </button>
            <div id="vt-result" style="margin-top:8px;"></div>
        `;
        stringsList.appendChild(vtDiv);

        document.getElementById('btn-vt-check').addEventListener('click', async () => {
            const vtResult = document.getElementById('vt-result');
            vtResult.innerHTML = `<span style="color:#aaa;font-size:11px;">⏳ VirusTotal sorgulanıyor...</span>`;
            try {
                const res = await fetch('/api/virustotal', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ hash: lastScanResult.sha256 })
                });
                const data = await res.json();
                if (data.error) {
                    vtResult.innerHTML = `
                        <div style="padding:10px;background:rgba(255,200,0,0.1);border-radius:4px;border-left:3px solid #ffc800;font-size:11px;">
                            ⚠ ${data.error}<br>
                            <a href="https://www.virustotal.com/gui/join-us" target="_blank" style="color:#00d2ff;">Ücretsiz API key al →</a><br>
                            <span style="color:#666;">Key aldıktan sonra proje klasörüne <b>vt_api_key.txt</b> dosyası oluşturup key'i yapıştır.</span>
                        </div>`;
                } else {
                    const vColors = { MALICIOUS: '#ff3e3e', SUSPICIOUS: 'orange', CLEAN: '#00ffaa' };
                    const vc = vColors[data.verdict] || '#ccc';
                    vtResult.innerHTML = `
                        <div style="padding:10px;background:rgba(255,255,255,0.03);border-radius:4px;border-left:3px solid ${vc};font-size:11px;">
                            <span style="color:${vc};font-weight:bold;font-size:13px;">${data.verdict}</span><br>
                            <span style="color:#aaa;">${data.malicious} / ${data.total_engines} antivirüs tespit etti</span><br>
                            <a href="${data.vt_link}" target="_blank" style="color:#00d2ff;">Tam raporu VirusTotal'da gör →</a>
                        </div>`;
                    addLog(`VT Sorgusu: ${data.verdict} (${data.malicious}/${data.total_engines})`, 'THREAT_INTEL', data.verdict === 'MALICIOUS' ? 'CRITICAL' : 'LOW', data.verdict);
                }
            } catch(e) {
                vtResult.innerHTML = `<span style="color:#ff3e3e;font-size:11px;">Bağlantı hatası: Backend çalışıyor mu?</span>`;
            }
        });
    }
}


// --- PDF Report Generation ---
const pdfBtn = document.getElementById('btn-pdf');
if (pdfBtn) {
    pdfBtn.addEventListener('click', () => {
        if (!lastScanResult || !window.jspdf) return;
        const { jsPDF } = window.jspdf;
        const doc = new jsPDF();

        // Header
        doc.setFillColor(10, 10, 30);
        doc.rect(0, 0, 210, 30, 'F');
        doc.setTextColor(0, 210, 255);
        doc.setFontSize(18);
        doc.setFont('helvetica', 'bold');
        doc.text('VIPER SENTINEL', 15, 14);
        doc.setFontSize(10);
        doc.setTextColor(150, 150, 150);
        doc.text('OOP Defensive Analysis Report', 15, 22);
        doc.text(`Generated: ${new Date().toLocaleString()}`, 120, 22);

        // Report Body
        doc.setTextColor(30, 30, 30);
        doc.setFontSize(13);
        doc.setFont('helvetica', 'bold');
        doc.text('FILE ANALYSIS REPORT', 15, 42);

        doc.setFontSize(10);
        doc.setFont('helvetica', 'normal');
        const lines = [
            ['Filename', lastScanResult.filename],
            ['SHA-256', lastScanResult.sha256],
            ['File Size', `${lastScanResult.size_kb} KB`],
            ['Shannon Entropy', lastScanResult.entropy],
            ['Analysis Date', lastScanResult.timestamp],
            ['Status', lastScanResult.status],
        ];

        let y = 52;
        lines.forEach(([label, val]) => {
            doc.setFont('helvetica', 'bold');
            doc.setTextColor(0, 100, 150);
            doc.text(`${label}:`, 15, y);
            doc.setFont('helvetica', 'normal');
            doc.setTextColor(30, 30, 30);
            doc.text(String(val), 60, y, { maxWidth: 135 });
            y += 10;
        });

        // MITRE Tactics
        if (lastScanResult.detected_mitre_tactics && lastScanResult.detected_mitre_tactics.length > 0) {
            y += 5;
            doc.setFont('helvetica', 'bold');
            doc.setTextColor(200, 0, 0);
            doc.text('MITRE ATT&CK Detected Tactics:', 15, y);
            y += 8;
            doc.setFont('helvetica', 'normal');
            doc.setTextColor(30, 30, 30);
            lastScanResult.detected_mitre_tactics.forEach(t => {
                doc.text(`• ${t}`, 20, y);
                y += 7;
            });
        }

        // Footer
        doc.setFillColor(10, 10, 30);
        doc.rect(0, 280, 210, 20, 'F');
        doc.setTextColor(100, 100, 100);
        doc.setFontSize(8);
        doc.text('VIPER SENTINEL | Defensive Malware Analysis Platform | OOP Architecture', 15, 290);

        doc.save(`ViperSentinel_Report_${lastScanResult.filename}.pdf`);
        addLog(`PDF Raporu İndirildi: ${lastScanResult.filename}`, 'REPORT', 'LOW', 'Tamamlandı');
    });
}

// --- Download JSON Report ---
const downloadBtn = document.getElementById('btn-download');
if (downloadBtn) {
    downloadBtn.addEventListener('click', () => {
        if (!lastScanResult) {
            showNotification('İndirilecek analiz verisi yok. Önce bir dosya tarayın.', 'error');
            return;
        }
        const blob = new Blob([JSON.stringify(lastScanResult, null, 4)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ViperSentinel_Report_${lastScanResult.filename}_${Date.now()}.json`;
        a.click();
        URL.revokeObjectURL(url);
        showNotification('JSON Raporu İndirildi', 'success');
    });
}

// --- Dynamic Styles ---
const style = document.createElement('style');
style.textContent = `
    .entropy-viz { display: flex; align-items: flex-end; gap: 2px; height: 150px; background: rgba(0,0,0,0.2); padding: 10px; border-radius: 8px; }
    .entropy-bar { flex: 1; min-width: 4px; transition: height 0.5s; }
    .sev-badge { padding: 3px 8px; border-radius: 4px; font-size: 10px; font-weight: 800; letter-spacing: 0.05em; }
    .sev-badge.critical { background: rgba(255,62,62,0.2); color: #ff3e3e; border: 1px solid #ff3e3e; }
    .sev-badge.high { background: rgba(255,165,0,0.2); color: orange; border: 1px solid orange; }
    .sev-badge.medium { background: rgba(255,200,0,0.2); color: #ffc800; border: 1px solid #ffc800; }
    .sev-badge.low { background: rgba(0,255,170,0.2); color: #00ffaa; border: 1px solid #00ffaa; }
    .sev-badge.info { background: rgba(0,210,255,0.2); color: #00d2ff; border: 1px solid #00d2ff; }
    .p-item { display: flex; justify-content: space-between; align-items: center; padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.05); font-family: 'JetBrains Mono', monospace; font-size: 12px; }
    .p-name { color: var(--accent-blue); font-weight: bold; }
    .p-pid { color: #555; }
    .p-mem { color: var(--accent-red); }
    .btn-primary { background: var(--accent-blue); color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; display: flex; align-items: center; gap: 8px; font-weight: bold; transition: 0.3s; width: 100%; justify-content: center; }
    .btn-primary:hover { filter: brightness(1.3); }
    .mitre-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; margin-top: 15px; }
    .mitre-item { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); padding: 12px 10px; border-radius: 6px; text-align: center; transition: 0.3s; }
    .mitre-item h4 { font-size: 10px; color: var(--accent-blue); margin-bottom: 5px; text-transform: uppercase; letter-spacing: 0.05em; }
    .mitre-item p { font-size: 11px; color: #666; margin: 0; }
    .mitre-item.detected { background: rgba(255,62,62,0.15); border-color: var(--accent-red); box-shadow: 0 0 12px rgba(255,62,62,0.2); animation: pulse-red 1.5s ease-in-out; }
    .mitre-item.detected h4 { color: var(--accent-red); }
    @keyframes pulse-red { 0%,100% { box-shadow: 0 0 12px rgba(255,62,62,0.2); } 50% { box-shadow: 0 0 24px rgba(255,62,62,0.5); } }
    .tree-container { padding: 15px; }
    .tree-node { display: flex; align-items: center; gap: 10px; padding: 8px 12px; background: rgba(255,255,255,0.03); border-radius: 4px; margin-bottom: 4px; width: fit-content; font-family: 'JetBrains Mono', monospace; font-size: 12px; }
    .tree-node.parent { border-left: 3px solid var(--accent-blue); }
    .tree-node.child { margin-left: 28px; border-left: 3px solid rgba(255,255,255,0.2); position: relative; }
    .tree-node.child::before { content: ""; position: absolute; left: -15px; top: 50%; width: 12px; height: 1px; background: rgba(255,255,255,0.15); }
    .node-name { color: #ccc; }
    .empty { text-align: center; color: #444; padding: 20px; }
    #drop-zone { cursor: pointer; }
    #drop-zone:hover { border-color: var(--accent-blue) !important; background: rgba(0,210,255,0.03) !important; }
`;
document.head.appendChild(style);

// --- Risk Gauge Logic ---
function updateRiskGauge(score, level) {
    const gaugeScore = document.getElementById('gauge-score');
    const gaugeLevel = document.getElementById('gauge-level');
    const gaugeArc = document.getElementById('gauge-arc');
    
    if (gaugeScore) gaugeScore.textContent = score;
    if (gaugeLevel) gaugeLevel.textContent = level;
    if (gaugeArc) {
        const offset = 251 - (251 * (score / 100));
        gaugeArc.style.strokeDashoffset = offset;
        const colors = { CRITICAL: '#ff3e3e', HIGH: 'orange', MEDIUM: '#ffc800', LOW: '#00d2ff' };
        gaugeArc.style.stroke = colors[level] || '#00d2ff';
    }
}

// --- Initialize ---
renderMitre();
setInterval(pollStatus, 3000);
pollStatus();
if (window.lucide) lucide.createIcons();
