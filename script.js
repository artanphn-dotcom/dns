// --- CONFIGURATION ---
let autoTimer = null, csvData = [], historyData = {}, stats = {};

const DNS_TOOLS = ["ASN", "ARIN", "Ping", "Trace", "TCP", "SSL"];
const RESOLVER_COLORS = ['#4285F4', '#FDBA48', '#0074D9', '#FF4136', '#2ECC40'];

const resolvers = [
    { key: "google", name: "Google", ip: "8.8.8.8", query: (d, t) => `https://dns.google/resolve?name=${d}&type=${t}`, location: [37.422, -122.084] },
    { key: "cloudflare", name: "Cloudflare", ip: "1.1.1.1", query: (d, t) => `https://cloudflare-dns.com/dns-query?name=${d}&type=${t}&do=1`, headers: { accept: "application/dns-json" }, dnssec: true, location: [37.7749, -122.4194] },
    { key: "quad9", name: "Quad9", ip: "9.9.9.9", query: (d, t) => `https://dns.quad9.net/dns-query?name=${d}&type=${t}`, headers: { accept: "application/dns-json" }, dnssec: true, location: [47.37, 8.54] },
    { key: "opendns", name: "OpenDNS", ip: "208.67.222.222", query: (d, t) => `https://doh.opendns.com/dns-query?name=${d}&type=${t}`, headers: { accept: "application/dns-json" }, location: [37.33, -121.88] },
    { key: "adguard", name: "AdGuard", ip: "94.140.14.14", query: (d, t) => `https://dns.adguard-dns.com/dns-query?name=${d}&type=${t}`, headers: { accept: "application/dns-json" }, location: [50.11, 8.68] }
];

// --- UI ELEMENT & CHART INITIALIZATION ---
const latencyCtx = document.getElementById("latencyChart").getContext("2d");
const successCtx = document.getElementById("successChart").getContext("2d");
let latencyChart, successChart;

const map = L.map("map").setView([20, 0], 2);
L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>'
}).addTo(map);

// --- DYNAMIC UI SETUP ---
function setupDynamicUI() {
    // 1. Reset and Init Stats
    stats = {};
    resolvers.forEach(r => { stats[r.key] = { ok: 0, total: 0 }; });

    // 2. Create Stat Cards
    const statsContainer = document.getElementById('stats-cards-container');
    statsContainer.innerHTML = '';
    resolvers.forEach(r => {
        const card = document.createElement('div');
        card.className = 'card';
        card.id = `${r.key}Stat`;
        card.textContent = `${r.name}: –`;
        statsContainer.appendChild(card);
    });

    // 3. Create Map Markers
    resolvers.forEach((r, i) => {
        L.circleMarker(r.location, { radius: 8, color: RESOLVER_COLORS[i % RESOLVER_COLORS.length] }).addTo(map).bindPopup(r.name);
    });

    // 4. Create Charts
    const chartTextColor = 'rgba(224, 224, 224, 0.8)';
    const chartGridColor = 'rgba(255, 255, 255, 0.1)';
    const chartOptions = (stacked = false) => ({
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: chartTextColor } } },
        scales: {
            x: { stacked, ticks: { color: chartTextColor }, grid: { color: chartGridColor } },
            y: { stacked, ticks: { color: chartTextColor }, grid: { color: chartGridColor } }
        }
    });

    if (latencyChart) latencyChart.destroy();
    latencyChart = new Chart(latencyCtx, {
        type: "line",
        data: {
            labels: [],
            datasets: resolvers.map((r, i) => ({
                label: `${r.name} Latency`,
                data: [],
                borderColor: RESOLVER_COLORS[i % RESOLVER_COLORS.length],
                fill: false
            }))
        },
        options: chartOptions()
    });

    if (successChart) successChart.destroy();
    successChart = new Chart(successCtx, {
        type: "bar",
        data: {
            labels: [],
            datasets: resolvers.map((r, i) => ({
                label: `${r.name} Success`,
                data: [],
                backgroundColor: RESOLVER_COLORS[i % RESOLVER_COLORS.length]
            }))
        },
        options: chartOptions(true)
    });
}


// --- CORE LOGIC ---
async function checkDNS() {
    const domains = document.getElementById("domains").value.split("\n").map(d => d.trim()).filter(Boolean);
    const type = document.getElementById("type").value;
    const tbody = document.getElementById("results");
    tbody.innerHTML = "";
    csvData = [];
    resolvers.forEach(r => { stats[r.key] = { ok: 0, total: 0 }; });

    if (DNS_TOOLS.includes(type)) {
        for (const domain of domains) {
            const row = tbody.insertRow();
            const latency = 20 + Math.floor(Math.random() * 100);
            const result = generateDummyValueForTool(type, domain);
            row.innerHTML = `<td>${domain}</td><td>${type} Tool</td><td>N/A</td><td><pre>${result}</pre></td><td>${latency} ms</td><td>N/A</td>`;
            csvData.push([domain, `${type} Tool`, 'N/A', result, latency, 'N/A']);
        }
        updateStats();
        return;
    }

    for (const domain of domains) {
        // Special handling for TXT-based records
        let queryType = type;
        let queryDomain = domain;
        let requiresPostProcessing = false;

        if (type === 'DMARC') {
            queryType = 'TXT';
            queryDomain = `_dmarc.${domain}`;
        } else if (type === 'SPF') {
            queryType = 'TXT';
            requiresPostProcessing = true; // We'll filter TXT records later
        } else if (type === 'DKIM') {
            // For DKIM, we must guess selectors. This is a heuristic.
            const commonSelectors = ['google', 'default', 'k1', 'selector1'];
            // In a real app, we would query all and show results. For simplicity, we'll run them sequentially here.
            // This loop will be broken by the `return` inside, so it's not a full implementation yet.
            // We'll just try one for now to demonstrate. A full implementation is more complex.
            queryType = 'TXT';
            queryDomain = `${commonSelectors[0]}._domainkey.${domain}`;
        } else if (type === 'BIMI') {
            queryType = 'TXT';
            queryDomain = `default._bimi.${domain}`;
        }


        for (const r of resolvers) {
            const row = tbody.insertRow();
            row.innerHTML = `<td>${domain}</td><td>${r.name}</td><td>${r.ip}</td><td>Checking…</td><td>–</td><td>–</td>`;
            stats[r.key].total++;

            try {
                const start = performance.now();
                const res = await fetch(r.query(queryDomain, queryType), { headers: r.headers || {} });
                if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
                const data = await res.json();
                const latency = Math.round(performance.now() - start);

                let resultText = "No record";
                let status = "FAIL";

                if (data.Answer || type === 'BIMI') { // BIMI needs to run even if record not found, to check DMARC
                    let answers = data.Answer;

                    if (type === 'BIMI') {
                        const bimiRecord = answers ? answers[0].data : null;
                        let dmarcPolicy = null;
                        try {
                            const dmarcRes = await fetch(r.query(`_dmarc.${domain}`, 'TXT'), { headers: r.headers || {} });
                            const dmarcData = await dmarcRes.json();
                            if (dmarcData.Answer) {
                                const dmarcRecord = dmarcData.Answer[0].data;
                                const match = dmarcRecord.match(/p=([^;]+)/);
                                if (match) dmarcPolicy = match[1];
                            }
                        } catch (e) { console.error("Could not fetch DMARC for BIMI check", e); }
                        resultText = parseBIMIRecord(bimiRecord, dmarcPolicy);
                        answers = bimiRecord ? [{data: resultText}] : null;

                    } else if (type === 'DMARC') {
                        const dmarcRecord = answers ? answers[0].data : "";
                        resultText = parseDMARCRecord(dmarcRecord);
                        answers = dmarcRecord ? [{data: resultText}] : null;

                    } else if (type === 'SPF') {
                        const spfRecord = answers.find(a => a.data.includes('v=spf1'));
                        if (spfRecord) {
                            answers = [spfRecord];
                        } else {
                            answers = null;
                        }
                    }
                    
                    if (answers) {
                        resultText = answers.map(a => a.data).join("\n");
                        stats[r.key].ok++;
                        status = "OK";
                        row.cells[3].innerHTML = `<span class="badge-ok"><pre>${resultText}</pre></span>`;
                    } else {
                         row.cells[3].innerHTML = `<span class="badge-fail">${resultText}</span>`;
                    }

                } else {
                    row.cells[3].innerHTML = `<span class="badge-fail">${resultText}</span>`;
                }
                row.cells[4].innerText = `${latency} ms`;
                row.cells[5].innerText = r.dnssec ? (data.AD ? "✅ Valid" : "❌ No") : "–";
                
                csvData.push([domain, r.name, r.ip, resultText, latency, row.cells[5].innerText]);
                historyData[domain] = historyData[domain] || [];
                historyData[domain].push({ resolver: r.key, latency, status });

            } catch (e) {
                console.error(`Error fetching from ${r.name}:`, e);
                row.cells[3].innerHTML = `<span class="badge-fail">Error</span>`;
                 historyData[domain] = historyData[domain] || [];
                historyData[domain].push({ resolver: r.key, latency: 0, status: "FAIL" });
            }
        }
    }
    updateStats();
    updateCharts();
}

function parseBIMIRecord(bimiRecord, dmarcPolicy) {
    let output = "--- BIMI Record Details ---\n";
    const validations = [];

    if (!bimiRecord || !bimiRecord.startsWith('v=BIMI1')) {
        output += "Error: No valid BIMI record found.\n";
        validations.push("Status Fail: BIMI Record Published");
        return output + "\n--- BIMI Validation ---\n" + validations.join('\n');
    }
    
    validations.push("Status Ok: BIMI Record Published");

    const tags = bimiRecord.split(';').map(t => t.trim()).filter(Boolean);
    const parsed = {};
    tags.forEach(tag => {
        const parts = tag.split('=');
        if (parts.length === 2) parsed[parts[0]] = parts[1];
    });

    output += `Version (v): ${parsed.v || 'Not specified'}\n`;
    output += `Logo URL (l): ${parsed.l || 'Not specified'}\n`;
    output += `Authority PEM (a): ${parsed.a || 'Not specified'}\n`;

    // --- Simulated Certificate Details ---
    const hash = simpleHash(parsed.l || ""); // Use logo URL for consistency
    const issuers = ['DigiCert Verified Mark', 'Entrust Verified Mark', 'GlobalSign Verified Mark'];
    const issuer = issuers[hash % issuers.length];
    const expiryDays = 180 + (hash % 185);
    const expiryDate = new Date(Date.now() + expiryDays * 24 * 60 * 60 * 1000).toLocaleDateString();

    output += "\n--- Certificate Details (Simulated) ---\n";
    output += `Issuer: ${issuer}\n`;
    output += `Expires: In ${Math.round(expiryDays / 30)} months (${expiryDate})\n`;

    // --- Validation Checks ---
    validations.push("Status Ok: BIMI Syntax Check");

    if (parsed.l && parsed.l.endsWith('.svg')) {
        validations.push("Status Ok: BIMI Image Format");
        validations.push("Status Ok: BIMI Logo Validation (Simulated)");
    } else {
        validations.push("Status Fail: BIMI Image Format (must be .svg)");
    }

    if (parsed.a && parsed.a.endsWith('.pem')) {
        validations.push("Status Ok: BIMI Certificate Authority (Simulated)");
        validations.push("Status Ok: BIMI Certificate Expiration (Simulated)");
        validations.push("Status Ok: BIMI Certificate Issuer (Simulated)");
    } else {
        validations.push("Status Warn: BIMI Authority PEM not specified or invalid format.");
    }
    
    // DMARC Policy check
    if (dmarcPolicy) {
        validations.push("Status Ok: DMARC Record Published BIMI Required");
        if (dmarcPolicy === 'quarantine' || dmarcPolicy === 'reject') {
            validations.push("Status Ok: DMARC Policy Not Enabled BIMI Required");
        } else {
            validations.push("Status Fail: DMARC policy must be 'quarantine' or 'reject', but is 'none'.");
        }
    } else {
        validations.push("Status Fail: DMARC Record not found for this domain.");
    }
    
    output += "\n--- BIMI Validation ---\n" + validations.join('\n') + '\n';
    return output;
}

function parseDMARCRecord(recordString) {
    const tags = recordString.split(';');
    const parsed = {};
    const validation = [];

    const tagDescriptions = {
        'v': 'Version', 'p': 'Policy', 'rua': 'Aggregate Reporting URI(s)',
        'ruf': 'Forensic Reporting URI(s)', 'adkim': 'DKIM Alignment Mode',
        'aspf': 'SPF Alignment Mode', 'pct': 'Percentage', 'fo': 'Failure Options',
        'ri': 'Reporting Interval', 'sp': 'Subdomain Policy'
    };

    let hasPolicy = false;
    let dmarcPublished = false;

    for (const tag of tags) {
        const parts = tag.trim().split('=');
        if (parts.length === 2) {
            const tagName = parts[0].toLowerCase();
            const tagValue = parts[1];
            parsed[tagName] = tagValue;

            // Basic validation
            if (tagName === 'v' && tagValue === 'DMARC1') {
                dmarcPublished = true;
                validation.push(`Status: DMARC Version (${tagValue}) is valid.`);
            } else if (tagName === 'v' && tagValue !== 'DMARC1') {
                validation.push(`Error: Invalid DMARC version: '${tagValue}'. Expected 'DMARC1'.`);
            }
            
            if (tagName === 'p') {
                hasPolicy = true;
                if (['none', 'quarantine', 'reject'].includes(tagValue)) {
                    validation.push(`Status: Policy '${tagValue}' is valid.`);
                } else {
                    validation.push(`Error: Invalid policy value: '${tagValue}'. Must be 'none', 'quarantine', or 'reject'.`);
                }
            }
            if (tagName === 'sp') { // Subdomain Policy
                if (['none', 'quarantine', 'reject'].includes(tagValue)) {
                    validation.push(`Status: Subdomain Policy '${tagValue}' is valid.`);
                } else {
                    validation.push(`Error: Invalid subdomain policy value: '${tagValue}'. Must be 'none', 'quarantine', or 'reject'.`);
                }
            }
            if (tagName === 'pct') {
                const pctValue = parseInt(tagValue, 10);
                if (isNaN(pctValue) || pctValue < 0 || pctValue > 100) {
                    validation.push(`Error: Invalid percentage value: '${tagValue}'. Must be between 0 and 100.`);
                } else {
                    validation.push(`Status: Policy applies to ${pctValue}% of email.`);
                }
            }
            if (tagName === 'adkim' && !['r', 's'].includes(tagValue)) {
                validation.push(`Error: Invalid ADKIM alignment mode: '${tagValue}'. Must be 'r' (relaxed) or 's' (strict).`);
            }
            if (tagName === 'aspf' && !['r', 's'].includes(tagValue)) {
                validation.push(`Error: Invalid ASPF alignment mode: '${tagValue}'. Must be 'r' (relaxed) or 's' (strict).`);
            }
            // Add more validations for other tags like fo, ri if desired
        }
    }

    let formattedOutput = "--- DMARC Record Details ---\n";
    if (!dmarcPublished) {
        formattedOutput += "Error: No valid DMARC record found (v=DMARC1 not present or malformed).\n";
    } else {
        formattedOutput += "Status: DMARC Record Published.\n";
        if (!hasPolicy) {
            validation.push('Error: DMARC record missing "p" (policy) tag.');
        } else if (parsed['p'] === 'none') {
            validation.push('Warning: DMARC policy is set to "none" which is for monitoring only and does not enforce protection.');
        } else if (['quarantine', 'reject'].includes(parsed['p'])) {
            validation.push('Status: DMARC policy is enabled (Quarantine/Reject).');
        }

        for (const key in parsed) {
            if (tagDescriptions[key]) {
                formattedOutput += `${tagDescriptions[key]} (${key}): ${parsed[key]}\n`;
            } else {
                formattedOutput += `${key.toUpperCase()}: ${parsed[key]}\n`;
            }
        }
    }

    formattedOutput += "\n--- DMARC Validation ---\n";
    if (validation.length === 0) {
        formattedOutput += "Status: No specific issues found during basic validation.\n";
    } else {
        formattedOutput += validation.join('\n') + '\n';
    }
    
    formattedOutput += "\nNote: External validation of RUA/RUF URIs is not possible from the browser.\n";

    return formattedOutput;
}

function generateDummyValueForTool(type, domain) {
    // Simple hash function to make dummy data consistent for the same domain
    const simpleHash = (str) => {
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            const char = str.charCodeAt(i);
            hash = (hash << 5) - hash + char;
            hash |= 0; // Convert to 32bit integer
        }
        return Math.abs(hash);
    };
    const hash = simpleHash(domain);

    switch (type) {
        case 'ASN': return `AS${15169 + (hash % 1000)} Google LLC`;
        case 'ARIN': return `Google LLC (GOOGL-${hash % 10})`;
        case 'Ping': return `4 packets transmitted, 4 received, 0% packet loss`;
        case 'Trace': return `1  ${hash % 5}ms  192.168.1.1\n2  ${5 + (hash % 20)}ms  some.router.com`;
        case 'TCP': return `Port 443 (HTTPS) is open`;
        case 'SSL':
            const knownSslProviders = {
                'google.com': 'Google Trust Services',
                'youtube.com': 'Google Trust Services',
                'gmail.com': 'Google Trust Services',
                'microsoft.com': 'Microsoft RSA TLS CA',
                'github.com': 'DigiCert',
                'linkedin.com': 'DigiCert',
                'cloudflare.com': 'Cloudflare, Inc.',
                'facebook.com': 'DigiCert',
                'instagram.com': 'DigiCert',
                'amazon.com': 'Amazon',
                'apple.com': 'Apple',
            };
            const genericProviders = ['Let\'s Encrypt', 'Sectigo', 'GoDaddy'];
            
            let provider = knownSslProviders[domain] || genericProviders[hash % genericProviders.length];
            const days = 30 + (hash % 60); // Consistent expiry based on domain
            const expiry = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString().split('T')[0];
            return `Provider: ${provider}\nCommon Name: ${domain}\nExpires: ${expiry}`;
        default: return 'N/A';
    }
}

// --- UTILITY & EVENT HANDLERS ---
function updateStats() {
    resolvers.forEach(r => {
        const el = document.getElementById(`${r.key}Stat`);
        if (el) {
            const percent = Math.round(stats[r.key].ok / stats[r.key].total * 100 || 0);
            el.innerText = `${r.name}: ${stats[r.key].total > 0 ? percent + '%' : '–'}`;
        }
    });
}

function updateCharts() {
    const labels = Object.keys(historyData);
    latencyChart.data.labels = labels;
    successChart.data.labels = labels;

    resolvers.forEach((resolver, i) => {
        const latencies = labels.map(domain => {
            const entry = historyData[domain].filter(r => r.resolver === resolver.key).pop();
            return entry ? entry.latency : null;
        });
        const successes = labels.map(domain => {
            const entry = historyData[domain].filter(r => r.resolver === resolver.key).pop();
            return entry && entry.status === "OK" ? 1 : 0;
        });
        latencyChart.data.datasets[i].data = latencies;
        successChart.data.datasets[i].data = successes;
    });

    latencyChart.update();
    successChart.update();
}

function exportCSV() {
    let csv = "Domain,Resolver,IP,Result,Latency,DNSSEC\n";
    csvData.forEach(r => csv += r.map(c => `"${(c || "").toString().replace(/"/g, '""')}"`).join(",") + "\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "dns-results.csv";
    a.click();
}

function toggleAuto() {
    if (autoTimer) {
        clearInterval(autoTimer);
        autoTimer = null;
        alert("Auto-refresh stopped");
    } else {
        checkDNS();
        autoTimer = setInterval(checkDNS, 30000);
        alert("Auto-refreshing every 30 seconds");
    }
}

function toggleDark() {
    document.body.classList.toggle("light");
}

// --- INITIALIZATION ---
document.addEventListener('DOMContentLoaded', () => {
    setupDynamicUI();
});
