document.addEventListener('DOMContentLoaded', () => {
  let currentScanData = null;

  // Navigation Tab Switching
  const navBtns = document.querySelectorAll('.nav-btn');
  const tabPages = document.querySelectorAll('.tab-page');

  navBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const tabName = btn.getAttribute('data-tab');
      navBtns.forEach(b => b.classList.remove('active'));
      tabPages.forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      document.getElementById(`${tabName}-tab`).classList.add('active');

      if (tabName === 'history') loadScanHistory();
      if (tabName === 'analytics') loadAnalytics();
      if (tabName === 'brands') loadMonitoredBrands();
    });
  });

  // Preset Chips Listener
  const presetChips = document.querySelectorAll('.preset-chip');
  const urlInput = document.getElementById('url-input');

  presetChips.forEach(chip => {
    chip.addEventListener('click', () => {
      urlInput.value = chip.getAttribute('data-url');
      document.getElementById('scan-form').dispatchEvent(new Event('submit'));
    });
  });

  // Handle URL Scan Form Submission
  const scanForm = document.getElementById('scan-form');
  const scanProgress = document.getElementById('scan-progress');
  const resultDashboard = document.getElementById('result-dashboard');

  scanForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const targetUrl = urlInput.value.trim();

    if (!targetUrl) return;

    // Reset view & show progress
    resultDashboard.classList.add('hidden');
    scanProgress.classList.remove('hidden');

    // Animate scanning steps
    await animateSteps();

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: targetUrl })
      });

      const resData = await response.json();

      if (!response.ok || !resData.success) {
        alert(resData.error || 'Failed to scan URL');
        scanProgress.classList.add('hidden');
        return;
      }

      currentScanData = resData.data;
      renderScanResults(currentScanData);
    } catch (err) {
      console.error('Scan API Error:', err);
      alert('Failed to connect to backend scan API.');
    } finally {
      scanProgress.classList.add('hidden');
    }
  });

  async function animateSteps() {
    for (let i = 1; i <= 5; i++) {
      const el = document.getElementById(`step-${i}`);
      if (el) {
        el.classList.add('completed');
        await new Promise(r => setTimeout(r, 120));
      }
    }
  }

  // Render Full Scan Results Card
  function renderScanResults(data) {
    resultDashboard.classList.remove('hidden');

    // 1. Verdict Banner
    const verdictBanner = document.getElementById('verdict-banner');
    const verdictBadge = document.getElementById('verdict-badge');
    const verdictTitle = document.getElementById('verdict-title');
    const recommendationText = document.getElementById('recommendation-text');
    const confidenceVal = document.getElementById('confidence-val');

    verdictBanner.className = `verdict-banner ${data.verdict}`;
    verdictBadge.textContent = data.verdict;
    confidenceVal.textContent = `${data.confidence_score}%`;
    recommendationText.textContent = data.recommendation;

    if (data.verdict === 'DANGEROUS') {
      verdictTitle.textContent = '🚨 DO NOT VISIT THIS WEBSITE!';
    } else if (data.verdict === 'SUSPICIOUS') {
      verdictTitle.textContent = '⚠️ EXERCISE EXTREME CAUTION!';
    } else {
      verdictTitle.textContent = '✅ WEBSITE IS VERIFIED SAFE';
    }

    // 2. Risk Score Dial
    const riskScoreVal = document.getElementById('risk-score-val');
    const gaugeCircle = document.getElementById('gauge-circle');

    riskScoreVal.textContent = data.risk_score;

    let color = '#ef4444'; // Red
    if (data.risk_score < 25) color = '#10b981'; // Green
    else if (data.risk_score < 60) color = '#f59e0b'; // Amber

    gaugeCircle.style.background = `conic-gradient(${color} 0% ${data.risk_score}%, rgba(255, 255, 255, 0.1) ${data.risk_score}% 100%)`;

    // 3. Sub-Metric Progress Bars
    updateBar('bar-lexical', 'val-lexical', data.scores.lexical);
    updateBar('bar-domain', 'val-domain', data.scores.domain);
    updateBar('bar-ssl', 'val-ssl', data.scores.ssl);
    updateBar('bar-content', 'val-content', data.scores.content);

    // 4. Rationale Text
    document.getElementById('deep-rationale-content').innerHTML = formatMarkdown(data.deep_rationale);

    // 5. Threat Indicators Table
    const tbody = document.getElementById('indicators-tbody');
    tbody.innerHTML = '';

    if (data.indicators.length === 0) {
      tbody.innerHTML = `<tr><td colspan="3" style="text-align: center; color: var(--safe-green);">No threat flags or security anomalies detected.</td></tr>`;
    } else {
      data.indicators.forEach(ind => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><code>${ind.rule}</code></td>
          <td><span class="badge ${ind.severity}">${ind.severity}</span></td>
          <td>${ind.text}</td>
        `;
        tbody.appendChild(tr);
      });
    }
  }

  function updateBar(barId, valId, score) {
    const bar = document.getElementById(barId);
    const val = document.getElementById(valId);
    if (bar && val) {
      bar.style.width = `${score}%`;
      val.textContent = `${score}%`;
    }
  }

  function formatMarkdown(text) {
    return text
      .replace(/### (.*)/g, '<h3>$1</h3>')
      .replace(/#### (.*)/g, '<h4>$1</h4>')
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/`(.*?)`/g, '<code>$1</code>')
      .replace(/\n\n/g, '<br><br>');
  }

  // Fetch Scan History
  async function loadScanHistory() {
    const tbody = document.getElementById('history-tbody');
    try {
      const res = await fetch('/api/scans?limit=15');
      const json = await res.json();

      if (!json.success || json.data.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7">No scan history recorded in SQLite database yet.</td></tr>`;
        return;
      }

      tbody.innerHTML = '';
      json.data.forEach(row => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>#${row.id}</td>
          <td style="max-width:250px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;"><code>${row.url}</code></td>
          <td>${row.domain}</td>
          <td><span class="badge ${row.verdict}">${row.verdict}</span></td>
          <td><strong>${row.risk_score} / 100</strong></td>
          <td>${new Date(row.scanned_at).toLocaleString()}</td>
          <td><button class="secondary-btn small view-scan-btn" data-id="${row.id}">View Details</button></td>
        `;
        tbody.appendChild(tr);
      });

      // Bind View Buttons
      document.querySelectorAll('.view-scan-btn').forEach(btn => {
        btn.addEventListener('click', async () => {
          const scanId = btn.getAttribute('data-id');
          const resp = await fetch(`/api/scans/${scanId}`);
          const data = await resp.json();
          if (data.success) {
            document.querySelector('[data-tab="scanner"]').click();
            currentScanData = data.data;
            renderScanResults(currentScanData);
          }
        });
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7">Error loading scan history from database.</td></tr>`;
    }
  }

  document.getElementById('refresh-history-btn').addEventListener('click', loadScanHistory);

  // Fetch Platform Analytics
  async function loadAnalytics() {
    try {
      const res = await fetch('/api/stats');
      const json = await res.json();
      if (json.success) {
        const s = json.stats;
        document.getElementById('stat-total').textContent = s.totalScans;
        document.getElementById('stat-dangerous').textContent = s.dangerousCount;
        document.getElementById('stat-suspicious').textContent = s.suspiciousCount;
        document.getElementById('stat-safe').textContent = s.safeCount;
      }
    } catch (e) {}
  }

  // Fetch Monitored Brands
  async function loadMonitoredBrands() {
    const grid = document.getElementById('brands-grid');
    try {
      const res = await fetch('/api/brands');
      const json = await res.json();
      if (json.success && json.data.length > 0) {
        grid.innerHTML = '';
        json.data.forEach(b => {
          const card = document.createElement('div');
          card.className = 'brand-card';
          card.innerHTML = `
            <h4>${b.brand_name}</h4>
            <p>${b.legitimate_domain}</p>
            <span class="preset-label">${b.category}</span>
          `;
          grid.appendChild(card);
        });
      }
    } catch (e) {}
  }

  // Report Form Listener
  const reportForm = document.getElementById('report-form');
  reportForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!currentScanData) return;

    const user_verdict = document.getElementById('report-verdict').value;
    const comment = document.getElementById('report-comment').value;

    try {
      const res = await fetch('/api/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan_id: currentScanData.id,
          reported_url: currentScanData.url,
          user_verdict,
          comment
        })
      });
      const data = await res.json();
      if (data.success) {
        alert('Thank you! Community feedback recorded into SQLite database.');
        document.getElementById('report-comment').value = '';
      }
    } catch (err) {
      alert('Failed to submit feedback.');
    }
  });

  // Initial load
  loadAnalytics();
});
