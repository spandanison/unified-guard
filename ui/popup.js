const RING_CIRCUMFERENCE = 2 * Math.PI * 34;

let currentReport = null;
let currentMode = 'simple';
let currentTabId = null;

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function sendMsg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
      else resolve(resp || {});
    });
  });
}

function render(report) {
  currentReport = report;
  const ring = document.getElementById('scoreRing');
  const scoreNum = document.getElementById('scoreNum');
  const statusPill = document.getElementById('statusPill');
  const domainLabel = document.getElementById('domainLabel');
  const heroSummary = document.getElementById('heroSummary');
  const confidenceLine = document.getElementById('confidenceLine');
  const qaList = document.getElementById('qaList');
  const findingList = document.getElementById('findingList');
  const findingsCount = document.getElementById('findingsCount');

  if (!report) {
    scoreNum.textContent = '—';
    ring.style.strokeDashoffset = RING_CIRCUMFERENCE;
    ring.style.stroke = '#64748b';
    statusPill.textContent = 'Internal Page';
    statusPill.style.color = '#94a3b8';
    statusPill.style.background = 'rgba(148,163,184,0.12)';
    statusPill.style.borderColor = 'rgba(148,163,184,0.28)';
    domainLabel.textContent = 'Browser Protected Page';
    heroSummary.textContent = 'Extension protection is active on all http:// and https:// websites.';
    confidenceLine.textContent = '';
    qaList.innerHTML = '<div class="empty-state">Open any website to view its live Trust Score.</div>';
    findingList.innerHTML = '';
    findingsCount.textContent = '';
    return;
  }

  const score = report.trustScore ?? 0;
  const offset = RING_CIRCUMFERENCE * (1 - score / 100);
  ring.style.strokeDashoffset = String(offset);
  ring.style.stroke = report.statusColor;
  scoreNum.textContent = String(score);
  scoreNum.style.color = report.statusColor;

  statusPill.textContent = report.statusLabel;
  statusPill.style.color = report.statusColor;
  statusPill.style.background = `${report.statusColor}22`;
  statusPill.style.borderColor = `${report.statusColor}66`;

  domainLabel.textContent = report.domain || report.hostname || report.url;
  heroSummary.textContent = report.summarySimple;
  confidenceLine.textContent = currentMode === 'technical'
    ? `CONF ${report.confidence}% · RISK ${report.riskScore} · ${report.analysisDurationMs}ms · ${report.mitreTechniques.length} ATT&CK`
    : `AI Confidence: ${report.confidence}% · ${report.warningCount} warning(s)`;

  // Render Quick Q&A
  qaList.innerHTML = (report.quickAnswers || []).slice(0, 7).map(item => `
    <div class="qa-item">
      <span class="qa-q">${esc(item.question)}</span>
      <span class="qa-a ${esc(item.status)}">${esc(item.answer)}</span>
    </div>
  `).join('');

  // Render Top Findings
  const list = (report.findings || []).filter(f => currentMode === 'technical' || f.severity !== 'info').slice(0, 5);
  findingsCount.textContent = `${report.warningCount} warn`;
  if (list.length === 0) {
    findingList.innerHTML = '<div class="finding info"><div class="finding-title">No active threats detected</div><div class="finding-desc">All local security engines report clean signals for this page.</div></div>';
  } else {
    findingList.innerHTML = list.map(f => `
      <div class="finding ${esc(f.severity)}">
        <div class="finding-head">
          <span class="finding-title">${esc(f.title)}</span>
          <span class="sev-tag ${esc(f.severity)}">${esc(f.severity)}</span>
        </div>
        <div class="finding-desc">${esc(f.simple)}</div>
        ${currentMode === 'technical' && f.technical ? `<div class="finding-tech">${esc(f.technical)}</div>` : ''}
        ${currentMode === 'technical' && f.mitre ? `<span class="mitre-chip">${esc(f.mitre.id)} · ${esc(f.mitre.name)}</span>` : ''}
      </div>
    `).join('');
  }
}

async function init() {
  const resp = await sendMsg({ type: 'GET_ACTIVE_TAB_REPORT' });
  currentTabId = resp.tabId ?? null;
  if (resp.settings?.viewMode) {
    currentMode = resp.settings.viewMode;
    document.querySelectorAll('#modeToggle button').forEach(b => {
      b.classList.toggle('active', b.dataset.mode === currentMode);
    });
  }
  render(resp.result || null);
}

document.querySelectorAll('#modeToggle button').forEach(btn => {
  btn.addEventListener('click', async () => {
    currentMode = btn.dataset.mode;
    document.querySelectorAll('#modeToggle button').forEach(b => b.classList.toggle('active', b === btn));
    await sendMsg({ type: 'SAVE_SETTINGS', settings: { viewMode: currentMode } });
    render(currentReport);
  });
});

document.getElementById('openDashboardBtn').addEventListener('click', () => {
  sendMsg({ type: 'OPEN_DASHBOARD', hash: '#active' });
  window.close();
});

document.getElementById('settingsBtn').addEventListener('click', () => {
  sendMsg({ type: 'OPEN_DASHBOARD', hash: '#intel' });
  window.close();
});

document.getElementById('rescanBtn').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  btn.textContent = 'Scanning…';
  btn.disabled = true;
  const resp = await sendMsg({ type: 'FORCE_RESCAN_TAB', tabId: currentTabId });
  btn.textContent = 'Rescan';
  btn.disabled = false;
  if (resp.ok && resp.result) render(resp.result);
});

document.getElementById('allowBtn').addEventListener('click', async () => {
  if (!currentReport?.domain) return;
  await sendMsg({ type: 'ADD_TO_LIST', list: 'allow', domain: currentReport.domain });
  const resp = await sendMsg({ type: 'FORCE_RESCAN_TAB', tabId: currentTabId });
  if (resp.ok) render(resp.result);
});

document.getElementById('blockBtn').addEventListener('click', async () => {
  if (!currentReport?.domain) return;
  await sendMsg({ type: 'ADD_TO_LIST', list: 'block', domain: currentReport.domain });
  const resp = await sendMsg({ type: 'FORCE_RESCAN_TAB', tabId: currentTabId });
  if (resp.ok) render(resp.result);
});

init();
