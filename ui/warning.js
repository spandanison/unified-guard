const params = new URLSearchParams(location.search);
const targetUrl = params.get('url') || '';
const score = params.get('score') || '0';
const reason = params.get('reason') || 'Critical cybersecurity threat detected.';
const tabId = Number(params.get('tabId') || 0);

document.getElementById('blockedUrl').textContent = targetUrl;
document.getElementById('blockedScore').textContent = `${score} / 100`;
document.getElementById('reasonText').textContent = reason;

document.getElementById('backBtn').addEventListener('click', () => {
  if (history.length > 2) {
    history.go(-2);
  } else {
    chrome.tabs?.update({ url: 'chrome://newtab' });
  }
});

document.getElementById('dashboardBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'OPEN_DASHBOARD', hash: '#overview' });
});

document.getElementById('proceedBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'BYPASS_WARNING', tabId, url: targetUrl });
});
