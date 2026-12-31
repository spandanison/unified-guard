/**
 * AegisGuard AI — Content Script Analyzer (ISOLATED world).
 * Collects DOM, form, script, iframe, hidden prompt-injection, QR, privacy,
 * and runtime hook signals, then sends them to the background service worker.
 */
(function () {
  if (window.__AEGIS_CONTENT_LOADED__) return;
  window.__AEGIS_CONTENT_LOADED__ = true;

  const CHANNEL = 'AEGIS_GUARD_EVENT';
  const runtimeEvents = {
    canvasFingerprint: 0,
    webglFingerprint: 0,
    audioFingerprint: 0,
    clipboardReads: 0,
    clipboardWrites: 0,
    clipboardCryptoSwap: false,
    userInitiatedCopy: false,
    cameraPermissionRequested: false,
    micPermissionRequested: false,
    notificationPrompts: 0,
    popupAttempts: 0,
    walletDrainerCall: false,
    walletDrainerDetails: null
  };

  let rescanTimer = null;
  let badgeEl = null;

  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== CHANNEL) return;
    const { type, detail } = event.data;
    if (type === 'clipboardCryptoSwap') {
      runtimeEvents.clipboardCryptoSwap = true;
      scheduleReport();
    } else if (type === 'walletDrainerCall') {
      runtimeEvents.walletDrainerCall = true;
      runtimeEvents.walletDrainerDetails = detail || 'High-risk RPC call';
      scheduleReport();
    } else if (type === 'cameraPermissionRequested' || type === 'micPermissionRequested' || type === 'userInitiatedCopy') {
      runtimeEvents[type] = true;
      scheduleReport();
    } else if (typeof runtimeEvents[type] === 'number') {
      runtimeEvents[type] += 1;
      if (runtimeEvents[type] === 1 || runtimeEvents[type] % 5 === 0) scheduleReport();
    }
  });

  function collectHiddenText() {
    const snippets = [];
    const candidates = document.querySelectorAll('span, div, p, section, aria-hidden, [style*="display:none"], [style*="opacity:0"], [hidden]');
    let count = 0;
    for (const el of candidates) {
      if (count >= 40) break;
      const txt = (el.textContent || '').trim();
      if (txt.length < 20 || txt.length > 1500) continue;
      let isHidden = el.hasAttribute('hidden') || el.getAttribute('aria-hidden') === 'true';
      if (!isHidden) {
        const cs = window.getComputedStyle(el);
        isHidden = cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) <= 0.05 || parseFloat(cs.fontSize) <= 2;
      }
      if (isHidden) {
        snippets.push(txt);
        count++;
      }
    }
    return snippets.join('\n').slice(0, 4000);
  }

  function collectPageData() {
    const title = document.title || '';
    const textSample = (document.body ? document.body.innerText || '' : '').slice(0, 6000);
    const hiddenTextSample = collectHiddenText();

    const passwordInputs = document.querySelectorAll('input[type="password"]');
    const forms = Array.from(document.forms).slice(0, 15).map(form => ({
      action: form.getAttribute('action') ? form.action : '',
      method: (form.getAttribute('method') || 'get').toLowerCase(),
      hasPassword: Boolean(form.querySelector('input[type="password"]')),
      hasCreditCard: Boolean(form.querySelector('input[autocomplete*="cc-"], input[name*="card" i], input[name*="cvv" i]'))
    }));

    const scriptEls = Array.from(document.scripts);
    const externalScripts = [];
    const scriptSamples = [];
    const thirdPartyDomains = new Set();
    const pageHost = location.hostname.toLowerCase();

    for (const s of scriptEls.slice(0, 60)) {
      if (s.src) {
        externalScripts.push(s.src);
        try {
          const u = new URL(s.src);
          if (u.hostname.toLowerCase() !== pageHost) thirdPartyDomains.add(u.hostname.toLowerCase());
        } catch {
          // ignore
        }
      } else if (s.textContent && s.textContent.trim().length > 30 && scriptSamples.length < 18) {
        scriptSamples.push(s.textContent.slice(0, 4000));
      }
    }

    const iframes = Array.from(document.querySelectorAll('iframe')).slice(0, 20).map(frame => {
      const rect = frame.getBoundingClientRect();
      const cs = window.getComputedStyle(frame);
      const hidden = rect.width <= 4 || rect.height <= 4 || cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) <= 0.05;
      let crossOrigin = false;
      try {
        if (frame.src) {
          const u = new URL(frame.src, location.href);
          crossOrigin = u.hostname.toLowerCase() !== pageHost;
          if (crossOrigin) thirdPartyDomains.add(u.hostname.toLowerCase());
        }
      } catch {
        // ignore
      }
      return { src: (frame.src || '').slice(0, 140), hidden, crossOrigin };
    });

    // External image/link domains for third-party privacy footprint
    for (const img of Array.from(document.images).slice(0, 50)) {
      try {
        if (img.src && img.src.startsWith('http')) {
          const u = new URL(img.src);
          if (u.hostname.toLowerCase() !== pageHost) thirdPartyDomains.add(u.hostname.toLowerCase());
        }
      } catch {
        // ignore
      }
    }

    // Rough QR image indicator (square images containing "qr" in alt/src/class)
    const qrCodeCount = Array.from(document.images).filter(img => {
      const meta = `${img.alt} ${img.className} ${img.src}`.toLowerCase();
      return meta.includes('qr') && img.naturalWidth >= 80 && Math.abs(img.naturalWidth - img.naturalHeight) <= 20;
    }).length;

    const themeMeta = document.querySelector('meta[name="theme-color"]');
    const themeColor = themeMeta ? themeMeta.getAttribute('content') : null;

    // Sample potential review elements
    const reviewSnippets = Array.from(document.querySelectorAll('[class*="review" i] p, [data-review]'))
      .slice(0, 12)
      .map(el => (el.innerText || '').trim())
      .filter(t => t.length >= 20 && t.length <= 400);

    return {
      title,
      textSample,
      hiddenTextSample,
      hasPasswordField: passwordInputs.length > 0,
      passwordFieldCount: passwordInputs.length,
      forms,
      externalScripts,
      scriptSamples,
      iframes,
      thirdPartyDomains: Array.from(thirdPartyDomains).slice(0, 60),
      qrCodeCount,
      themeColor,
      reviewSnippets,
      runtimeEvents: { ...runtimeEvents }
    };
  }

  function renderFloatingBadge(result, enabled) {
    if (!enabled) {
      if (badgeEl) {
        badgeEl.remove();
        badgeEl = null;
      }
      return;
    }
    if (!badgeEl) {
      badgeEl = document.createElement('div');
      badgeEl.id = 'aegis-guard-floating-badge';
      Object.assign(badgeEl.style, {
        position: 'fixed',
        right: '16px',
        bottom: '16px',
        zIndex: '2147483646',
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        padding: '7px 12px',
        borderRadius: '999px',
        background: 'rgba(15, 23, 42, 0.92)',
        color: '#f8fafc',
        fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
        fontSize: '12px',
        fontWeight: '600',
        boxShadow: '0 8px 24px rgba(0,0,0,0.35)',
        border: '1px solid rgba(148,163,184,0.28)',
        backdropFilter: 'blur(8px)',
        cursor: 'pointer',
        userSelect: 'none'
      });
      badgeEl.title = 'AegisGuard AI — Click to open security report';
      badgeEl.addEventListener('click', () => {
        chrome.runtime.sendMessage({ type: 'OPEN_DASHBOARD', hash: '#active' });
      });
      document.documentElement.appendChild(badgeEl);
    }

    const color = result.statusColor || '#10b981';
    badgeEl.innerHTML = '';
    const dot = document.createElement('span');
    Object.assign(dot.style, {
      width: '9px',
      height: '9px',
      borderRadius: '50%',
      background: color,
      boxShadow: `0 0 8px ${color}`
    });
    const label = document.createElement('span');
    label.textContent = `Aegis ${result.trustScore}`;
    badgeEl.appendChild(dot);
    badgeEl.appendChild(label);
  }

  function showInlineBanner(result) {
    if (document.getElementById('aegis-guard-inline-alert')) return;
    const banner = document.createElement('div');
    banner.id = 'aegis-guard-inline-alert';
    Object.assign(banner.style, {
      position: 'fixed',
      top: '12px',
      left: '50%',
      transform: 'translateX(-50%)',
      zIndex: '2147483647',
      maxWidth: '580px',
      width: 'calc(100% - 32px)',
      background: '#1e1b2e',
      color: '#f8fafc',
      border: `1.5px solid ${result.statusColor || '#ef4444'}`,
      borderRadius: '12px',
      padding: '12px 16px',
      boxShadow: '0 14px 40px rgba(0,0,0,0.45)',
      fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
      fontSize: '13px',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      gap: '12px'
    });

    const textWrap = document.createElement('div');
    const heading = document.createElement('div');
    heading.style.fontWeight = '700';
    heading.style.color = result.statusColor || '#ef4444';
    heading.textContent = `AegisGuard Warning (Trust Score ${result.trustScore}/100)`;
    const desc = document.createElement('div');
    desc.style.marginTop = '2px';
    desc.style.color = '#cbd5e1';
    desc.textContent = result.summarySimple || 'Potential threat detected on this website.';
    textWrap.appendChild(heading);
    textWrap.appendChild(desc);

    const actions = document.createElement('div');
    actions.style.display = 'flex';
    actions.style.gap = '6px';
    const reportBtn = document.createElement('button');
    reportBtn.textContent = 'Report';
    Object.assign(reportBtn.style, {
      background: result.statusColor || '#ef4444',
      color: '#fff',
      border: 'none',
      borderRadius: '6px',
      padding: '6px 10px',
      fontWeight: '600',
      cursor: 'pointer'
    });
    reportBtn.onclick = () => chrome.runtime.sendMessage({ type: 'OPEN_DASHBOARD', hash: '#active' });
    const closeBtn = document.createElement('button');
    closeBtn.textContent = '✕';
    Object.assign(closeBtn.style, {
      background: 'transparent',
      color: '#94a3b8',
      border: 'none',
      fontSize: '15px',
      cursor: 'pointer',
      padding: '4px 6px'
    });
    closeBtn.onclick = () => banner.remove();

    actions.appendChild(reportBtn);
    actions.appendChild(closeBtn);
    banner.appendChild(textWrap);
    banner.appendChild(actions);
    document.documentElement.appendChild(banner);
  }

  // Real-time password field protection (HTTP warning & weak/reused password check)
  function attachPasswordMonitors() {
    const inputs = document.querySelectorAll('input[type="password"]');
    for (const input of inputs) {
      if (input.dataset.aegisPwWatched) continue;
      input.dataset.aegisPwWatched = '1';
      input.addEventListener('change', () => {
        const val = input.value || '';
        if (!val) return;
        if (location.protocol === 'http:' && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
          showInlineBanner({
            trustScore: 30,
            statusColor: '#ef4444',
            summarySimple: 'Warning: You entered a password on an unencrypted HTTP website!'
          });
        }
        chrome.runtime.sendMessage({
          type: 'CHECK_PASSWORD_EVENT',
          url: location.href,
          password: val
        }, (resp) => {
          if (chrome.runtime.lastError || !resp) return;
          if (resp.reused) {
            showInlineBanner({
              trustScore: 45,
              statusColor: '#f59e0b',
              summarySimple: `Password reuse alert: You used this same password on ${resp.otherDomains.join(', ')}. Consider using a unique password.`
            });
          } else if (resp.pwned) {
            showInlineBanner({
              trustScore: 35,
              statusColor: '#ef4444',
              summarySimple: `Breached password alert: This password appeared in ${resp.breachCount.toLocaleString()} known data breaches. Change it soon.`
            });
          }
        });
      });
    }
  }

  function sendPageReport() {
    try {
      const pageData = collectPageData();
      chrome.runtime.sendMessage({
        type: 'PAGE_ANALYSIS_DATA',
        url: location.href,
        pageData
      }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.result) return;
        renderFloatingBadge(resp.result, Boolean(resp.showFloatingBadge));
        if (resp.result.trustScore < 50 && !resp.suppressed) {
          showInlineBanner(resp.result);
        }
      });
    } catch {
      // Extension context may be invalidated after reload
    }
  }

  function scheduleReport() {
    clearTimeout(rescanTimer);
    rescanTimer = setTimeout(sendPageReport, 350);
  }

  // Message listener so popup/dashboard can force a fresh scan
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === 'COLLECT_PAGE_NOW') {
      sendResponse({ url: location.href, pageData: collectPageData() });
      return true;
    }
    if (msg && msg.type === 'UPDATE_BADGE_VISIBILITY') {
      if (msg.result) renderFloatingBadge(msg.result, Boolean(msg.showFloatingBadge));
      sendResponse({ ok: true });
      return true;
    }
  });

  // Initial pass
  attachPasswordMonitors();
  sendPageReport();

  // Lightweight follow-up for SPAs / dynamically injected scripts & login forms
  setTimeout(() => {
    attachPasswordMonitors();
    sendPageReport();
  }, 2200);
})();
