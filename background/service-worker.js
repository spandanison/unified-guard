import { evaluateWebsite } from '../src/engines/trust-engine.js';
import { analyzeDownload } from '../src/engines/download.js';
import { checkPasswordKAnonymity } from '../src/engines/password.js';
import { auditExtensions } from '../src/engines/browser-monitor.js';
import { detectWalletAddresses } from '../src/engines/crypto.js';
import { analyzeAiThreats } from '../src/engines/ai-threat.js';
import { analyzeScam } from '../src/engines/scam.js';
import { localPasswordReuseFingerprint } from '../src/utils/crypto-hash.js';
import { getRegistrableDomain, safeParseUrl } from '../src/utils/url.js';
import {
  getSettings,
  saveSettings,
  getStats,
  bumpStats,
  appendHistory,
  getHistory,
  bumpMetrics,
  getMetrics,
  appendDownloadLog,
  getDownloadLogs,
  getCachedIntel,
  saveCachedIntel,
  savePasswordReuseDigest,
  buildWeeklyReport
} from '../src/utils/storage.js';
import {
  lookupRdapDomainInfo,
  lookupCertificateTransparency,
  refreshFreeThreatFeeds,
  queryVirusTotalHash,
  queryGoogleSafeBrowsing
} from '../src/intel/threat-feeds.js';

// In-memory state (per-tab evaluations, redirect chains, temporarily bypassed critical URLs)
const tabReports = new Map();
const tabRedirects = new Map();
const bypassedTabs = new Set();

function isAnalyzableUrl(url) {
  return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
}

function setBadgeForTab(tabId, result) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const text = result ? String(result.trustScore) : '';
  const color = result ? result.statusColor : '#64748b';
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  chrome.action.setBadgeTextColor?.({ tabId, color: '#ffffff' }).catch(() => {});
}

function sendAlert(title, message) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title,
    message,
    priority: 2
  }).catch(() => {});
}

async function runTabEvaluation(tabId, url, pageData = {}, { recordHistory = true, enforceBlock = true } = {}) {
  if (!isAnalyzableUrl(url)) return null;
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    chrome.action.setBadgeText({ tabId, text: 'OFF' }).catch(() => {});
    return null;
  }

  const parsed = safeParseUrl(url);
  const regDomain = parsed ? getRegistrableDomain(parsed.hostname) : '';
  const isAllowlisted = settings.allowlist.includes(regDomain);
  const isBlocklisted = settings.blocklist.includes(regDomain);
  const cachedIntel = await getCachedIntel();
  const redirectChain = tabRedirects.get(tabId) || [];

  const result = evaluateWebsite(url, pageData, {
    cachedIntel,
    redirectChain,
    isAllowlisted,
    isBlocklisted
  });

  tabReports.set(tabId, result);
  setBadgeForTab(tabId, result);
  bumpMetrics({ latencyMs: result.analysisDurationMs || 0 }).catch(() => {});

  if (recordHistory) {
    const isCritical = result.threatLevel === 'CRITICAL';
    const isPhish = result.engines.phishing.riskScore >= 40;
    const isScam = result.engines.scam.riskScore >= 30;
    const isCrypto = result.engines.crypto.riskScore >= 35;
    const isAi = result.engines.aiThreat.riskScore >= 35;
    const fpCount = result.engines.privacy.meta.fingerprintingDetected ? 1 : 0;
    const trackerCount = result.engines.privacy.meta.trackerCount || 0;

    await bumpStats({
      pagesScanned: 1,
      threatsBlocked: isCritical ? 1 : 0,
      phishingWarnings: isPhish ? 1 : 0,
      scamsDetected: isScam ? 1 : 0,
      cryptoWarnings: isCrypto ? 1 : 0,
      aiThreatsDetected: isAi ? 1 : 0,
      fingerprintingAttempts: fpCount,
      trackersDetected: trackerCount
    });

    await appendHistory({
      url: result.url,
      domain: result.domain,
      trustScore: result.trustScore,
      threatLevel: result.threatLevel,
      warningCount: result.warningCount,
      trackerCount,
      blocked: isCritical && settings.blockCriticalSites
    });
  }

  // Enforce interstitial warning page for CRITICAL threats
  if (enforceBlock && settings.blockCriticalSites && result.threatLevel === 'CRITICAL' && !isAllowlisted && !bypassedTabs.has(tabId)) {
    const warningUrl = chrome.runtime.getURL(
      `ui/warning.html?url=${encodeURIComponent(url)}&score=${result.trustScore}&domain=${encodeURIComponent(result.domain)}&reason=${encodeURIComponent(result.summarySimple)}&tabId=${tabId}`
    );
    chrome.tabs.update(tabId, { url: warningUrl }).catch(() => {});
    if (settings.notificationsEnabled) {
      sendAlert(`AegisGuard Blocked Dangerous Site (${result.trustScore}/100)`, `${result.domain}: ${result.summarySimple}`);
    }
  } else if (result.threatLevel === 'HIGH_RISK' && settings.notificationsEnabled && recordHistory) {
    sendAlert(`AegisGuard High-Risk Warning (${result.trustScore}/100)`, `${result.domain}: ${result.summarySimple}`);
  }

  return result;
}

// Track redirect chains & initial pre-render URL evaluation
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  if (isAnalyzableUrl(details.url)) {
    tabRedirects.set(details.tabId, [details.url]);
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  if (details.transitionQualifiers?.includes('server_redirect') || details.transitionQualifiers?.includes('client_redirect')) {
    const chain = tabRedirects.get(details.tabId) || [];
    chain.push(details.url);
    if (chain.length > 12) chain.shift();
    tabRedirects.set(details.tabId, chain);
  }
  if (isAnalyzableUrl(details.url)) {
    runTabEvaluation(details.tabId, details.url, {}, { recordHistory: false, enforceBlock: true });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabReports.delete(tabId);
  tabRedirects.delete(tabId);
  bypassedTabs.delete(tabId);
});

// Download Protection listener
chrome.downloads.onCreated.addListener(async (item) => {
  try {
    const settings = await getSettings();
    if (!settings.protectionEnabled) return;

    const report = analyzeDownload({
      filename: item.filename || item.url,
      url: item.finalUrl || item.url,
      mime: item.mime,
      fileSize: item.fileSize || item.totalBytes
    });

    await appendDownloadLog({ ...report, downloadId: item.id, sourceUrl: item.url });
    await bumpStats({
      downloadsScanned: 1,
      dangerousDownloadsBlocked: report.riskScore >= 70 ? 1 : 0
    });

    if (report.riskScore >= 45 && settings.notificationsEnabled) {
      sendAlert(
        `AegisGuard Download Alert: ${report.verdict}`,
        `${report.filename || 'Downloaded file'} (Risk ${report.riskScore}/100): ${report.findings[0]?.simple || 'Inspect before opening.'}`
      );
    }
  } catch (err) {
    console.warn('AegisGuard download check failed:', err);
  }
});

// Alarms for automatic threat database updates
chrome.runtime.onInstalled.addListener(async () => {
  const settings = await getSettings();
  await saveSettings(settings);
  chrome.alarms.create('refresh-threat-feeds', { periodInMinutes: Math.max(60, settings.autoUpdateFeedsHours * 60) });
  if (settings.enableFreeLiveFeeds && !settings.localOnlyMode) {
    refreshFreeThreatFeeds().then(saveCachedIntel).catch(() => {});
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'refresh-threat-feeds') {
    const settings = await getSettings();
    if (settings.enableFreeLiveFeeds && !settings.localOnlyMode) {
      const cache = await refreshFreeThreatFeeds();
      await saveCachedIntel(cache);
    }
  }
});

// Central message router for content scripts, popup, dashboard, and warning page
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') {
        sendResponse({ ok: false, error: 'Invalid message' });
        return;
      }
      switch (msg?.type) {
        case 'PAGE_ANALYSIS_DATA': {
          const tabId = sender.tab?.id;
          const settings = await getSettings();
          const alreadyEvaluated = tabId != null && tabReports.has(tabId) && tabReports.get(tabId).url === msg.url && tabReports.get(tabId).engines;
          const result = await runTabEvaluation(tabId, msg.url, msg.pageData || {}, {
            recordHistory: !alreadyEvaluated,
            enforceBlock: true
          });
          sendResponse({
            result,
            showFloatingBadge: settings.showFloatingBadge,
            suppressed: tabId != null && bypassedTabs.has(tabId)
          });
          break;
        }

        case 'GET_ACTIVE_TAB_REPORT': {
          let tabId = msg.tabId;
          let tabUrl = msg.url;
          if (tabId == null) {
            const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
            tabId = active?.id;
            tabUrl = active?.url;
          }
          let result = tabId != null ? tabReports.get(tabId) : null;
          if (!result && tabUrl && isAnalyzableUrl(tabUrl)) {
            result = await runTabEvaluation(tabId, tabUrl, {}, { recordHistory: false, enforceBlock: false });
          }
          sendResponse({ tabId, url: tabUrl, result, settings: await getSettings() });
          break;
        }

        case 'FORCE_RESCAN_TAB': {
          const [active] = msg.tabId
            ? [await chrome.tabs.get(msg.tabId)]
            : await chrome.tabs.query({ active: true, currentWindow: true });
          if (!active || !isAnalyzableUrl(active.url)) {
            sendResponse({ ok: false, error: 'This page cannot be scanned (browser internal page).' });
            break;
          }
          let pageData = {};
          try {
            const resp = await chrome.tabs.sendMessage(active.id, { type: 'COLLECT_PAGE_NOW' });
            if (resp && resp.pageData) pageData = resp.pageData;
          } catch {
            // Content script not injected yet
          }
          const settings = await getSettings();
          let liveIntel = null;
          if (!settings.localOnlyMode && settings.apiKeys.googleSafeBrowsing) {
            const gsb = await queryGoogleSafeBrowsing(active.url, settings.apiKeys.googleSafeBrowsing);
            if (gsb.ok) liveIntel = { googleSafeBrowsing: gsb };
          }
          const parsed = safeParseUrl(active.url);
          const regDomain = parsed ? getRegistrableDomain(parsed.hostname) : '';
          let domainInfo = null;
          if (!settings.localOnlyMode && settings.enableFreeLiveFeeds && regDomain) {
            const rdap = await lookupRdapDomainInfo(regDomain);
            if (rdap.ok) domainInfo = rdap;
          }
          const cachedIntel = await getCachedIntel();
          const result = evaluateWebsite(active.url, pageData, {
            cachedIntel,
            domainInfo,
            liveIntel,
            redirectChain: tabRedirects.get(active.id) || [],
            isAllowlisted: settings.allowlist.includes(regDomain),
            isBlocklisted: settings.blocklist.includes(regDomain)
          });
          tabReports.set(active.id, result);
          setBadgeForTab(active.id, result);
          sendResponse({ ok: true, result, domainInfo });
          break;
        }

        case 'CHECK_PASSWORD_EVENT': {
          const settings = await getSettings();
          const parsed = safeParseUrl(msg.url);
          const domain = parsed ? getRegistrableDomain(parsed.hostname) : 'unknown';
          const digest = await localPasswordReuseFingerprint(msg.password);
          const reuse = await savePasswordReuseDigest(digest, domain);
          const breach = await checkPasswordKAnonymity(msg.password, {
            enableNetwork: settings.enableHibpPasswordCheck && !settings.localOnlyMode
          });
          if (reuse.reused || breach.pwned) {
            await bumpStats({ passwordWarnings: 1 });
          }
          sendResponse({
            reused: reuse.reused,
            otherDomains: reuse.otherDomains,
            pwned: breach.pwned,
            breachCount: breach.breachCount,
            strength: breach.strength
          });
          break;
        }

        case 'CHECK_PASSWORD_MANUAL': {
          const settings = await getSettings();
          const res = await checkPasswordKAnonymity(msg.password, {
            enableNetwork: settings.enableHibpPasswordCheck && !settings.localOnlyMode
          });
          sendResponse(res);
          break;
        }

        case 'INSPECT_URL_AND_TEXT': {
          const targetUrl = (msg.url || '').trim();
          const sampleText = (msg.text || '').trim();
          const cachedIntel = await getCachedIntel();
          const siteEval = targetUrl ? evaluateWebsite(targetUrl, { textSample: sampleText }, { cachedIntel }) : null;
          const aiEval = sampleText ? analyzeAiThreats(targetUrl || 'https://paste.local', { textSample: sampleText }) : null;
          const scamEval = sampleText ? analyzeScam(targetUrl || 'https://paste.local', { textSample: sampleText }) : null;
          const wallets = detectWalletAddresses(sampleText);
          sendResponse({ ok: true, siteEval, aiEval, scamEval, wallets });
          break;
        }

        case 'SCAN_LOCAL_FILE': {
          const settings = await getSettings();
          let vtStats = null;
          if (msg.sha256 && settings.apiKeys.virusTotal && !settings.localOnlyMode) {
            const vt = await queryVirusTotalHash(msg.sha256, settings.apiKeys.virusTotal);
            if (vt.ok) vtStats = vt;
          }
          const report = analyzeDownload({
            filename: msg.filename,
            size: msg.size,
            mime: msg.mime,
            sha256: msg.sha256,
            headerBytes: msg.headerBytes
          }, { virusTotalStats: vtStats });
          sendResponse({ ok: true, report, virusTotal: vtStats });
          break;
        }

        case 'LOOKUP_DOMAIN_INTEL': {
          const parsed = safeParseUrl(msg.domain);
          const domain = parsed ? getRegistrableDomain(parsed.hostname) : String(msg.domain || '').trim().toLowerCase();
          const [rdap, ct] = await Promise.all([
            lookupRdapDomainInfo(domain),
            lookupCertificateTransparency(domain)
          ]);
          sendResponse({ ok: true, domain, rdap, ct });
          break;
        }

        case 'REFRESH_FEEDS': {
          const cache = await refreshFreeThreatFeeds();
          await saveCachedIntel(cache);
          sendResponse({ ok: true, cache });
          break;
        }

        case 'AUDIT_EXTENSIONS': {
          chrome.management.getAll((exts) => {
            const audit = auditExtensions(exts || [], chrome.runtime.id);
            sendResponse({ ok: true, audit });
          });
          return true; // async callback
        }

        case 'BYPASS_WARNING': {
          const tabId = Number(msg.tabId);
          if (tabId) bypassedTabs.add(tabId);
          if (msg.url && isAnalyzableUrl(msg.url)) {
            await chrome.tabs.update(tabId, { url: msg.url });
          }
          sendResponse({ ok: true });
          break;
        }

        case 'ADD_TO_LIST': {
          const settings = await getSettings();
          const domain = String(msg.domain || '').toLowerCase().trim();
          if (!domain) {
            sendResponse({ ok: false });
            break;
          }
          if (msg.list === 'allow') {
            settings.allowlist = Array.from(new Set([...settings.allowlist, domain]));
            settings.blocklist = settings.blocklist.filter(d => d !== domain);
          } else {
            settings.blocklist = Array.from(new Set([...settings.blocklist, domain]));
            settings.allowlist = settings.allowlist.filter(d => d !== domain);
          }
          await saveSettings(settings);
          sendResponse({ ok: true, settings });
          break;
        }

        case 'REMOVE_FROM_LIST': {
          const settings = await getSettings();
          const domain = String(msg.domain || '').toLowerCase().trim();
          settings.allowlist = settings.allowlist.filter(d => d !== domain);
          settings.blocklist = settings.blocklist.filter(d => d !== domain);
          await saveSettings(settings);
          sendResponse({ ok: true, settings });
          break;
        }

        case 'GET_DASHBOARD_DATA': {
          const [settings, stats, history, downloads, intelCache, weeklyReport] = await Promise.all([
            getSettings(),
            getStats(),
            getHistory(),
            getDownloadLogs(),
            getCachedIntel(),
            buildWeeklyReport()
          ]);
          const reportsArray = Array.from(tabReports.entries()).map(([tabId, r]) => ({ tabId, ...r }));
          sendResponse({ ok: true, settings, stats, history, downloads, intelCache, weeklyReport, activeReports: reportsArray });
          break;
        }

        case 'SAVE_SETTINGS': {
          const updated = await saveSettings(msg.settings || {});
          // Refresh floating badge on active tab immediately
          const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
          if (active && tabReports.has(active.id)) {
            chrome.tabs.sendMessage(active.id, {
              type: 'UPDATE_BADGE_VISIBILITY',
              showFloatingBadge: updated.showFloatingBadge,
              result: tabReports.get(active.id)
            }).catch(() => {});
          }
          sendResponse({ ok: true, settings: updated });
          break;
        }

        case 'GET_METRICS': {
          sendResponse({ ok: true, metrics: await getMetrics() });
          break;
        }

        case 'REPORT_FEEDBACK': {
          await bumpMetrics({ userReportedCorrect: Boolean(msg.correct) });
          sendResponse({ ok: true });
          break;
        }

        case 'OPEN_DASHBOARD': {
          const hash = msg.hash || '';
          const url = chrome.runtime.getURL(`ui/dashboard.html${hash}`);
          await chrome.tabs.create({ url });
          sendResponse({ ok: true });
          break;
        }

        default:
          sendResponse({ ok: false, error: 'Unknown message type' });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || String(err) });
    }
  })();
  return true; // keep message channel open for async sendResponse
});
// Extension supply-chain risk monitoring (appended)
try {
  if (chrome.management && chrome.management.onInstalled) {
    chrome.management.onInstalled.addListener((info) => {
      chrome.notifications.create({
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon128.png'),
        title: 'AegisGuard: New Extension Installed',
        message: `Extension "${info.name}" was installed. Review its permissions in the dashboard.`
      }).catch(() => {});
    });
  }
  if (chrome.management && chrome.management.onEnabled) {
    chrome.management.onEnabled.addListener((info) => {
      if (Array.isArray(info.permissions) && info.permissions.includes('cookies') && (info.permissions.includes('<all_urls>') || info.permissions.includes('http://*/*'))) {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: chrome.runtime.getURL('icons/icon128.png'),
          title: 'AegisGuard: High-Risk Extension Enabled',
          message: `"${info.name}" has <all_urls> + cookies permissions. Potential supply-chain risk.`
        }).catch(() => {});
      }
    });
  }
} catch (e) {}
