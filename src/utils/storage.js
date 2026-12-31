import { decryptApiKeys, encryptApiKeys } from './key-crypto.js';

/**
 * Unified storage layer for chrome.storage.local with safe defaults,
 * history retention, privacy metrics, download logs, and weekly reports.
 */
export const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  blockCriticalSites: true,
  showFloatingBadge: true,
  notificationsEnabled: true,
  viewMode: 'simple', // 'simple' | 'technical'
  localOnlyMode: false,
  enableHibpPasswordCheck: true,
  enableFreeLiveFeeds: true, // URLhaus, OpenPhish, CISA KEV, RDAP, crt.sh
  autoUpdateFeedsHours: 12,
  apiKeys: {
    virusTotal: '',
    googleSafeBrowsing: '',
    abuseIpDb: '',
    alienVaultOtx: '',
    phishTank: ''
  },
  allowlist: [],
  blocklist: []
};

export const DEFAULT_STATS = {
  pagesScanned: 0,
  threatsBlocked: 0,
  phishingWarnings: 0,
  scamsDetected: 0,
  trackersDetected: 0,
  fingerprintingAttempts: 0,
  cryptoWarnings: 0,
  downloadsScanned: 0,
  dangerousDownloadsBlocked: 0,
  passwordWarnings: 0,
  aiThreatsDetected: 0
};

function hasChromeStorage() {
  return typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local;
}

const memoryFallback = {};

export async function storageGet(keys) {
  if (hasChromeStorage()) {
    return await chrome.storage.local.get(keys);
  }
  if (typeof keys === 'string') return { [keys]: memoryFallback[keys] };
  if (Array.isArray(keys)) {
    const out = {};
    for (const k of keys) out[k] = memoryFallback[k];
    return out;
  }
  return { ...memoryFallback };
}

export async function storageSet(obj) {
  if (hasChromeStorage()) {
    await chrome.storage.local.set(obj);
    return;
  }
  Object.assign(memoryFallback, obj);
}

export async function getSettings() {
  const res = await storageGet('settings');
  const merged = {
    ...DEFAULT_SETTINGS,
    ...(res.settings || {}),
    apiKeys: {
      ...DEFAULT_SETTINGS.apiKeys,
      ...((res.settings && res.settings.apiKeys) || {})
    }
  };
  merged.apiKeys = await decryptApiKeys(merged.apiKeys);
  return merged;
}

export async function saveSettings(partial) {
  const current = await getSettings();
  const mergedKeys = {
    ...current.apiKeys,
    ...(partial.apiKeys || {})
  };
  const encryptedKeys = await encryptApiKeys(mergedKeys);
  const next = {
    ...current,
    ...partial,
    apiKeys: encryptedKeys
  };
  await storageSet({ settings: next });
  // Return plaintext settings to callers
  next.apiKeys = mergedKeys;
  return next;
}

export async function getStats() {
  const res = await storageGet('stats');
  return { ...DEFAULT_STATS, ...(res.stats || {}) };
}

export async function bumpStats(deltas = {}) {
  const stats = await getStats();
  for (const [k, v] of Object.entries(deltas)) {
    if (typeof v === 'number' && v !== 0) {
      stats[k] = (stats[k] || 0) + v;
    }
  }
  await storageSet({ stats });
  return stats;
}

export async function appendHistory(entry, maxItems = 250) {
  const res = await storageGet('history');
  const list = Array.isArray(res.history) ? res.history : [];
  list.unshift({ ...entry, timestamp: entry.timestamp || Date.now() });
  if (list.length > maxItems) list.length = maxItems;
  await storageSet({ history: list });
  return list;
}

export async function getHistory() {
  const res = await storageGet('history');
  return Array.isArray(res.history) ? res.history : [];
}

export async function appendDownloadLog(entry, maxItems = 100) {
  const res = await storageGet('downloads');
  const list = Array.isArray(res.downloads) ? res.downloads : [];
  list.unshift({ ...entry, timestamp: entry.timestamp || Date.now() });
  if (list.length > maxItems) list.length = maxItems;
  await storageSet({ downloads: list });
  return list;
}

export async function getDownloadLogs() {
  const res = await storageGet('downloads');
  return Array.isArray(res.downloads) ? res.downloads : [];
}

export async function getMetrics() {
  const res = await storageGet('metrics');
  return res.metrics || { totalAnalyses: 0, totalLatencyMs: 0, avgLatencyMs: 0, userReportedAccuracy: null, lastUpdated: null };
}

export async function bumpMetrics(delta = {}) {
  const m = await getMetrics();
  if (typeof delta.latencyMs === 'number') {
    m.totalAnalyses += 1;
    m.totalLatencyMs += delta.latencyMs;
    m.avgLatencyMs = Math.round(m.totalLatencyMs / m.totalAnalyses);
  }
  if (typeof delta.userReportedCorrect === 'boolean') {
    m.userReportedAccuracy = delta.userReportedCorrect;
  }
  m.lastUpdated = Date.now();
  await storageSet({ metrics: m });
  return m;
}

export async function getCachedIntel() {
  const res = await storageGet('intelCache');
  return res.intelCache || { lastUpdated: null, urlhausDomains: [], openphishUrls: [], cisaKevCount: 0, feedStatus: {} };
}

export async function saveCachedIntel(intelCache) {
  await storageSet({ intelCache });
}

export async function savePasswordReuseDigest(digest, domain) {
  const res = await storageGet('passwordDigests');
  const map = res.passwordDigests || {};
  const domains = new Set(map[digest] || []);
  const wasReused = domains.size > 0 && !domains.has(domain);
  domains.add(domain);
  map[digest] = Array.from(domains);
  await storageSet({ passwordDigests: map });
  return { reused: wasReused, otherDomains: Array.from(domains).filter(d => d !== domain) };
}

export async function buildWeeklyReport() {
  const [history, stats, downloads] = await Promise.all([
    getHistory(),
    getStats(),
    getDownloadLogs()
  ]);

  const weekAgo = Date.now() - 7 * 24 * 60 * 60 * 1000;
  const recent = history.filter(h => (h.timestamp || 0) >= weekAgo);
  const avgScore = recent.length
    ? Math.round(recent.reduce((s, r) => s + (r.trustScore ?? 70), 0) / recent.length)
    : 100;

  const riskySites = recent.filter(r => (r.trustScore ?? 100) < 55);
  const blockedCount = recent.filter(r => r.blocked).length;
  const trackerCount = recent.reduce((s, r) => s + (r.trackerCount || 0), 0);

  const recommendations = [];
  if (stats.passwordWarnings > 0) recommendations.push('Review flagged passwords and switch to unique passwords in a password manager.');
  if (stats.fingerprintingAttempts > 0) recommendations.push('Enable stricter anti-fingerprinting in browser settings or use Brave/Firefox ETP.');
  if (stats.cryptoWarnings > 0) recommendations.push('Never approve unlimited token allowances or enter seed phrases on web pages.');
  if (riskySites.length > 0) recommendations.push(`Avoid revisiting ${riskySites.length} low-trust site(s) flagged during the past 7 days.`);
  if (recommendations.length === 0) {
    recommendations.push('Your browsing posture looks strong! Keep automatic threat feed updates enabled.');
    recommendations.push('Run the Extension Security Auditor monthly to prune unused permissions.');
  }

  return {
    periodStart: new Date(weekAgo).toISOString(),
    periodEnd: new Date().toISOString(),
    sitesAnalyzedThisWeek: recent.length,
    averageTrustScore: avgScore,
    riskySitesThisWeek: riskySites.length,
    threatsBlockedThisWeek: blockedCount,
    trackersObservedThisWeek: trackerCount,
    downloadsScannedTotal: downloads.length,
    lifetimeStats: stats,
    recommendations
  };
}
