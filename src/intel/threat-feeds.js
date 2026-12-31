/**
 * Multi-Source Threat Intelligence Feed Clients.
 *
 * Clearly distinguishes between:
 *  - Free / public endpoints (no API key needed): RDAP, crt.sh CT logs,
 *    URLhaus recent hosts, OpenPhish community feed, CISA KEV catalog,
 *    NVD CVE search, HIBP Pwned Passwords k-anonymity.
 *  - Optional API-key feeds (user enters own key in Dashboard -> Threat Intel):
 *    VirusTotal, Google Safe Browsing v4, AbuseIPDB, AlienVault OTX, PhishTank.
 *
 * Never fabricates results when offline or missing an API key.
 */

async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { ...options, signal: controller.signal });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTextWithTimeout(url, timeoutMs = 7000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: controller.signal });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.text();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Queries RDAP (rdap.org) for domain registration date / age & registrar.
 */
export async function lookupRdapDomainInfo(domain) {
  try {
    const data = await fetchJsonWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
    let createdAt = null;
    if (Array.isArray(data.events)) {
      const regEvent = data.events.find(e => e.eventAction === 'registration');
      if (regEvent && regEvent.eventDate) createdAt = regEvent.eventDate;
    }
    let registrar = null;
    if (Array.isArray(data.entities)) {
      const regEntity = data.entities.find(e => Array.isArray(e.roles) && e.roles.includes('registrar'));
      if (regEntity && regEntity.vcardArray && Array.isArray(regEntity.vcardArray[1])) {
        const fn = regEntity.vcardArray[1].find(row => row[0] === 'fn');
        if (fn && fn[3]) registrar = fn[3];
      }
    }
    const ageDays = createdAt ? Math.max(0, Math.floor((Date.now() - Date.parse(createdAt)) / 86400000)) : null;
    return { ok: true, domain, createdAt, ageDays, registrar, source: 'RDAP (rdap.org)' };
  } catch (err) {
    return { ok: false, domain, error: err.message, source: 'RDAP (rdap.org)' };
  }
}

/**
 * Queries Certificate Transparency logs (crt.sh) for issued TLS certificates.
 */
export async function lookupCertificateTransparency(domain) {
  try {
    const data = await fetchJsonWithTimeout(`https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`, {}, 8000);
    if (!Array.isArray(data)) return { ok: false, error: 'Unexpected response', source: 'crt.sh' };
    const certs = data.slice(0, 8).map(c => ({
      issuer: c.issuer_name,
      commonName: c.common_name,
      notBefore: c.not_before,
      notAfter: c.not_after
    }));
    return { ok: true, count: data.length, recentCerts: certs, source: 'Certificate Transparency (crt.sh)' };
  } catch (err) {
    return { ok: false, error: err.message, source: 'crt.sh' };
  }
}

/**
 * Updates cached offline threat databases from free public feeds:
 * - URLhaus recent malware domains (abuse.ch)
 * - OpenPhish community feed
 * - CISA Known Exploited Vulnerabilities (KEV) count
 */
export async function refreshFreeThreatFeeds() {
  const result = {
    lastUpdated: new Date().toISOString(),
    urlhausDomains: [],
    openphishUrls: [],
    cisaKevCount: 0,
    cisaRecent: [],
    feedStatus: {}
  };

  // OpenPhish community feed
  try {
    const txt = await fetchTextWithTimeout('https://openphish.com/feed.txt', 8000);
    const urls = txt.split(/\r?\n/).map(l => l.trim()).filter(l => l.startsWith('http')).slice(0, 500);
    result.openphishUrls = urls;
    result.feedStatus.openphish = { ok: true, count: urls.length };
  } catch (err) {
    result.feedStatus.openphish = { ok: false, error: err.message };
  }

  // URLhaus recent online payloads CSV/text feed
  try {
    const txt = await fetchTextWithTimeout('https://urlhaus.abuse.ch/downloads/text_recent/', 8000);
    const domains = new Set();
    for (const line of txt.split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      try {
        const u = new URL(line.trim());
        domains.add(u.hostname.toLowerCase().replace(/^www\./, ''));
        if (domains.size >= 800) break;
      } catch {
        // skip malformed line
      }
    }
    result.urlhausDomains = Array.from(domains);
    result.feedStatus.urlhaus = { ok: true, count: result.urlhausDomains.length };
  } catch (err) {
    result.feedStatus.urlhaus = { ok: false, error: err.message };
  }

  // CISA Known Exploited Vulnerabilities catalog
  try {
    const kev = await fetchJsonWithTimeout('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {}, 8000);
    const vulns = Array.isArray(kev.vulnerabilities) ? kev.vulnerabilities : [];
    result.cisaKevCount = vulns.length;
    result.cisaRecent = vulns.slice(-6).reverse().map(v => ({
      cve: v.cveID,
      vendor: v.vendorProject,
      product: v.product,
      name: v.vulnerabilityName,
      dateAdded: v.dateAdded
    }));
    result.feedStatus.cisaKev = { ok: true, count: vulns.length };
  } catch (err) {
    result.feedStatus.cisaKev = { ok: false, error: err.message };
  }

  return result;
}

/**
 * Optional API-key-powered VirusTotal URL or SHA-256 lookup.
 */
export async function queryVirusTotalHash(sha256, apiKey) {
  if (!apiKey) return { configured: false, source: 'VirusTotal' };
  try {
    const data = await fetchJsonWithTimeout(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha256)}`, {
      headers: { 'x-apikey': apiKey }
    });
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const total = Object.values(stats).reduce((a, b) => a + (Number(b) || 0), 0);
    return {
      configured: true,
      ok: true,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      total,
      source: 'VirusTotal'
    };
  } catch (err) {
    return { configured: true, ok: false, error: err.message, source: 'VirusTotal' };
  }
}

/**
 * Optional API-key-powered Google Safe Browsing v4 Lookup.
 */
export async function queryGoogleSafeBrowsing(urlToCheck, apiKey) {
  if (!apiKey) return { configured: false, source: 'Google Safe Browsing' };
  try {
    const data = await fetchJsonWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'aegisguard-ai', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: urlToCheck }]
          }
        })
      }
    );
    const matches = Array.isArray(data.matches) ? data.matches : [];
    return {
      configured: true,
      ok: true,
      unsafe: matches.length > 0,
      threats: matches.map(m => m.threatType),
      source: 'Google Safe Browsing'
    };
  } catch (err) {
    return { configured: true, ok: false, error: err.message, source: 'Google Safe Browsing' };
  }
}

/**
 * Optional API-key-powered AlienVault OTX domain pulse lookup.
 */
export async function queryAlienVaultOtx(domain, apiKey) {
  if (!apiKey) return { configured: false, source: 'AlienVault OTX' };
  try {
    const data = await fetchJsonWithTimeout(
      `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/general`,
      { headers: { 'X-OTX-API-KEY': apiKey } }
    );
    return {
      configured: true,
      ok: true,
      pulseCount: data?.pulse_info?.count || 0,
      reputation: data?.reputation ?? null,
      source: 'AlienVault OTX'
    };
  } catch (err) {
    return { configured: true, ok: false, error: err.message, source: 'AlienVault OTX' };
  }
}

export const FEED_CATALOG = [
  { id: 'localDb', name: 'AegisGuard Offline Threat DB', type: 'Built-in (Offline)', keyRequired: false },
  { id: 'hibp', name: 'Have I Been Pwned (k-anonymity)', type: 'Live Free API', keyRequired: false },
  { id: 'openphish', name: 'OpenPhish Community Feed', type: 'Live Free Feed', keyRequired: false },
  { id: 'urlhaus', name: 'abuse.ch URLhaus', type: 'Live Free Feed', keyRequired: false },
  { id: 'rdap', name: 'RDAP / WHOIS Domain Age', type: 'Live Free API', keyRequired: false },
  { id: 'crtsh', name: 'Certificate Transparency (crt.sh)', type: 'Live Free API', keyRequired: false },
  { id: 'cisaKev', name: 'CISA Known Exploited Vulnerabilities', type: 'Live Free Feed', keyRequired: false },
  { id: 'nvd', name: 'NIST NVD / CVE Reference', type: 'Reference / API', keyRequired: false },
  { id: 'virusTotal', name: 'VirusTotal v3', type: 'Optional API Key', keyRequired: true },
  { id: 'googleSafeBrowsing', name: 'Google Safe Browsing v4', type: 'Optional API Key', keyRequired: true },
  { id: 'abuseIpDb', name: 'AbuseIPDB', type: 'Optional API Key', keyRequired: true },
  { id: 'alienVaultOtx', name: 'AlienVault OTX', type: 'Optional API Key', keyRequired: true },
  { id: 'phishTank', name: 'PhishTank', type: 'Optional API Key', keyRequired: true },
  { id: 'spamhaus', name: 'Spamhaus DBL (Reference)', type: 'Enterprise / DNS', keyRequired: true }
];
