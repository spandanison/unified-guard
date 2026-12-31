import { lookupBreachByDomain } from '../../data/breaches.js';
import { sha1Hex, analyzePasswordStrength } from '../utils/crypto-hash.js';
import { getRegistrableDomain, safeParseUrl } from '../utils/url.js';

/**
 * Password & Data Breach Intelligence Engine:
 * - Looks up historical company data breaches by domain
 * - Evaluates password strength & entropy locally
 * - Performs privacy-preserving k-anonymity SHA-1 breach checks (only 5 hex chars sent)
 */
export function analyzeBreachHistory(rawUrl) {
  const parsed = safeParseUrl(rawUrl);
  const regDomain = parsed ? getRegistrableDomain(parsed.hostname) : String(rawUrl || '').toLowerCase();
  const breaches = lookupBreachByDomain(regDomain);
  const findings = [];
  let riskScore = 0;

  if (breaches.length > 0) {
    for (const b of breaches) {
      const add = b.severity === 'critical' ? 22 : b.severity === 'high' ? 14 : b.severity === 'medium' ? 8 : 3;
      riskScore += add;
      const countText = b.leakedAccounts > 0 ? `${b.leakedAccounts.toLocaleString()} accounts` : 'support records';
      findings.push({
        id: `breach-${b.domain}-${b.breachDate}`,
        severity: b.severity === 'critical' ? 'high' : b.severity === 'high' ? 'medium' : 'low',
        title: `Past Data Breach: ${b.company} (${b.breachDate})`,
        simple: `${b.company} suffered a data breach in ${b.breachDate.slice(0, 4)} affecting ${countText}. ${b.recommendedAction}`,
        technical: `Exposed: ${b.exposedData.join(', ')}. Summary: ${b.summary}`
      });
    }
  } else {
    findings.push({
      id: 'no-known-breach',
      severity: 'info',
      title: 'No Major Historical Breach in Local Database',
      simple: 'This domain does not appear in our curated list of major public data breaches.',
      technical: `Checked local breach DB for domain: ${regDomain}`
    });
  }

  riskScore = Math.min(45, riskScore); // Past breach informs hygiene risk without calling legitimate sites "malware"

  return {
    engine: 'breach',
    label: 'Data Breach Intelligence',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: {
      domain: regDomain,
      breachCount: breaches.length,
      breaches
    }
  };
}

/**
 * Checks a password against the Have I Been Pwned Pwned Passwords API using
 * SHA-1 k-anonymity. Only the first 5 characters of the SHA-1 hash are sent over HTTPS.
 */
export async function checkPasswordKAnonymity(password, { enableNetwork = true, fetchImpl = globalThis.fetch } = {}) {
  const strength = analyzePasswordStrength(password);
  const fullHash = (await sha1Hex(password)).toUpperCase();
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  if (!enableNetwork || typeof fetchImpl !== 'function') {
    return {
      strength,
      checkedOnline: false,
      pwned: null,
      breachCount: 0,
      note: 'Offline mode enabled — only local strength analysis was performed.'
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal
    });
    clearTimeout(timer);

    if (!resp.ok) {
      throw new Error(`HIBP HTTP ${resp.status}`);
    }
    const text = await resp.text();
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const [hashSuffix, countStr] = line.split(':');
      if (hashSuffix && hashSuffix.trim().toUpperCase() === suffix) {
        const count = parseInt((countStr || '0').trim(), 10) || 0;
        if (count > 0) {
          return {
            strength,
            checkedOnline: true,
            pwned: true,
            breachCount: count,
            prefixSent: prefix,
            note: `Exposed in ${count.toLocaleString()} known breach record(s). Change this password immediately.`
          };
        }
      }
    }
    return {
      strength,
      checkedOnline: true,
      pwned: false,
      breachCount: 0,
      prefixSent: prefix,
      note: 'Not found in known Have I Been Pwned password breaches.'
    };
  } catch (err) {
    return {
      strength,
      checkedOnline: false,
      pwned: null,
      breachCount: 0,
      error: err.message,
      note: 'Could not reach breach intelligence service right now; local strength check completed.'
    };
  }
}
