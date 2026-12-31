import { CONFUSABLE_MAP } from '../../data/threat-db.js';

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'co.jp', 'ne.jp', 'or.jp',
  'com.au', 'net.au', 'org.au', 'gov.au', 'co.in', 'net.in', 'org.in',
  'com.br', 'com.mx', 'co.nz', 'co.za', 'com.cn', 'com.hk', 'com.sg',
  'co.kr', 'com.tr', 'com.ar', 'com.co', 'gov.in', 'edu.au'
]);

export function safeParseUrl(rawUrl) {
  try {
    return new URL(rawUrl);
  } catch {
    try {
      return new URL('https://' + rawUrl);
    } catch {
      return null;
    }
  }
}

export function isIpAddress(hostname) {
  if (!hostname) return false;
  const h = hostname.replace(/^\[|\]$/g, '');
  // IPv4
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) return true;
  // IPv6
  if (h.includes(':') && /^[0-9a-fA-F:]+$/.test(h)) return true;
  // Decimal or hex encoded IPv4 (e.g. 0x7f000001 or 2130706433)
  if (/^0x[0-9a-fA-F]+$/.test(h) || /^\d{8,10}$/.test(h)) return true;
  return false;
}

export function getRegistrableDomain(hostname) {
  if (!hostname) return '';
  const h = hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  if (isIpAddress(h)) return h;
  const parts = h.split('.').filter(Boolean);
  if (parts.length <= 2) return h;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function getTld(hostname) {
  if (!hostname || isIpAddress(hostname)) return '';
  const parts = hostname.toLowerCase().replace(/\.$/, '').split('.');
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

export function getSubdomains(hostname) {
  const reg = getRegistrableDomain(hostname);
  const h = hostname.toLowerCase().replace(/\.$/, '');
  if (!reg || h === reg) return [];
  const prefix = h.slice(0, h.length - reg.length - 1);
  return prefix ? prefix.split('.').filter(Boolean) : [];
}

/**
 * Pure-JS punycode/IDN detector & basic confusable normalizer.
 */
export function hasPunycode(hostname) {
  return /(^|\.)xn--/i.test(hostname || '');
}

export function hasNonAsciiChars(str) {
  return /[^\x00-\x7F]/.test(str || '');
}

export function hasMixedScripts(str) {
  if (!str) return false;
  const hasLatin = /[a-zA-Z]/.test(str);
  const hasCyrillic = /[\u0400-\u04FF]/.test(str);
  const hasGreek = /[\u0370-\u03FF]/.test(str);
  return (hasLatin && hasCyrillic) || (hasLatin && hasGreek) || (hasCyrillic && hasGreek);
}

export function normalizeConfusables(input) {
  if (!input) return '';
  let out = input.toLowerCase();
  // Common multi-char visual tricks
  out = out.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
  let result = '';
  for (const ch of out) {
    result += CONFUSABLE_MAP[ch] || ch;
  }
  return result;
}

export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  const len = str.length;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function levenshtein(a, b) {
  const s = (a || '').toLowerCase();
  const t = (b || '').toLowerCase();
  if (s === t) return 0;
  if (s.length === 0) return t.length;
  if (t.length === 0) return s.length;

  const prev = new Array(t.length + 1);
  const curr = new Array(t.length + 1);
  for (let j = 0; j <= t.length; j++) prev[j] = j;

  for (let i = 1; i <= s.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= t.length; j++) prev[j] = curr[j];
  }
  return prev[t.length];
}

export function domainSimilarity(a, b) {
  const s = (a || '').toLowerCase();
  const t = (b || '').toLowerCase();
  const maxLen = Math.max(s.length, t.length);
  if (maxLen === 0) return 1;
  const dist = levenshtein(s, t);
  return Number((1 - dist / maxLen).toFixed(3));
}

/**
 * Strips TLD from a registrable domain to compare brand labels (e.g. "paypa1.com" -> "paypa1").
 */
export function getDomainLabel(hostname) {
  const reg = getRegistrableDomain(hostname);
  if (!reg || isIpAddress(reg)) return reg;
  return reg.split('.')[0];
}
