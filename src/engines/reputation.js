import { BRAND_DATABASE, TRUSTED_HIGH_REPUTATION_DOMAINS } from '../../data/brands.js';
import {
  SUSPICIOUS_TLDS,
  HIGH_RISK_TLDS,
  KNOWN_BAD_DOMAINS,
  KNOWN_PHISHING_AND_SCAM_PATTERNS,
  URL_SHORTENERS
} from '../../data/threat-db.js';
import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';
import {
  safeParseUrl,
  isIpAddress,
  getRegistrableDomain,
  getTld,
  getSubdomains,
  hasPunycode,
  hasNonAsciiChars,
  hasMixedScripts,
  normalizeConfusables,
  shannonEntropy,
  levenshtein,
  domainSimilarity,
  getDomainLabel
} from '../utils/url.js';

/**
 * Website Reputation Engine: evaluates HTTPS/TLS, domain structure, TLD risk,
 * typosquatting, homograph/IDN attacks, brand similarity, blacklists, and
 * optional live intel (RDAP domain age, CT logs, feed matches).
 */
export function analyzeReputation(rawUrl, context = {}) {
  const parsed = safeParseUrl(rawUrl);
  const findings = [];
  let riskScore = 0; // 0 (safe) to 100 (critical risk)

  if (!parsed) {
    return {
      engine: 'reputation',
      label: 'Website Reputation',
      riskScore: 40,
      trustScore: 60,
      findings: [{
        id: 'invalid-url',
        severity: 'medium',
        title: 'Malformed or non-standard URL',
        simple: 'This web address could not be parsed cleanly, which can hide where it really leads.',
        technical: `Failed URL parse for input: ${String(rawUrl).slice(0, 120)}`
      }],
      meta: { valid: false }
    };
  }

  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const regDomain = getRegistrableDomain(hostname);
  const tld = getTld(hostname);
  const subdomains = getSubdomains(hostname);
  const label = getDomainLabel(hostname);
  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1' || hostname.endsWith('.local');
  const isTrusted = TRUSTED_HIGH_REPUTATION_DOMAINS.has(regDomain);

  // 1. HTTPS / TLS check
  if (protocol === 'http:' && !isLocal) {
    riskScore += 28;
    findings.push({
      id: 'insecure-http',
      severity: 'high',
      title: 'Unencrypted HTTP Connection',
      simple: 'This website does not use HTTPS encryption. Anyone on the same Wi-Fi could see or tamper with what you send.',
      technical: `Protocol is http:// on non-local host ${hostname} (missing TLS transport encryption).`
    });
  } else if (protocol === 'https:') {
    findings.push({
      id: 'https-active',
      severity: 'info',
      title: 'HTTPS Encryption Active',
      simple: 'Your connection to this website is encrypted in transit.',
      technical: `TLS transport active for ${hostname}. Note: HTTPS alone does not prove legitimacy.`
    });
  }

  // 2. Trusted reputation bonus
  if (isTrusted) {
    findings.push({
      id: 'high-reputation-domain',
      severity: 'info',
      title: 'Established High-Reputation Domain',
      simple: 'This domain belongs to a widely recognized and long-standing organization.',
      technical: `Matched TRUSTED_HIGH_REPUTATION_DOMAINS: ${regDomain}`
    });
  }

  // 3. Offline & Cached Live Threat Intelligence Blacklist Checks
  if (KNOWN_BAD_DOMAINS.has(regDomain) || KNOWN_BAD_DOMAINS.has(hostname)) {
    riskScore += 90;
    findings.push({
      id: 'local-blacklist-hit',
      severity: 'critical',
      title: 'Listed on Threat Blacklist',
      simple: 'This website is on a known list of dangerous phishing, scam, or malware sites.',
      technical: `Direct domain match in KNOWN_BAD_DOMAINS: ${regDomain}`,
      mitre: MITRE_MAPPINGS.PHISHING_URL
    });
  }

  const cachedIntel = context.cachedIntel || {};
  if (Array.isArray(cachedIntel.urlhausDomains) && cachedIntel.urlhausDomains.includes(regDomain)) {
    riskScore += 88;
    findings.push({
      id: 'urlhaus-hit',
      severity: 'critical',
      title: 'Flagged by URLhaus Malware Feed',
      simple: 'This website has been reported for distributing malware.',
      technical: `Matched cached abuse.ch URLhaus feed domain: ${regDomain}`,
      mitre: MITRE_MAPPINGS.DRIVE_BY
    });
  }
  if (Array.isArray(cachedIntel.openphishUrls) && cachedIntel.openphishUrls.some(u => rawUrl.startsWith(u) || u.includes(hostname))) {
    riskScore += 88;
    findings.push({
      id: 'openphish-hit',
      severity: 'critical',
      title: 'Flagged by OpenPhish Feed',
      simple: 'This site appears in the live OpenPhish database of active phishing websites.',
      technical: `Matched OpenPhish indicator for ${hostname}`,
      mitre: MITRE_MAPPINGS.PHISHING_URL
    });
  }

  // 4. Pattern matches from local threat DB
  for (const item of KNOWN_PHISHING_AND_SCAM_PATTERNS) {
    if (item.pattern.test(hostname) || item.pattern.test(rawUrl)) {
      const add = item.severity === 'critical' ? 65 : 42;
      riskScore += add;
      findings.push({
        id: 'pattern-' + item.category.toLowerCase().replace(/[^a-z0-9]/g, '-'),
        severity: item.severity,
        title: `Matches Known ${item.category} Pattern`,
        simple: `The web address closely resembles patterns commonly used by ${item.category.toLowerCase()} sites.`,
        technical: `Regex match (${item.source}): ${item.pattern.toString()}`,
        mitre: MITRE_MAPPINGS.PHISHING_URL
      });
      break;
    }
  }

  // 5. Direct IP Address URL
  if (isIpAddress(hostname) && !isLocal) {
    riskScore += 38;
    findings.push({
      id: 'raw-ip-host',
      severity: 'high',
      title: 'Uses Raw IP Address Instead of Domain Name',
      simple: 'Legitimate websites almost always use a readable domain name. Raw IP addresses often hide suspicious servers.',
      technical: `Host is literal IP address: ${hostname}`
    });
  }

  // 6. Punycode / Homograph / Mixed-Script Attack
  if (hasPunycode(hostname) || hasMixedScripts(hostname) || (hasNonAsciiChars(hostname) && !isTrusted)) {
    riskScore += 50;
    findings.push({
      id: 'homograph-attack',
      severity: 'critical',
      title: 'Possible Lookalike Character (Homograph) Attack',
      simple: 'This web address uses unusual foreign or encoded characters that can imitate a trusted website name.',
      technical: `IDN/Punycode/mixed-script detected in hostname: ${hostname}`,
      mitre: MITRE_MAPPINGS.HOMOGRAPH
    });
  }

  // 7. Typosquatting & Brand Similarity Check
  let impersonatedBrand = null;
  if (!isTrusted && !isLocal && !isIpAddress(hostname)) {
    const normalizedLabel = normalizeConfusables(label);
    const normalizedHost = normalizeConfusables(hostname);

    for (const brand of BRAND_DATABASE) {
      const isOfficial = brand.domains.some(d => regDomain === d || hostname.endsWith('.' + d));
      if (isOfficial) continue;

      const officialLabels = brand.domains.map(d => d.split('.')[0]);
      // Subdomain or hyphen stuffing (e.g., paypal.secure-login.xyz or microsoft-verify.com)
      const labelContainsBrand = officialLabels.some(ol => ol.length >= 4 && normalizedLabel.includes(ol) && normalizedLabel !== ol);
      const subdomainSpoof = subdomains.some(sub => officialLabels.includes(normalizeConfusables(sub)));

      if (subdomainSpoof) {
        impersonatedBrand = brand.name;
        riskScore += 52;
        findings.push({
          id: 'subdomain-brand-spoof',
          severity: 'critical',
          title: `Possible ${brand.name} Subdomain Impersonation`,
          simple: `This address puts "${brand.name}" before the real domain name (${regDomain}) to trick you into thinking it is official.`,
          technical: `Subdomain contains brand token for ${brand.name}, while registrable domain is ${regDomain}`,
          mitre: MITRE_MAPPINGS.HOMOGRAPH
        });
        break;
      }

      if (labelContainsBrand) {
        impersonatedBrand = brand.name;
        riskScore += 36;
        findings.push({
          id: 'brand-keyword-domain',
          severity: 'high',
          title: `Domain Uses "${brand.name}" Name Unofficially`,
          simple: `This site includes "${brand.name}" in its address, but it is NOT an official ${brand.name} website.`,
          technical: `Normalized label "${normalizedLabel}" embeds brand "${brand.name}" on non-official domain ${regDomain}`,
          mitre: MITRE_MAPPINGS.HOMOGRAPH
        });
        break;
      }

      // Close edit-distance typosquatting (e.g., g00gle, paypa1, microsft, arnazon)
      for (const ol of officialLabels) {
        if (ol.length < 5) continue;
        const distRaw = levenshtein(label, ol);
        const distNorm = levenshtein(normalizedLabel, ol);
        const sim = Math.max(domainSimilarity(label, ol), domainSimilarity(normalizedLabel, ol));
        if ((distNorm === 0 && label !== ol) || (distRaw === 1 && sim >= 0.78) || (ol.length >= 7 && distNorm <= 2 && sim >= 0.75)) {
          impersonatedBrand = brand.name;
          riskScore += 55;
          findings.push({
            id: 'typosquatting',
            severity: 'critical',
            title: `Lookalike Typosquatting of ${brand.name}`,
            simple: `This website name (${regDomain}) looks dangerously similar to ${brand.name} (${brand.domains[0]}). Double-check the spelling.`,
            technical: `Edit distance raw=${distRaw}, normalized=${distNorm}, similarity=${sim} against ${ol} (normalized host: ${normalizedHost})`,
            mitre: MITRE_MAPPINGS.HOMOGRAPH
          });
          break;
        }
      }
      if (impersonatedBrand) break;
    }
  }

  // 8. Suspicious / High-Risk TLD
  if (HIGH_RISK_TLDS.has(tld) && !isTrusted) {
    riskScore += 22;
    findings.push({
      id: 'high-risk-tld',
      severity: 'medium',
      title: `High-Risk Domain Extension (.${tld})`,
      simple: `Websites ending in ".${tld}" are frequently abused for spam, phishing, and scams.`,
      technical: `TLD ".${tld}" is present in HIGH_RISK_TLDS.`
    });
  } else if (SUSPICIOUS_TLDS.has(tld) && !isTrusted) {
    riskScore += 10;
    findings.push({
      id: 'suspicious-tld',
      severity: 'low',
      title: `Less Common / Frequently Abused Extension (.${tld})`,
      simple: `Be extra careful with sites ending in ".${tld}" before entering personal or payment info.`,
      technical: `TLD ".${tld}" is present in SUSPICIOUS_TLDS.`
    });
  }

  // 9. Excessive subdomains, hyphens, or random high-entropy domain name
  if (subdomains.length >= 3 && !isTrusted) {
    riskScore += 18;
    findings.push({
      id: 'deep-subdomain',
      severity: 'medium',
      title: 'Unusually Long Subdomain Chain',
      simple: 'This web address uses many layered parts, a trick often used to hide the real website name.',
      technical: `Detected ${subdomains.length} subdomains: ${subdomains.join('.')}`
    });
  }

  const hyphenCount = (label.match(/-/g) || []).length;
  if (hyphenCount >= 3 && !isTrusted) {
    riskScore += 14;
    findings.push({
      id: 'hyphen-stuffing',
      severity: 'low',
      title: 'Excessive Hyphens in Domain Name',
      simple: 'Domain names packed with many dashes are commonly created for temporary scam sites.',
      technical: `Label "${label}" contains ${hyphenCount} hyphens.`
    });
  }

  const labelEntropy = shannonEntropy(label);
  if (label.length >= 12 && labelEntropy >= 3.6 && !isTrusted) {
    riskScore += 16;
    findings.push({
      id: 'high-entropy-domain',
      severity: 'medium',
      title: 'Random-Looking Domain Name',
      simple: 'This domain looks randomly generated rather than like a real brand name.',
      technical: `Shannon entropy of "${label}" is ${labelEntropy} bits/char (threshold ≥ 3.6).`
    });
  }

  // 10. URL Shortener warning
  if (URL_SHORTENERS.has(regDomain)) {
    riskScore += 12;
    findings.push({
      id: 'url-shortener',
      severity: 'low',
      title: 'Shortened Link Detected',
      simple: 'This link hides its final destination. Make sure you verify where it redirects.',
      technical: `Shortener domain detected: ${regDomain}`
    });
  }

  // 11. Domain Age (when provided by RDAP / WHOIS context)
  if (context.domainInfo && typeof context.domainInfo.ageDays === 'number') {
    const age = context.domainInfo.ageDays;
    if (age < 14) {
      riskScore += 45;
      findings.push({
        id: 'newly-registered-critical',
        severity: 'high',
        title: `Very Newly Registered Domain (${age} days old)`,
        simple: 'This website was created less than 2 weeks ago. Scammers often launch brand-new domains and abandon them quickly.',
        technical: `RDAP registration date: ${context.domainInfo.createdAt || 'unknown'} (${age} days old).`
      });
    } else if (age < 90) {
      riskScore += 20;
      findings.push({
        id: 'newly-registered-medium',
        severity: 'medium',
        title: `Young Domain (${age} days old)`,
        simple: 'This website is relatively new. Verify reviews before sharing payment or account details.',
        technical: `RDAP registration date: ${context.domainInfo.createdAt || 'unknown'} (${age} days old).`
      });
    } else {
      findings.push({
        id: 'established-domain-age',
        severity: 'info',
        title: `Domain Registered ${Math.floor(age / 365)}y ${Math.floor((age % 365) / 30)}m Ago`,
        simple: 'This website has existed for a while, which is generally a positive signal.',
        technical: `RDAP age: ${age} days (${context.domainInfo.registrar || 'Registrar unavailable'}).`
      });
    }
  }

  // 12. Unusual port
  if (parsed.port && !['80', '443'].includes(parsed.port) && !isLocal) {
    riskScore += 15;
    findings.push({
      id: 'nonstandard-port',
      severity: 'low',
      title: `Non-Standard Web Port (:${parsed.port})`,
      simple: 'Normal websites almost never include a port number in the address.',
      technical: `Explicit port ${parsed.port} on ${hostname}.`
    });
  }

  // Trusted domain baseline dampener (unless explicitly blacklisted)
  if (isTrusted && riskScore < 50) {
    riskScore = Math.max(0, riskScore - 10);
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

  return {
    engine: 'reputation',
    label: 'Website Reputation',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: {
      valid: true,
      protocol,
      hostname,
      registrableDomain: regDomain,
      tld,
      entropy: labelEntropy,
      isHttps: protocol === 'https:',
      isTrustedDomain: isTrusted,
      isHomograph: hasPunycode(hostname) || hasMixedScripts(hostname),
      impersonatedBrand,
      domainAgeDays: context.domainInfo ? context.domainInfo.ageDays : null,
      registrar: context.domainInfo ? context.domainInfo.registrar : null
    }
  };
}
