import { BRAND_DATABASE, TRUSTED_HIGH_REPUTATION_DOMAINS } from '../../data/brands.js';
import { SUSPICIOUS_PATH_KEYWORDS } from '../../data/threat-db.js';
import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';
import { safeParseUrl, getRegistrableDomain } from '../utils/url.js';

/**
 * Phishing Detection Engine: detects fake login pages, credential harvesting,
 * brand impersonation (Microsoft, Google, Apple, Facebook, banking, gov, edu),
 * OAuth/QR phishing, URL @ tricks, redirect chains, and cross-origin form exfiltration.
 */
export function analyzePhishing(rawUrl, pageData = {}, context = {}) {
  const parsed = safeParseUrl(rawUrl);
  const findings = [];
  let riskScore = 0;

  if (!parsed) {
    return { engine: 'phishing', label: 'Phishing Detection', riskScore: 0, trustScore: 100, findings, meta: {} };
  }

  const hostname = parsed.hostname.toLowerCase();
  const regDomain = getRegistrableDomain(hostname);
  const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
  const isTrusted = TRUSTED_HIGH_REPUTATION_DOMAINS.has(regDomain);

  // 1. "@" symbol URL credential/authority trick (https://google.com@evil.xyz)
  if (rawUrl.includes('@') && rawUrl.indexOf('@') < rawUrl.indexOf(parsed.pathname || '/', 8)) {
    riskScore += 62;
    findings.push({
      id: 'url-at-symbol',
      severity: 'critical',
      title: 'Deceptive "@" Symbol in Web Address',
      simple: 'Everything before the "@" is ignored by your browser—this trick makes fake sites look like trusted ones.',
      technical: `Userinfo/authority confusion detected in URL: ${rawUrl.slice(0, 140)}`,
      mitre: MITRE_MAPPINGS.PHISHING_URL
    });
  }

  // 2. Suspicious path keywords (login, verify, oauth, suspended, seed-phrase)
  const matchedPathWords = SUSPICIOUS_PATH_KEYWORDS.filter(kw => pathAndQuery.includes(kw));
  if (matchedPathWords.length >= 2 && !isTrusted) {
    riskScore += 28;
    findings.push({
      id: 'phishing-path-keywords',
      severity: 'medium',
      title: 'Sensitive Action Keywords in URL',
      simple: 'This web address contains multiple account-verification words often used in phishing links.',
      technical: `Matched path/query tokens: ${matchedPathWords.slice(0, 6).join(', ')}`,
      mitre: MITRE_MAPPINGS.PHISHING_URL
    });
  }

  // 3. Open-redirect / nested URL parameter check
  if (/(redirect|return|next|goto|url|dest|continue)=https?%3a%2f%2f/i.test(parsed.search) && !isTrusted) {
    riskScore += 22;
    findings.push({
      id: 'nested-redirect-param',
      severity: 'medium',
      title: 'Hidden Redirect Parameter in URL',
      simple: 'This link may silently bounce you to a completely different website.',
      technical: `Encoded target URL found in query string: ${parsed.search.slice(0, 140)}`
    });
  }

  // 4. Multi-hop redirect chain check
  const redirects = Array.isArray(context.redirectChain) ? context.redirectChain : [];
  if (redirects.length >= 3) {
    riskScore += 24;
    findings.push({
      id: 'redirect-chain',
      severity: 'medium',
      title: `Long Redirect Chain (${redirects.length} hops)`,
      simple: 'You were bounced through multiple web addresses to reach this page—a common tactic to evade security filters.',
      technical: `Redirect chain: ${redirects.slice(0, 6).join(' -> ')}`
    });
  }

  // 5. DOM / Form / Password Credential Harvesting Analysis
  const hasPasswordField = Boolean(pageData.hasPasswordField || (pageData.passwordFieldCount || 0) > 0);
  const forms = Array.isArray(pageData.forms) ? pageData.forms : [];
  const titleText = (pageData.title || '').toLowerCase();
  const bodySample = (pageData.textSample || '').toLowerCase();
  const combinedText = `${titleText} ${bodySample}`;

  // Cross-origin form submission
  for (const form of forms) {
    if (form.hasPassword && form.action) {
      const actionUrl = safeParseUrl(form.action);
      if (actionUrl) {
        const actionReg = getRegistrableDomain(actionUrl.hostname);
        if (actionReg && actionReg !== regDomain && !TRUSTED_HIGH_REPUTATION_DOMAINS.has(actionReg)) {
          riskScore += 58;
          findings.push({
            id: 'cross-origin-password-form',
            severity: 'critical',
            title: 'Password Sent to a Different Website',
            simple: `If you enter your password here, it will be sent to "${actionReg}" instead of "${regDomain}". Do NOT log in.`,
            technical: `Password <form action="${form.action}"> posts cross-origin (${regDomain} -> ${actionReg}).`,
            mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
          });
          break;
        }
        if (actionUrl.protocol === 'http:') {
          riskScore += 55;
          findings.push({
            id: 'http-password-post',
            severity: 'critical',
            title: 'Password Submitted Over Unencrypted HTTP',
            simple: 'This login form sends your password in plain text without encryption.',
            technical: `Form action uses insecure http:// endpoint: ${form.action}`,
            mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
          });
        }
      }
    }
  }

  // Insecure password page (HTTP)
  if (hasPasswordField && parsed.protocol === 'http:' && hostname !== 'localhost' && hostname !== '127.0.0.1') {
    riskScore += 48;
    findings.push({
      id: 'password-on-http',
      severity: 'critical',
      title: 'Login Form on Unencrypted Page',
      simple: 'Never type a password on an HTTP page—it can be intercepted in transit.',
      technical: `Password input detected on non-TLS page (${rawUrl}).`,
      mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
    });
  }

  // Visual / Brand Content Impersonation Check (compares title/content/theme against official brand domains)
  let impersonatedBrand = null;
  if (!isTrusted) {
    for (const brand of BRAND_DATABASE) {
      const isOfficial = brand.domains.some(d => regDomain === d || hostname.endsWith('.' + d));
      if (isOfficial) continue;

      const keywordHits = brand.keywords.filter(kw => combinedText.includes(kw));
      const titleHit = brand.keywords.some(kw => titleText.includes(kw));

      if (titleHit && hasPasswordField) {
        impersonatedBrand = brand.name;
        riskScore += 70;
        findings.push({
          id: 'fake-brand-login',
          severity: 'critical',
          title: `Likely Fake ${brand.name} Login Page`,
          simple: `This page asks for a password and pretends to be ${brand.name}, but its real address is "${regDomain}".`,
          technical: `Title/keyword impersonation for "${brand.name}" + password field on non-official domain ${regDomain}. Official: ${brand.domains[0]}`,
          mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
        });
        break;
      }

      if (keywordHits.length >= 2 && (hasPasswordField || /verify|suspended|locked|sign in|log in|confirm account|urgent/i.test(combinedText))) {
        impersonatedBrand = brand.name;
        riskScore += 52;
        findings.push({
          id: 'brand-phishing-content',
          severity: 'high',
          title: `Suspected ${brand.name} Impersonation`,
          simple: `This website talks about ${brand.name} and urges account action, even though it isn't owned by ${brand.name}.`,
          technical: `Matched ${keywordHits.length} brand keywords (${keywordHits.join(', ')}) + urgency/login signals on ${regDomain}.`,
          mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
        });
        break;
      }
    }
  }

  // 6. OAuth / Consent Phishing heuristic
  if (!isTrusted && /oauth|authorize.*app|grant.*access.*mailbox|read.*your.*emails/i.test(pathAndQuery + ' ' + combinedText)) {
    if (/suspicious|verify your identity|keep access|renew token/i.test(combinedText)) {
      riskScore += 30;
      findings.push({
        id: 'oauth-phishing',
        severity: 'high',
        title: 'Potential OAuth Consent Phishing',
        simple: 'This page asks you to grant account permissions under suspicious wording. Verify the requesting app carefully.',
        technical: 'OAuth/permission keywords combined with account-verification urgency on non-trusted domain.'
      });
    }
  }

  // 7. QR Code Phishing heuristic
  if ((pageData.qrCodeCount || 0) > 0 && hasPasswordField === false && !isTrusted) {
    if (/scan.*qr|verify.*phone|mfa|2fa|authenticator|login with qr/i.test(combinedText)) {
      riskScore += 20;
      findings.push({
        id: 'qr-phishing',
        severity: 'medium',
        title: 'Suspicious QR Code Login / Verification',
        simple: 'Scammers increasingly hide phishing links inside QR codes to move you onto your phone where protections are weaker.',
        technical: `Detected ${pageData.qrCodeCount} QR-like image(s) paired with login/MFA prompt on ${regDomain}.`
      });
    }
  }

  // 8. Data URI phishing page
  if (rawUrl.startsWith('data:text/html')) {
    riskScore += 75;
    findings.push({
      id: 'data-uri-phish',
      severity: 'critical',
      title: 'Inline Data-URI Page',
      simple: 'This page is loaded directly from embedded code rather than a real website—a classic phishing technique.',
      technical: 'Navigation uses data:text/html scheme.',
      mitre: MITRE_MAPPINGS.PHISHING_URL
    });
  }

  // 9. Brand visual theme similarity bonus clue (if dominant color matches impersonated brand)
  if (impersonatedBrand && pageData.themeColor) {
    const brandObj = BRAND_DATABASE.find(b => b.name === impersonatedBrand);
    if (brandObj && brandObj.themeColor && pageData.themeColor.toLowerCase() === brandObj.themeColor.toLowerCase()) {
      riskScore += 10;
      findings.push({
        id: 'visual-brand-match',
        severity: 'high',
        title: `Visual Styling Matches ${impersonatedBrand}`,
        simple: `The page colors also mimic ${impersonatedBrand}'s official design.`,
        technical: `Theme color ${pageData.themeColor} matches ${impersonatedBrand} signature.`
      });
    }
  }

  // 10. Fake university / government portal detection
  if (!isTrusted && /\.(gov|edu)$/.test(regDomain) === false) {
    if (/(university portal|student login|tax refund|irs portal|passport renewal|benefits claim|national id)/i.test(combinedText) && hasPasswordField) {
      riskScore += 42;
      findings.push({
        id: 'fake-gov-edu-portal',
        severity: 'high',
        title: 'Unofficial Government or University Login Portal',
        simple: `This page looks like a government or school login, but it does not use an official ".gov" or ".edu" address (${regDomain}).`,
        technical: `Portal keywords + password field detected on non-gov/edu domain ${regDomain}.`
      });
    }
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

  return {
    engine: 'phishing',
    label: 'Phishing Detection',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: {
      hasPasswordField,
      impersonatedBrand,
      redirectCount: redirects.length
    }
  };
}
