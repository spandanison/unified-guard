import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';

const HIGH_RISK_PERMISSIONS = {
  debugger: { weight: 30, reason: 'Can inspect and modify everything inside every browser tab.' },
  proxy: { weight: 22, reason: 'Can reroute all your internet traffic through an external server.' },
  cookies: { weight: 16, reason: 'Can read login cookies and session tokens for websites.' },
  webRequestBlocking: { weight: 18, reason: 'Can intercept, alter, or redirect web requests.' },
  management: { weight: 18, reason: 'Can view, disable, or uninstall your other extensions.' },
  nativeMessaging: { weight: 20, reason: 'Can communicate with programs outside your browser.' },
  clipboardRead: { weight: 16, reason: 'Can read anything you copy to your clipboard.' },
  history: { weight: 10, reason: 'Can read your entire browsing history.' },
  tabs: { weight: 6, reason: 'Can see URLs and titles of open tabs.' },
  downloads: { weight: 10, reason: 'Can manage and trigger file downloads.' },
  scripting: { weight: 12, reason: 'Can inject custom code into web pages.' },
  declarativeNetRequest: { weight: 6, reason: 'Can modify or block network requests.' },
  browsingData: { weight: 12, reason: 'Can delete browsing data and cache.' },
  privacy: { weight: 10, reason: 'Can modify browser privacy settings.' }
};

/**
 * Browser Security Monitor: audits installed browser extensions for dangerous
 * permission combinations, broad host access, sideloaded installs, and conflicts.
 */
export function auditExtensions(extensions = [], selfId = '') {
  const results = [];
  const conflictGroups = {
    proxy: [],
    adblock: []
  };

  for (const ext of extensions) {
    if (!ext || ext.id === selfId || ext.type !== 'extension') continue;

    const perms = Array.isArray(ext.permissions) ? ext.permissions : [];
    const hosts = Array.isArray(ext.hostPermissions) ? ext.hostPermissions : [];
    const allUrls = hosts.some(h => h === '<all_urls>' || h === '*://*/*' || h === 'https://*/*');
    let riskScore = 0;
    const reasons = [];

    for (const p of perms) {
      if (HIGH_RISK_PERMISSIONS[p]) {
        riskScore += HIGH_RISK_PERMISSIONS[p].weight;
        reasons.push({ permission: p, explanation: HIGH_RISK_PERMISSIONS[p].reason });
      }
    }

    if (allUrls) {
      riskScore += 18;
      reasons.push({ permission: '<all_urls>', explanation: 'Has permission to read and change data on EVERY website you visit.' });
    }

    // Toxic combination detection
    if (allUrls && perms.includes('cookies')) {
      riskScore += 20;
      reasons.push({ permission: 'combo:all_urls+cookies', explanation: 'High-risk combo: can access login sessions across all websites.' });
    }
    if (allUrls && perms.includes('scripting') && perms.includes('clipboardRead')) {
      riskScore += 22;
      reasons.push({ permission: 'combo:inject+clipboard', explanation: 'High-risk combo: can inject code into pages and read your clipboard.' });
    }
    if (ext.installType === 'development' || ext.installType === 'sideload') {
      riskScore += 16;
      reasons.push({ permission: `install:${ext.installType}`, explanation: 'Not installed from the official Chrome Web Store (developer/sideloaded).' });
    }

    if (ext.enabled && perms.includes('proxy')) conflictGroups.proxy.push(ext.name);
    if (ext.enabled && /adblock|ublock|adguard/i.test(ext.name)) conflictGroups.adblock.push(ext.name);

    riskScore = Math.min(100, riskScore);
    const level = riskScore >= 65 ? 'HIGH_RISK' : riskScore >= 35 ? 'CAUTION' : 'LOW_RISK';

    results.push({
      id: ext.id,
      name: ext.name,
      version: ext.version || '',
      enabled: Boolean(ext.enabled),
      installType: ext.installType || 'normal',
      riskScore,
      level,
      permissionsCount: perms.length,
      allUrls,
      reasons,
      mitre: riskScore >= 65 ? MITRE_MAPPINGS.MALICIOUS_EXT : null
    });
  }

  const conflicts = [];
  if (conflictGroups.proxy.length > 1) {
    conflicts.push({
      type: 'Proxy/VPN Conflict',
      extensions: conflictGroups.proxy,
      message: 'Multiple proxy/VPN extensions are active and may conflict or leak traffic.'
    });
  }
  if (conflictGroups.adblock.length > 1) {
    conflicts.push({
      type: 'Ad Blocker Overlap',
      extensions: conflictGroups.adblock,
      message: 'Multiple ad blockers are enabled; keeping one reduces CPU/RAM usage and prevents breakage.'
    });
  }

  results.sort((a, b) => b.riskScore - a.riskScore);
  return {
    totalAudited: results.length,
    highRiskCount: results.filter(r => r.level === 'HIGH_RISK').length,
    conflicts,
    extensions: results
  };
}
