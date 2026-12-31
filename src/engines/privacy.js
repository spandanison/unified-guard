import { TRACKER_DOMAINS, SESSION_REPLAY_SIGNATURES, FINGERPRINT_SIGNATURES } from '../../data/trackers.js';
import { safeParseUrl, getRegistrableDomain } from '../utils/url.js';

/**
 * Privacy & Fingerprinting Engine: detects third-party trackers, session replay,
 * mouse tracking, Canvas/Audio/WebGL fingerprinting, clipboard stealing,
 * webcam/mic/notification permission abuse, and hidden analytics.
 */
export function analyzePrivacy(rawUrl, pageData = {}) {
  const parsed = safeParseUrl(rawUrl);
  const hostReg = parsed ? getRegistrableDomain(parsed.hostname) : '';
  const findings = [];
  let riskScore = 0;

  const externalScripts = Array.isArray(pageData.externalScripts) ? pageData.externalScripts : [];
  const externalDomains = Array.isArray(pageData.thirdPartyDomains) ? pageData.thirdPartyDomains : [];
  const events = pageData.runtimeEvents || {};

  const matchedTrackers = new Map();
  const allExternalHosts = new Set(externalDomains);
  for (const src of externalScripts) {
    const u = safeParseUrl(src);
    if (u) {
      const reg = getRegistrableDomain(u.hostname);
      if (reg && reg !== hostReg) allExternalHosts.add(reg);
    }
  }

  for (const extDomain of allExternalHosts) {
    const hit = TRACKER_DOMAINS.find(t => extDomain === t.domain || extDomain.endsWith('.' + t.domain));
    if (hit) matchedTrackers.set(hit.domain, hit);
  }

  const trackers = Array.from(matchedTrackers.values());
  const sessionReplayHits = trackers.filter(t => t.category === 'Session Replay');
  const fingerprintTrackerHits = trackers.filter(t => t.category === 'Fingerprinting');
  const adTrackers = trackers.filter(t => /tracking|advertising|retargeting|ads/i.test(t.category));

  // Script regex matches for replay/fingerprinting libraries
  const scriptConcat = (externalScripts.join(' ') + ' ' + (pageData.scriptSamples || []).join(' '));
  const hasReplayScript = sessionReplayHits.length > 0 || SESSION_REPLAY_SIGNATURES.some(rx => rx.test(scriptConcat));
  const hasFingerprintLib = fingerprintTrackerHits.length > 0 || FINGERPRINT_SIGNATURES.some(rx => rx.test(scriptConcat));

  // Runtime fingerprinting events reported by content/inpage-hooks.js
  const canvasFP = (events.canvasFingerprint || 0) > 0;
  const audioFP = (events.audioFingerprint || 0) > 0;
  const webglFP = (events.webglFingerprint || 0) > 0;
  const clipboardRead = (events.clipboardReads || 0) > 0;
  const clipboardWrite = (events.clipboardWrites || 0) > 0;
  const micRequested = Boolean(events.micPermissionRequested);
  const camRequested = Boolean(events.cameraPermissionRequested);
  const notifSpam = (events.notificationPrompts || 0) > 0;

  const fpMethods = [];
  if (canvasFP) fpMethods.push('Canvas');
  if (audioFP) fpMethods.push('AudioContext');
  if (webglFP) fpMethods.push('WebGL');

  if (fpMethods.length > 0 || hasFingerprintLib) {
    riskScore += Math.min(45, 16 + fpMethods.length * 10 + (hasFingerprintLib ? 14 : 0));
    findings.push({
      id: 'browser-fingerprinting',
      severity: fpMethods.length >= 2 || hasFingerprintLib ? 'high' : 'medium',
      title: `Browser Fingerprinting Detected${fpMethods.length ? ` (${fpMethods.join(', ')})` : ''}`,
      simple: 'This website collects unique details about your graphics card, screen, or audio setup to identify and track you even without cookies.',
      technical: `Detected fingerprinting APIs: [${fpMethods.join(', ') || 'Library signature'}]. Library hits: ${fingerprintTrackerHits.map(t => t.domain).join(', ') || 'none'}.`
    });
  }

  if (hasReplayScript) {
    riskScore += 22;
    findings.push({
      id: 'session-replay',
      severity: 'medium',
      title: 'Session Replay / Mouse Tracking Active',
      simple: 'This site records your mouse movements, scrolling, clicks, and page interactions to replay your visit later.',
      technical: `Session replay trackers: ${sessionReplayHits.map(t => t.domain).join(', ') || 'signature match (rrweb/replay)'}.`
    });
  }

  if (trackers.length >= 6) {
    riskScore += 20;
    findings.push({
      id: 'excessive-trackers',
      severity: 'medium',
      title: `Excessive Tracking (${trackers.length} trackers found)`,
      simple: 'A large number of tracking and advertising companies are watching your activity on this page.',
      technical: `Matched tracker domains: ${trackers.map(t => `${t.domain} (${t.category})`).join(', ')}`
    });
  } else if (trackers.length > 0) {
    riskScore += Math.min(12, trackers.length * 2);
    findings.push({
      id: 'trackers-present',
      severity: 'info',
      title: `${trackers.length} Third-Party Tracker${trackers.length > 1 ? 's' : ''} Detected`,
      simple: 'This page includes analytics or advertising tools from third-party companies.',
      technical: `Trackers: ${trackers.map(t => t.domain).join(', ')}`
    });
  }

  if (clipboardRead) {
    riskScore += 24;
    findings.push({
      id: 'clipboard-read',
      severity: 'high',
      title: 'Background Clipboard Access Detected',
      simple: 'This site tried to read what you have copied to your clipboard. Copied passwords or crypto addresses could be exposed.',
      technical: `Clipboard read calls intercepted: ${events.clipboardReads}.`
    });
  }

  if (events.clipboardCryptoSwap) {
    riskScore += 55;
    findings.push({
      id: 'clipboard-hijack',
      severity: 'critical',
      title: 'Clipboard Content Silently Altered',
      simple: 'This website changed text on your clipboard to a different crypto wallet address!',
      technical: 'Clipboard write attempted to replace a cryptocurrency address with a different destination.'
    });
  } else if (clipboardWrite && !events.userInitiatedCopy) {
    riskScore += 16;
    findings.push({
      id: 'unprompted-clipboard-write',
      severity: 'medium',
      title: 'Unexpected Clipboard Modification',
      simple: 'This website altered your clipboard contents without an obvious copy action.',
      technical: `Clipboard write count: ${events.clipboardWrites}.`
    });
  }

  if (camRequested || micRequested) {
    const perms = [camRequested ? 'Camera' : null, micRequested ? 'Microphone' : null].filter(Boolean).join(' & ');
    riskScore += 18;
    findings.push({
      id: 'media-permission-request',
      severity: 'medium',
      title: `${perms} Permission Requested`,
      simple: `This website asked to access your ${perms.toLowerCase()}. Only approve if you actually need it here.`,
      technical: `getUserMedia called (camera=${camRequested}, mic=${micRequested}).`
    });
  }

  if (notifSpam) {
    riskScore += 10;
    findings.push({
      id: 'notification-prompt',
      severity: 'low',
      title: 'Browser Notification Prompt Detected',
      simple: 'Sites that push notifications immediately are often used for spam or fake security alerts.',
      technical: `Notification.requestPermission calls: ${events.notificationPrompts}.`
    });
  }

  // Excessive third-party domains (potential hidden data exfiltration surface)
  if (allExternalHosts.size >= 25) {
    riskScore += 12;
    findings.push({
      id: 'many-third-parties',
      severity: 'low',
      title: `High Number of Third-Party Domains (${allExternalHosts.size})`,
      simple: 'This page connects to dozens of outside servers, which increases your privacy footprint.',
      technical: `External host count: ${allExternalHosts.size}.`
    });
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

  return {
    engine: 'privacy',
    label: 'Privacy & Tracking',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: {
      trackerCount: trackers.length,
      adTrackerCount: adTrackers.length,
      sessionReplayDetected: hasReplayScript,
      fingerprintingMethods: fpMethods,
      fingerprintingDetected: fpMethods.length > 0 || hasFingerprintLib,
      thirdPartyCount: allExternalHosts.size,
      trackers
    }
  };
}
