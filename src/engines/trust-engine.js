import { analyzeReputation } from './reputation.js';
import { analyzePhishing } from './phishing.js';
import { analyzeScam } from './scam.js';
import { analyzeMalware } from './malware.js';
import { analyzePrivacy } from './privacy.js';
import { analyzeBreachHistory } from './password.js';
import { analyzeAiThreats } from './ai-threat.js';
import { analyzeCrypto } from './crypto.js';
import { collectSignals } from '../pipeline/signal-collector.js';
import { extractFeatures } from '../pipeline/feature-extractor.js';
import { normalizeFeatures } from '../pipeline/normalizer.js';
import { correlate } from '../pipeline/correlator.js';
import { buildThreatGraph } from '../pipeline/threat-graph.js';
import { calibrateConfidence } from '../pipeline/confidence.js';
import { generateEvidence } from '../pipeline/evidence.js';
import { decide } from '../pipeline/decision.js';

/**
 * Calibrated AI Risk Engine (Local Multi-Signal Ensemble Scorer).
 *
 * Combines signals across all 8 website engines using weighted contributions,
 * non-linear critical-threat amplification (noisy-OR inspired), and dynamic
 * confidence calculation so a single severe threat (e.g., fake Microsoft login
 * or wallet drainer) cannot be diluted by clean privacy/breach scores.
 */
const ENGINE_WEIGHTS = {
  reputation: 0.22,
  phishing: 0.24,
  scam: 0.14,
  malware: 0.16,
  crypto: 0.10,
  aiThreat: 0.06,
  privacy: 0.05,
  breach: 0.03
};

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function evaluateWebsite(rawUrl, pageData = {}, context = {}) {
  const startMs = Date.now();

  // Layered pipeline stages 1-5
  const signals = collectSignals(pageData);
  const features = normalizeFeatures(extractFeatures(signals, rawUrl));
  const correlatedSignals = correlate(features, context);
  const threatGraph = buildThreatGraph(rawUrl, pageData);

  const engines = {
    reputation: analyzeReputation(rawUrl, context),
    phishing: analyzePhishing(rawUrl, pageData, context),
    scam: analyzeScam(rawUrl, pageData),
    malware: analyzeMalware(rawUrl, pageData),
    privacy: analyzePrivacy(rawUrl, pageData),
    breach: analyzeBreachHistory(rawUrl),
    aiThreat: analyzeAiThreats(rawUrl, pageData),
    crypto: analyzeCrypto(rawUrl, pageData)
  };

  // Weighted linear risk sum
  let weightedRisk = 0;
  let maxRisk = 0;
  let highSignalCount = 0;

  for (const [key, weight] of Object.entries(ENGINE_WEIGHTS)) {
    const r = engines[key].riskScore || 0;
    weightedRisk += r * weight;
    if (key !== 'breach' && key !== 'privacy') {
      maxRisk = Math.max(maxRisk, r);
      if (r >= 40) highSignalCount++;
    }
  }

  // Live external threat feed hits (VirusTotal / Google Safe Browsing / AbuseIPDB) if supplied
  const externalFindings = [];
  let externalRisk = 0;
  if (context.liveIntel) {
    const li = context.liveIntel;
    if (li.virusTotal && li.virusTotal.malicious > 0) {
      externalRisk = Math.max(externalRisk, Math.min(100, 65 + li.virusTotal.malicious * 5));
      externalFindings.push({
        id: 'live-vt-hit',
        severity: 'critical',
        title: `VirusTotal Flagged (${li.virusTotal.malicious} vendors)`,
        simple: 'Multiple live antivirus databases currently classify this website as dangerous.',
        technical: `VirusTotal URL report: malicious=${li.virusTotal.malicious}, suspicious=${li.virusTotal.suspicious || 0}`
      });
    }
    if (li.googleSafeBrowsing && li.googleSafeBrowsing.unsafe) {
      externalRisk = Math.max(externalRisk, 95);
      externalFindings.push({
        id: 'live-gsb-hit',
        severity: 'critical',
        title: 'Google Safe Browsing Threat Match',
        simple: 'Google Safe Browsing lists this website as dangerous for phishing or malware.',
        technical: `Threat types: ${(li.googleSafeBrowsing.threats || []).join(', ')}`
      });
    }
  }

  // Non-linear escalation: critical single-engine signals override averaging
  let combinedRisk = weightedRisk;
  const peak = Math.max(maxRisk, externalRisk);
  if (peak >= 80) {
    combinedRisk = Math.max(combinedRisk, peak * 0.96);
  } else if (peak >= 60) {
    combinedRisk = Math.max(combinedRisk, peak * 0.85 + Math.min(12, highSignalCount * 4));
  } else if (peak >= 40) {
    combinedRisk = Math.max(combinedRisk, peak * 0.72 + Math.min(10, highSignalCount * 3));
  } else if (highSignalCount >= 2) {
    combinedRisk = Math.min(100, combinedRisk + 14);
  }

  // Bonus boost when domain is explicitly established/trusted and no high threat found
  if (engines.reputation.meta.isTrustedDomain && peak < 35) {
    combinedRisk = Math.min(combinedRisk, 10 + (engines.privacy.riskScore * 0.15) + (engines.breach.riskScore * 0.1));
  }

  // Allowlist / blocklist overrides
  if (context.isBlocklisted) combinedRisk = 100;
  if (context.isAllowlisted) combinedRisk = Math.min(combinedRisk, 5);

  combinedRisk = Math.min(100, Math.max(0, Math.round(combinedRisk)));
  const trustScore = 100 - combinedRisk;

  // Threat Level & Badge Color
  let threatLevel = 'TRUSTED';
  let statusColor = '#10b981';
  let statusLabel = 'Safe & Trusted';
  if (trustScore < 25) {
    threatLevel = 'CRITICAL';
    statusColor = '#ef4444';
    statusLabel = 'Critical Danger';
  } else if (trustScore < 50) {
    threatLevel = 'HIGH_RISK';
    statusColor = '#f97316';
    statusLabel = 'High Risk';
  } else if (trustScore < 72) {
    threatLevel = 'CAUTION';
    statusColor = '#f59e0b';
    statusLabel = 'Use Caution';
  } else if (trustScore < 85) {
    threatLevel = 'LOW_RISK';
    statusColor = '#3b82f6';
    statusLabel = 'Likely Safe';
  }

  // Collect & rank all findings
  const allFindings = [...externalFindings];
  for (const [key, eng] of Object.entries(engines)) {
    for (const f of eng.findings) {
      allFindings.push({ ...f, engine: key, engineLabel: eng.label });
    }
  }
  allFindings.sort((a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0));

  // Stage 8: confidence calibration
  const confidence = calibrateConfidence(62, pageData, context);
  const UNCERTAINTY_THRESHOLD = 60;
  const uncertain = confidence < UNCERTAINTY_THRESHOLD;
  const uncertaintyNote = uncertain
    ? 'Confidence is limited because fewer independent signals were available. Treat this result as uncertain and verify manually before trusting the site.'
    : 'Confidence is based on multiple independent local and (optional) live intelligence signals.';

  // Plain-language summary & recommended action
  const actionMap = {
    CRITICAL: 'Leave this website immediately. Do not enter passwords, personal info, payment cards, or connect a crypto wallet.',
    HIGH_RISK: 'Avoid logging in, downloading files, or paying on this website unless you independently verify its official address.',
    CAUTION: 'Proceed carefully. Double-check the URL spelling, privacy permissions, and never share sensitive credentials unnecessarily.',
    LOW_RISK: 'No major threats detected. Practice normal caution before submitting sensitive information.',
    TRUSTED: 'This website appears safe and legitimate based on local security analysis.'
  };

  const warnings = allFindings.filter(f => f.severity !== 'info');
  const summarySimple = warnings.length === 0
    ? 'No phishing, scam, malware, or severe privacy threats were found on this page.'
    : warnings[0].simple;

  // Answer the user's core quick questions automatically
  const qa = buildQuickAnswers(engines, trustScore, warnings);
  const decision = decide({ threatLevel, confidence, uncertain });

  // MITRE ATT&CK tags discovered
  const mitreTechniques = [];
  const seenMitre = new Set();
  for (const f of warnings) {
    if (f.mitre && !seenMitre.has(f.mitre.id)) {
      seenMitre.add(f.mitre.id);
      mitreTechniques.push(f.mitre);
    }
  }

  return {
    url: rawUrl,
    domain: engines.reputation.meta.registrableDomain || rawUrl,
    hostname: engines.reputation.meta.hostname || '',
    trustScore,
    riskScore: combinedRisk,
    threatLevel,
    statusColor,
    statusLabel,
    confidence,
    uncertain,
    uncertaintyNote,
    summarySimple: uncertain ? `${summarySimple} ${uncertaintyNote}` : summarySimple,
    recommendedAction: decision.recommendedAction,
    quickAnswers: qa,
    findings: allFindings,
    warningCount: warnings.length,
    criticalCount: warnings.filter(f => f.severity === 'critical').length,
    mitreTechniques,
    evidence: generateEvidence(allFindings),
    correlatedSignals,
    threatGraph,
    contributingSignals: Object.fromEntries(Object.entries(engines).map(([k, v]) => [k, { riskScore: v.riskScore, trustScore: v.trustScore, findingCount: (v.findings || []).length }])),
    dimensions: {
      phishing: engines.phishing.riskScore,
      malware: engines.malware.riskScore,
      privacy: engines.privacy.riskScore,
      identity: engines.breach.riskScore,
      tracking: (engines.privacy.meta && engines.privacy.meta.trackerCount) || 0,
      reputation: engines.reputation.riskScore,
      crypto: engines.crypto.riskScore,
      aiThreat: engines.aiThreat.riskScore,
      overallTrust: trustScore,
      confidence
    },
    engines,
    analysisDurationMs: Date.now() - startMs,
    analyzedAt: Date.now()
  };
}

function buildQuickAnswers(engines, trustScore, warnings) {
  const rep = engines.reputation;
  const ph = engines.phishing;
  const priv = engines.privacy;
  const mal = engines.malware;
  const cr = engines.crypto;
  const br = engines.breach;
  const ai = engines.aiThreat;
  const sc = engines.scam;

  const has = id => warnings.some(w => w.id === id);

  return [
    {
      question: 'Can I trust this website?',
      answer: trustScore >= 72 ? 'Yes — looks safe' : trustScore >= 50 ? 'Be cautious' : 'No — risky site',
      status: trustScore >= 72 ? 'good' : trustScore >= 50 ? 'warn' : 'bad'
    },
    {
      question: 'Connection & certificate encrypted?',
      answer: rep.meta.isHttps ? 'Yes (HTTPS active)' : 'No (insecure HTTP)',
      status: rep.meta.isHttps ? 'good' : 'bad'
    },
    {
      question: 'Impersonating another company?',
      answer: (rep.meta.impersonatedBrand || ph.meta.impersonatedBrand)
        ? `Possible ${rep.meta.impersonatedBrand || ph.meta.impersonatedBrand} lookalike`
        : 'No impersonation found',
      status: (rep.meta.impersonatedBrand || ph.meta.impersonatedBrand) ? 'bad' : 'good'
    },
    {
      question: 'Previous data breaches?',
      answer: br.meta.breachCount > 0 ? `Yes (${br.meta.breachCount} known incident${br.meta.breachCount > 1 ? 's' : ''})` : 'None in local database',
      status: br.meta.breachCount > 0 ? 'warn' : 'good'
    },
    {
      question: 'Phishing or password theft risk?',
      answer: ph.riskScore >= 40 ? 'High phishing risk' : 'No phishing signals',
      status: ph.riskScore >= 40 ? 'bad' : 'good'
    },
    {
      question: 'Secretly fingerprinting you?',
      answer: priv.meta.fingerprintingDetected ? `Yes (${priv.meta.fingerprintingMethods.join(', ') || 'tracker'})` : 'No fingerprinting seen',
      status: priv.meta.fingerprintingDetected ? 'warn' : 'good'
    },
    {
      question: 'Suspicious JavaScript / malware?',
      answer: mal.riskScore >= 35 ? 'Suspicious scripts found' : 'Clean script behavior',
      status: mal.riskScore >= 35 ? 'bad' : 'good'
    },
    {
      question: 'Crypto wallet theft risk?',
      answer: cr.riskScore >= 35 ? 'Warning: crypto threat' : 'No wallet threats',
      status: cr.riskScore >= 35 ? 'bad' : 'good'
    },
    {
      question: 'Scam / AI-generated threat?',
      answer: (sc.riskScore >= 30 || ai.riskScore >= 30 || has('hidden-prompt-injection'))
        ? 'Suspicious scam/AI signals'
        : 'None detected',
      status: (sc.riskScore >= 30 || ai.riskScore >= 30) ? 'warn' : 'good'
    }
  ];
}
