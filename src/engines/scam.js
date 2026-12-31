import { TRUSTED_HIGH_REPUTATION_DOMAINS } from '../../data/brands.js';
import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';
import { safeParseUrl, getRegistrableDomain } from '../utils/url.js';

const SCAM_CATEGORIES = [
  {
    id: 'investment-ponzi',
    name: 'Investment / Ponzi Scheme',
    weight: 34,
    severity: 'high',
    patterns: [
      /guaranteed\s+(daily|weekly|monthly)?\s*(returns?|profit|roi)/i,
      /risk[- ]?free\s+(investment|trading|profit)/i,
      /double\s+your\s+(money|crypto|bitcoin|btc|eth|investment)/i,
      /\b(100|200|500|1000)%\s*(profit|return|roi|apy)\b/i,
      /passive\s+income\s+guaranteed/i,
      /recruit\s+(friends|members|downline).*(earn|commission|bonus)/i,
      /financial\s+freedom\s+in\s+\d+\s+(days|hours)/i
    ],
    simple: 'No legitimate investment guarantees high, risk-free returns or asks you to recruit others for payouts.'
  },
  {
    id: 'crypto-giveaway',
    name: 'Crypto / NFT Giveaway Scam',
    weight: 42,
    severity: 'critical',
    patterns: [
      /send\s+\d*(\.\d+)?\s*(btc|eth|sol|usdt|bnb).*(get|receive)\s+(back|2x|double)/i,
      /(elon\s+musk|vitalik|cz).*(giveaway|airdrop|double)/i,
      /claim\s+your\s+(free\s+)?(airdrop|nft|tokens?)\s+now/i,
      /limited\s+supply\s+mint.*connect\s+wallet/i,
      /free\s+(bitcoin|ethereum|solana|crypto)\s+giveaway/i
    ],
    simple: 'Real crypto giveaways never ask you to send coins first or connect your wallet to claim "free" tokens.'
  },
  {
    id: 'tech-support',
    name: 'Tech Support Scareware Scam',
    weight: 45,
    severity: 'critical',
    patterns: [
      /your\s+(computer|pc|mac|device|windows)\s+(is\s+)?(infected|locked|blocked|compromised)/i,
      /call\s+(microsoft|apple|windows|tech)?\s*support\s*(immediately|now)/i,
      /do\s+not\s+(close|restart|turn\s+off)\s+(this\s+window|your\s+computer)/i,
      /\b(zeus|trojan|spyware)\b.*detected.*call/i,
      /windows\s+defender\s+security\s+center.*toll[- ]?free/i,
      /error\s+code\s*[:#]?\s*(0x800|dw\d{4})/i
    ],
    simple: 'Microsoft, Apple, and antivirus companies never show urgent popups telling you to call a phone number.'
  },
  {
    id: 'lottery-giveaway',
    name: 'Lottery / Prize Scam',
    weight: 30,
    severity: 'high',
    patterns: [
      /congratulations!?\s+you\s+(have\s+)?won/i,
      /you\s+are\s+(today'?s|our)\s+lucky\s+(winner|visitor)/i,
      /claim\s+your\s+(free\s+)?(iphone|gift\s+card|\$?\d{3,6}\s+prize)/i,
      /pay\s+(a\s+small\s+)?(shipping|processing|release)\s+fee\s+to\s+claim/i,
      /spin\s+the\s+wheel\s+to\s+win/i
    ],
    simple: 'Legitimate contests never charge processing fees or declare random web visitors instant winners.'
  },
  {
    id: 'job-scam',
    name: 'Fake Job / Task Scam',
    weight: 28,
    severity: 'high',
    patterns: [
      /earn\s+\$\d{3,5}\s+(a\s+day|per\s+day|daily)\s+(from\s+home|working\s+1\s+hour)/i,
      /no\s+experience\s+required.*\$?\d{4,}/i,
      /pay\s+(for|a)\s+(training|equipment|deposit|starter\s+kit)\s+to\s+start/i,
      /whatsapp|telegram.*hr\s+manager/i,
      /optimize\s+apps.*daily\s+commission/i
    ],
    simple: 'Real employers never ask you to pay fees upfront or move interviews to WhatsApp/Telegram for unusually high pay.'
  },
  {
    id: 'fake-shop',
    name: 'Suspicious / Fake Online Shop',
    weight: 22,
    severity: 'medium',
    patterns: [
      /\b(90|95|99)%\s*off\b/i,
      /flash\s+sale\s+ends\s+in\s+\d+:\d+/i,
      /only\s+[123]\s+left\s+in\s+stock.*hurry/i,
      /closing\s+down\s+sale.*everything\s+must\s+go/i,
      /crypto\s+or\s+wire\s+transfer\s+only/i
    ],
    simple: 'Extreme discounts paired with countdown timers and unusual payment methods are common signs of fake shopping sites.'
  },
  {
    id: 'romance-charity',
    name: 'Romance / Fake Charity / Donation Fraud',
    weight: 26,
    severity: 'medium',
    patterns: [
      /emergency\s+donation.*(crypto|bitcoin|gift\s+card|wire)/i,
      /donate\s+via\s+(zelle|cashapp|bitcoin|western\s+union)\s+only/i,
      /stranded\s+overseas.*need\s+money/i,
      /military\s+deployed.*send\s+gift\s+card/i
    ],
    simple: 'Be cautious of emotional pleas requesting irreversible payments like crypto, wire transfers, or gift cards.'
  },
  {
    id: 'fake-support-chat',
    name: 'Fake Customer Support Chat',
    weight: 24,
    severity: 'medium',
    patterns: [
      /live\s+support\s+agent.*anydesk|teamviewer|ultraviewer/i,
      /install\s+(anydesk|teamviewer|rustdesk|splashtop)\s+to\s+(fix|refund)/i,
      /verify\s+your\s+seed\s+phrase\s+with\s+support/i
    ],
    simple: 'Never install remote-access tools or share recovery phrases with online chat agents.'
  }
];

/**
 * Scam Detection Engine: scans page text, title, and URL for 8 major scam families.
 */
export function analyzeScam(rawUrl, pageData = {}) {
  const parsed = safeParseUrl(rawUrl);
  const regDomain = parsed ? getRegistrableDomain(parsed.hostname) : '';
  const isTrusted = TRUSTED_HIGH_REPUTATION_DOMAINS.has(regDomain);

  const text = `${pageData.title || ''}\n${pageData.textSample || ''}\n${rawUrl || ''}`;
  const findings = [];
  let riskScore = 0;
  const detectedCategories = [];

  // Skip flagging educational/trusted sites purely on phrasing unless strong giveaway/tech support
  for (const cat of SCAM_CATEGORIES) {
    const matched = cat.patterns.filter(rx => rx.test(text));
    if (matched.length === 0) continue;
    if (isTrusted && matched.length < 2) continue;

    const categoryRisk = Math.min(cat.weight + (matched.length - 1) * 14, 65);
    riskScore += categoryRisk;
    detectedCategories.push(cat.name);

    findings.push({
      id: `scam-${cat.id}`,
      severity: cat.severity,
      title: `Potential ${cat.name}`,
      simple: cat.simple,
      technical: `Matched ${matched.length} heuristic pattern(s) for category "${cat.name}".`,
      mitre: MITRE_MAPPINGS.SOCIAL_ENG
    });
  }

  // Urgency pressure amplifier (many exclamation marks, countdown timers, threatening language)
  if (!isTrusted && detectedCategories.length > 0) {
    const urgencyHits = (text.match(/\b(urgent|immediately|act now|expires in|final warning|limited time|hurry|last chance|account suspended)\b/gi) || []).length;
    if (urgencyHits >= 3) {
      riskScore += 14;
      findings.push({
        id: 'scam-urgency-pressure',
        severity: 'medium',
        title: 'High-Pressure Urgency Tactics',
        simple: 'This page uses repeated urgent language to rush you into acting before you can think carefully.',
        technical: `Detected ${urgencyHits} urgency/pressure cues alongside scam indicators.`
      });
    }
  }

  // Check payment red flags (irreversible payment requests on non-crypto-native sites)
  if (!isTrusted && /(western union|moneygram|itunes gift card|google play card|steam card).*(pay|send|settle|fine|fee|tax)/i.test(text)) {
    riskScore += 45;
    findings.push({
      id: 'gift-card-payment-scam',
      severity: 'critical',
      title: 'Irreversible Gift Card / Wire Payment Demand',
      simple: 'No legitimate company, bank, or government agency ever accepts payment via gift cards.',
      technical: 'Detected gift-card/wire transfer payment coercion phrasing.',
      mitre: MITRE_MAPPINGS.SOCIAL_ENG
    });
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

  return {
    engine: 'scam',
    label: 'Scam Detection',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: { detectedCategories }
  };
}
