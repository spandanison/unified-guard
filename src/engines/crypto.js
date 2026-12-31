import { TRUSTED_HIGH_REPUTATION_DOMAINS } from '../../data/brands.js';
import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';
import { safeParseUrl, getRegistrableDomain } from '../utils/url.js';

// Common cryptocurrency address regexes (used for clipboard swap / inspection)
export const WALLET_ADDRESS_REGEXES = [
  { chain: 'Ethereum / EVM', regex: /\b0x[a-fA-F0-9]{40}\b/g },
  { chain: 'Bitcoin (Legacy/SegWit)', regex: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g },
  { chain: 'Bitcoin (Bech32)', regex: /\bbc1[a-z0-9]{39,59}\b/gi },
  { chain: 'TRON (TRC-20)', regex: /\bT[A-Za-z1-9]{33}\b/g },
  { chain: 'Solana', regex: /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g }
];

const DRAINER_SIGNATURES = [
  /setApprovalForAll/i,
  /seaport.*fulfill/i,
  /permit2/i,
  /eth_sign\b/i,
  /wallet_drainer|msdrainer|angel\s*drainer|pink\s*drainer|inferno\s*drainer/i,
  /increaseAllowance/i
];

const SEED_PHRASE_LURES = [
  /enter\s+(your\s+)?(12|24)[- ]?word\s+(seed|recovery|secret)\s+phrase/i,
  /validate\s+(your\s+)?wallet.*seed/i,
  /import\s+wallet.*mnemonic/i,
  /synchronize\s+(your\s+)?wallet/i,
  /rectify\s+(your\s+)?wallet/i,
  /dapp\s+rectification/i
];

const RUGPULL_SIGNALS = [
  /honeypot|cannot\s+sell|100%\s+sell\s+tax/i,
  /guaranteed\s+100x|next\s+shiba|next\s+pepe.*presale/i,
  /liquidity\s+unlocked|mint\s+function\s+enabled/i,
  /presale\s+ends\s+in.*send\s+(eth|bnb|sol)/i,
  /stake.*(500|1000|5000|10000)%\s*apy/i
];

/**
 * Cryptocurrency Protection Engine: protects against wallet drainers,
 * seed phrase theft, fake token approvals, clipboard wallet swapping,
 * rug pulls, honeypots, and fake exchanges/staking platforms.
 */
export function analyzeCrypto(rawUrl, pageData = {}) {
  const parsed = safeParseUrl(rawUrl);
  const regDomain = parsed ? getRegistrableDomain(parsed.hostname) : '';
  const isTrusted = TRUSTED_HIGH_REPUTATION_DOMAINS.has(regDomain);
  const findings = [];
  let riskScore = 0;

  const text = `${pageData.title || ''}\n${pageData.textSample || ''}\n${rawUrl || ''}`;
  const code = (pageData.scriptSamples || []).join('\n');
  const events = pageData.runtimeEvents || {};

  // 1. Seed Phrase Theft (CRITICAL — no legitimate site ever asks for a seed phrase)
  const seedHits = SEED_PHRASE_LURES.filter(rx => rx.test(text));
  if (seedHits.length > 0 && !isTrusted) {
    riskScore += 88;
    findings.push({
      id: 'seed-phrase-phishing',
      severity: 'critical',
      title: 'Wallet Seed / Recovery Phrase Theft Attempt',
      simple: 'STOP! No real wallet, exchange, or support agent will EVER ask for your 12- or 24-word secret recovery phrase.',
      technical: `Matched ${seedHits.length} seed-phrase solicitation pattern(s) on ${regDomain}.`,
      mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
    });
  }

  // 2. Runtime Web3 Drainer Events intercepted in MAIN world
  if (events.walletDrainerCall) {
    riskScore += 75;
    findings.push({
      id: 'runtime-wallet-drainer',
      severity: 'critical',
      title: 'Dangerous Crypto Wallet Request Intercepted',
      simple: 'This website asked your crypto wallet to sign a risky approval or raw signature that could drain your tokens.',
      technical: `Intercepted Web3 RPC method: ${events.walletDrainerDetails || 'eth_sign / setApprovalForAll / unlimited approve'}.`,
      mitre: MITRE_MAPPINGS.CREDENTIAL_HARVEST
    });
  }

  // 3. Static Wallet Drainer Signatures in page scripts
  const drainerHits = DRAINER_SIGNATURES.filter(rx => rx.test(code));
  if (drainerHits.length >= 2 && !isTrusted) {
    riskScore += 62;
    findings.push({
      id: 'drainer-script-signature',
      severity: 'critical',
      title: 'Wallet Drainer Script Indicators Detected',
      simple: 'Code on this page resembles known crypto wallet drainer toolkits designed to empty connected wallets.',
      technical: `Matched ${drainerHits.length} Web3 drainer signature(s) in inline scripts.`
    });
  } else if (/eth_sign\b|wallet_drainer|inferno\s*drainer|pink\s*drainer|msdrainer/i.test(code) && !isTrusted) {
    riskScore += 68;
    findings.push({
      id: 'known-drainer-family',
      severity: 'critical',
      title: 'Known Crypto Drainer Signature Found',
      simple: 'Do NOT connect your crypto wallet to this website—its code matches a known theft toolkit.',
      technical: 'Detected explicit drainer identifier or deprecated blind-signing eth_sign call.'
    });
  }

  // 4. Clipboard Wallet Address Hijack
  if (events.clipboardCryptoSwap) {
    riskScore += 85;
    findings.push({
      id: 'crypto-clipboard-swap',
      severity: 'critical',
      title: 'Crypto Wallet Address Hijacked on Clipboard!',
      simple: 'This website silently swapped a crypto address you copied with a different address—likely belonging to a scammer.',
      technical: 'Intercepted clipboard write modifying a cryptocurrency address format.',
      mitre: MITRE_MAPPINGS.CLIPBOARD_HIJACK
    });
  }

  // 5. Rug pull / Honeypot / Fake Staking Signals
  const rugHits = RUGPULL_SIGNALS.filter(rx => rx.test(text));
  if (rugHits.length > 0 && !isTrusted) {
    riskScore += Math.min(50, 26 + rugHits.length * 12);
    findings.push({
      id: 'rugpull-honeypot',
      severity: 'high',
      title: 'Potential Rug Pull / Honeypot / Fake Staking',
      simple: 'Extreme staking yields (like 1000%+ APY), rushed presales, or "100x guaranteed" claims strongly signal crypto fraud.',
      technical: `Matched ${rugHits.length} rugpull/honeypot risk signal(s).`
    });
  }

  // 6. Fake wallet connect urgency (on non-trusted domains)
  if (!isTrusted && /connect\s+wallet/i.test(text) && /(claim|airdrop|eligible|bonus|reward|refund|rectify)/i.test(text)) {
    riskScore += 42;
    findings.push({
      id: 'fake-wallet-connect',
      severity: 'high',
      title: 'Suspicious "Connect Wallet to Claim" Prompt',
      simple: 'Scammers lure users with fake rewards or refunds to trick them into connecting and draining their wallet.',
      technical: 'Wallet-connect prompt combined with claim/airdrop/rectify incentive on non-trusted domain.'
    });
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

  return {
    engine: 'crypto',
    label: 'Crypto Protection',
    riskScore,
    trustScore: 100 - riskScore,
    findings,
    meta: {
      seedPhraseAlert: seedHits.length > 0 && !isTrusted,
      drainerDetected: Boolean(events.walletDrainerCall) || drainerHits.length >= 2,
      clipboardSwapDetected: Boolean(events.clipboardCryptoSwap)
    }
  };
}

/**
 * Utility to detect wallet addresses inside arbitrary pasted text/clipboard.
 */
export function detectWalletAddresses(text) {
  if (!text) return [];
  const results = [];
  for (const { chain, regex } of WALLET_ADDRESS_REGEXES) {
    const matches = String(text).match(regex) || [];
    for (const m of matches) {
      if (chain === 'Solana' && m.length < 38 && /^[a-z]+$/i.test(m)) continue; // skip ordinary words
      results.push({ chain, address: m });
    }
  }
  return results;
}
