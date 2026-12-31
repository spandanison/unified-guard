/**
 * Known tracker, fingerprinting, session replay, malvertising, and cryptominer indicators.
 */
export const TRACKER_DOMAINS = [
  { domain: 'doubleclick.net', category: 'Ad Tracking', risk: 'medium' },
  { domain: 'googlesyndication.com', category: 'Advertising', risk: 'low' },
  { domain: 'google-analytics.com', category: 'Analytics', risk: 'low' },
  { domain: 'googletagmanager.com', category: 'Tag Manager', risk: 'low' },
  { domain: 'facebook.net', category: 'Cross-Site Tracking', risk: 'medium' },
  { domain: 'connect.facebook.net', category: 'Cross-Site Tracking', risk: 'medium' },
  { domain: 'ads.linkedin.com', category: 'Ad Tracking', risk: 'medium' },
  { domain: 'snap.licdn.com', category: 'Cross-Site Tracking', risk: 'medium' },
  { domain: 'analytics.tiktok.com', category: 'Cross-Site Tracking', risk: 'medium' },
  { domain: 'hotjar.com', category: 'Session Replay', risk: 'high' },
  { domain: 'fullstory.com', category: 'Session Replay', risk: 'high' },
  { domain: 'mouseflow.com', category: 'Session Replay', risk: 'high' },
  { domain: 'clarity.ms', category: 'Session Replay', risk: 'medium' },
  { domain: 'luckyorange.com', category: 'Session Replay', risk: 'high' },
  { domain: 'smartlook.com', category: 'Session Replay', risk: 'high' },
  { domain: 'logrocket.io', category: 'Session Replay', risk: 'medium' },
  { domain: 'heap.io', category: 'Analytics', risk: 'low' },
  { domain: 'mixpanel.com', category: 'Analytics', risk: 'low' },
  { domain: 'segment.io', category: 'Analytics', risk: 'low' },
  { domain: 'amplitude.com', category: 'Analytics', risk: 'low' },
  { domain: 'fpjs.io', category: 'Fingerprinting', risk: 'high' },
  { domain: 'fingerprintjs.com', category: 'Fingerprinting', risk: 'high' },
  { domain: 'iovation.com', category: 'Fingerprinting', risk: 'high' },
  { domain: 'threatmetrix.com', category: 'Fingerprinting', risk: 'high' },
  { domain: 'criteo.com', category: 'Ad Retargeting', risk: 'medium' },
  { domain: 'taboola.com', category: 'Malvertising / Native Ads', risk: 'medium' },
  { domain: 'outbrain.com', category: 'Malvertising / Native Ads', risk: 'medium' },
  { domain: 'popads.net', category: 'Pop-up Ad Network', risk: 'high' },
  { domain: 'propellerads.com', category: 'Aggressive Ads', risk: 'high' },
  { domain: 'adsterra.com', category: 'Aggressive Ads', risk: 'high' },
  { domain: 'coinhive.com', category: 'Cryptominer', risk: 'critical' },
  { domain: 'crypto-loot.com', category: 'Cryptominer', risk: 'critical' },
  { domain: 'coin-hive.com', category: 'Cryptominer', risk: 'critical' },
  { domain: 'jsecoin.com', category: 'Cryptominer', risk: 'critical' },
  { domain: 'minero.cc', category: 'Cryptominer', risk: 'critical' },
  { domain: 'webminepool.com', category: 'Cryptominer', risk: 'critical' },
  { domain: 'webmine.cz', category: 'Cryptominer', risk: 'critical' },
  { domain: 'authedmine.com', category: 'Cryptominer', risk: 'high' }
];

export const SESSION_REPLAY_SIGNATURES = [
  /hotjar/i, /fullstory/i, /mouseflow/i, /luckyorange/i, /smartlook/i,
  /logrocket/i, /rrweb/i, /sessioncam/i, /inspectlet/i, /quantummetric/i,
  /contentsquare/i, /clarity\.ms/i
];

export const FINGERPRINT_SIGNATURES = [
  /fingerprintjs/i, /fpjs/i, /clientjs/i, /evercookie/i, /canvas.*fingerprint/i,
  /thumbmark/i, /creepjs/i, /audiofingerprint/i
];

export const CRYPTOMINER_SIGNATURES = [
  /coinhive/i, /cryptonight/i, /crypto-loot/i, /webminepool/i, /minero\.cc/i,
  /stratum\+tcp/i, /coinimp/i, /monero.*miner/i, /wasm.*hash.*nonce/i
];
