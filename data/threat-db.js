/**
 * Offline curated threat intelligence indicators for instant zero-latency protection.
 */
export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'buzz', 'rest', 'work', 'support', 'monster', 'icu', 'cam', 'cfd', 'sbs',
  'shop', 'online', 'site', 'live', 'fit', 'vip', 'win', 'bid', 'loan', 'download',
  'racing', 'review', 'party', 'trade', 'accountant', 'science', 'date', 'faith',
  'kim', 'men', 'stream', 'gdn', 'mom', 'quest', 'beauty', 'hair', 'skin', 'makeup',
  'autos', 'boats', 'cyou', 'bond', 'lat', 'ru', 'su', 'cn', 'pw', 'cc', 'ws'
]);

export const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'cfd', 'sbs', 'cyou', 'top', 'buzz', 'click', 'loan', 'download', 'win'
]);

export const KNOWN_PHISHING_AND_SCAM_PATTERNS = [
  // Test / educational phishing & malware test domains (EICAR-style & common synthetic indicators)
  { pattern: /(^|\.)testsafebrowsing\.appspot\.com$/i, category: 'Test Threat', severity: 'critical', source: 'Safe Browsing Test' },
  { pattern: /(^|\.)wicar\.org$/i, category: 'Malware Test', severity: 'high', source: 'Local Test DB' },
  { pattern: /(login|signin|verify|secure|update|auth|account|wallet|claim|airdrop).*\.(tk|ml|ga|cf|gq|zip|mov|icu|cfd|sbs|xyz|top|click)$/i, category: 'Phishing / Scam Pattern', severity: 'high', source: 'Local Heuristic DB' },
  { pattern: /(paypal|microsoft|office365|appleid|google|amazon|netflix|metamask|coinbase|binance|ledger|irs|dhl|fedex)[-_.]?(login|verify|secure|support|update|unlock|claim|airdrop|bonus|reward)/i, category: 'Brand Impersonation', severity: 'critical', source: 'Local Heuristic DB' },
  { pattern: /(free[-_.]?nitro|claim[-_.]?airdrop|connect[-_.]?wallet|double[-_.]?btc|giveaway[-_.]?eth|musk[-_.]?giveaway|elon[-_.]?crypto)/i, category: 'Crypto / Giveaway Scam', severity: 'critical', source: 'Local Heuristic DB' },
  { pattern: /(microsoft[-_.]?defender|windows[-_.]?virus|apple[-_.]?alert|call[-_.]?support[-_.]?now|toll[-_.]?free[-_.]?tech)/i, category: 'Tech Support Scam', severity: 'high', source: 'Local Heuristic DB' }
];

export const KNOWN_BAD_DOMAINS = new Set([
  'evil-phishing-demo.example',
  'fake-bank-login.example',
  'wallet-drainer-claim.example',
  'free-crypto-giveaway.example',
  'malware-drop.example',
  'secure-login-update-account.example'
]);

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 'lnkd.in',
  'soo.gd', 'clck.ru', 's.id', 'bl.ink'
]);

export const DANGEROUS_FILE_EXTENSIONS = {
  critical: new Set(['exe', 'msi', 'msp', 'scr', 'pif', 'bat', 'cmd', 'com', 'ps1', 'psm1', 'vbs', 'vbe', 'jse', 'wsf', 'wsh', 'hta', 'cpl', 'reg', 'dll', 'sys', 'drv', 'elf', 'apk', 'dmg', 'pkg', 'appimage', 'deb', 'rpm', 'sh', 'run']),
  high: new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam', 'ppam', 'iso', 'img', 'vhd', 'vhdx', 'lnk', 'scf', 'url', 'chm', 'jar', 'js', 'py', 'rb', 'pl']),
  medium: new Set(['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'cab', 'pdf', 'doc', 'xls', 'ppt', 'rtf', 'svg', 'html', 'htm', 'mht', 'mhtml']),
  low: new Set(['txt', 'csv', 'json', 'xml', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'mp3', 'mp4', 'wav', 'flac', 'md'])
};

export const MALWARE_KEYWORDS = [
  'keygen', 'crack', 'patch', 'loader', 'activator', 'nulled', 'warez',
  'hacktool', 'stealer', 'rat_', 'ransom', 'trojan', 'botnet', 'miner',
  'cryptominer', 'invoice_urgent', 'overdue_payment', 'bank_statement_exe',
  'salary_sheet', 'resume_cv', 'setup_free', 'winrar_crack', 'kmsauto',
  'cheat_engine_mod', 'discord_token', 'wallet_backup', 'recovery_tool'
];

export const SUSPICIOUS_PATH_KEYWORDS = [
  'wp-admin', 'cgi-bin', 'signin', 'login', 'verify', 'verification',
  'confirm', 'update-billing', 'security-check', 'unlock', 'suspended',
  'validate', 'oauth', 'token', 'password-reset', 'webscr', 'claim-reward',
  'airdrop', 'connect-wallet', 'mint-now', 'seed-phrase', 'recovery-phrase'
];

export const CONFUSABLE_MAP = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
  'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '6': 'g', '8': 'b', '@': 'a', '$': 's'
};
