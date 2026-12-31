/**
 * Web Crypto compatible SHA-1 / SHA-256 hashing (works in browsers & Node 18+)
 * and password entropy / strength analyzer.
 */
async function digestHex(algorithm, input) {
  const data = typeof input === 'string'
    ? new TextEncoder().encode(input)
    : (input instanceof Uint8Array ? input : new Uint8Array(input));
  const hashBuffer = await globalThis.crypto.subtle.digest(algorithm, data);
  const bytes = new Uint8Array(hashBuffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function sha1Hex(input) {
  return digestHex('SHA-1', input);
}

export function sha256Hex(input) {
  return digestHex('SHA-256', input);
}

const COMMON_WEAK_PASSWORDS = new Set([
  'password', '123456', '12345678', '123456789', 'qwerty', 'abc123',
  'letmein', 'admin', 'welcome', 'monkey', 'dragon', 'iloveyou',
  'password1', 'password123', 'qwerty123', '000000', '111111', 'master',
  'sunshine', 'princess', 'football', 'baseball', 'shadow', 'superman',
  'trustno1', 'passw0rd', 'p@ssword', 'p@ssw0rd', 'admin123', 'root'
]);

export function analyzePasswordStrength(password) {
  if (!password || typeof password !== 'string') {
    return {
      score: 0,
      label: 'Empty',
      entropyBits: 0,
      length: 0,
      crackTimeEstimate: 'Instant',
      issues: ['No password entered'],
      recommendations: ['Use a unique passphrase of at least 14 characters.']
    };
  }

  const length = password.length;
  const lower = /[a-z]/.test(password);
  const upper = /[A-Z]/.test(password);
  const digit = /\d/.test(password);
  const symbol = /[^a-zA-Z0-9]/.test(password);

  let pool = 0;
  if (lower) pool += 26;
  if (upper) pool += 26;
  if (digit) pool += 10;
  if (symbol) pool += 32;
  if (pool === 0) pool = 1;

  let entropyBits = length * Math.log2(pool);
  const issues = [];
  const recommendations = [];

  if (COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    entropyBits = Math.min(entropyBits, 12);
    issues.push('This is one of the most commonly leaked passwords in the world.');
  }
  if (length < 8) {
    entropyBits *= 0.6;
    issues.push('Too short (under 8 characters).');
    recommendations.push('Increase length to at least 14 characters (or 4+ random words).');
  } else if (length < 12) {
    entropyBits *= 0.85;
    issues.push('Shorter than recommended 12+ characters.');
    recommendations.push('Add a few more random characters or words.');
  }
  if (/(.)\1{2,}/.test(password)) {
    entropyBits -= 10;
    issues.push('Contains repeated character sequences.');
  }
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|zxcv)/i.test(password)) {
    entropyBits -= 12;
    issues.push('Contains predictable keyboard or sequential patterns.');
  }
  if (!upper) recommendations.push('Include uppercase letters.');
  if (!digit) recommendations.push('Include numbers.');
  if (!symbol) recommendations.push('Include symbols (e.g. ! @ # $ % & *).');

  entropyBits = Math.max(0, Math.round(entropyBits));

  let score = 0;
  let label = 'Very Weak';
  let crackTimeEstimate = 'Instant';
  if (entropyBits >= 80) {
    score = 95;
    label = 'Very Strong';
    crackTimeEstimate = 'Centuries+';
  } else if (entropyBits >= 60) {
    score = 80;
    label = 'Strong';
    crackTimeEstimate = 'Years to Centuries';
  } else if (entropyBits >= 45) {
    score = 55;
    label = 'Moderate';
    crackTimeEstimate = 'Days to Months';
  } else if (entropyBits >= 28) {
    score = 30;
    label = 'Weak';
    crackTimeEstimate = 'Minutes to Hours';
  } else {
    score = 10;
    label = 'Very Weak';
    crackTimeEstimate = 'Seconds';
  }

  return {
    score,
    label,
    entropyBits,
    length,
    charsets: { lower, upper, digit, symbol },
    crackTimeEstimate,
    issues,
    recommendations: recommendations.length ? recommendations : ['Great strength! Never reuse it across sites.']
  };
}

/**
 * Generates a short salted digest key so we can detect reused passwords locally
 * WITHOUT ever storing plaintext passwords.
 */
export async function localPasswordReuseFingerprint(password, salt = 'aegis-local-v1') {
  const full = await sha256Hex(`${salt}:${password}`);
  return full.slice(0, 24);
}
