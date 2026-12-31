/**
 * Encrypts API keys at rest using AES-GCM with a key derived from the
 * extension runtime id. This is obfuscation-level protection; it is not
 * a substitute for a user master password.
 */
const SALT = 'aegisguard-keystore-v1';

async function getKey() {
  const base = (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id) ? chrome.runtime.id : 'dev-extension-id';
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(base), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode(SALT), iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptValue(plain) {
  if (!plain) return '';
  const key = await getKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain));
  const buf = new Uint8Array(iv.byteLength + ct.byteLength);
  buf.set(iv, 0);
  buf.set(new Uint8Array(ct), iv.byteLength);
  return btoa(String.fromCharCode(...buf));
}

export async function decryptValue(cipher) {
  if (!cipher) return '';
  try {
    const key = await getKey();
    const buf = Uint8Array.from(atob(cipher), c => c.charCodeAt(0));
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return new TextDecoder().decode(pt);
  } catch {
    // Treat undecryptable values as legacy plaintext for migration.
    return cipher;
  }
}

export async function encryptApiKeys(keys) {
  const out = {};
  for (const [k, v] of Object.entries(keys || {})) {
    out[k] = await encryptValue(v || '');
  }
  return out;
}

export async function decryptApiKeys(keys) {
  const out = {};
  for (const [k, v] of Object.entries(keys || {})) {
    out[k] = await decryptValue(v || '');
  }
  return out;
}
EOF
echo done