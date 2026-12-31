import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const errors = [];

function checkExists(relPath) {
  const full = path.join(root, relPath);
  if (!fs.existsSync(full)) errors.push(`Missing referenced file: ${relPath}`);
}

const manifestPath = path.join(root, 'manifest.json');
if (!fs.existsSync(manifestPath)) {
  console.error('manifest.json not found');
  process.exit(1);
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (manifest.manifest_version !== 3) errors.push('manifest_version must be 3');
checkExists(manifest.background?.service_worker);
checkExists(manifest.action?.default_popup);
checkExists(manifest.options_page);

for (const p of Object.values(manifest.icons || {})) checkExists(p);
for (const p of Object.values(manifest.action?.default_icon || {})) checkExists(p);
for (const cs of manifest.content_scripts || []) {
  for (const js of cs.js || []) checkExists(js);
}

// Verify warning.html & dashboard.html exist
checkExists('ui/warning.html');
checkExists('ui/dashboard.html');
checkExists('ui/styles.css');

// Check zero external script references in HTML pages (MV3 CSP strict compliance)
for (const htmlRel of ['ui/popup.html', 'ui/dashboard.html', 'ui/warning.html']) {
  const content = fs.readFileSync(path.join(root, htmlRel), 'utf8');
  if (/<script[^>]+src=["']https?:/i.test(content)) {
    errors.push(`External script forbidden by MV3 CSP in ${htmlRel}`);
  }
  if (/onclick=/i.test(content)) {
    errors.push(`Inline event handler forbidden by MV3 CSP in ${htmlRel}`);
  }
}

if (errors.length > 0) {
  console.error('Extension validation FAILED:');
  for (const e of errors) console.error('  -', e);
  process.exit(1);
}

console.log('Extension validation PASSED: manifest.json, icons, CSP, and all referenced files are valid.');
