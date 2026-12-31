import { DANGEROUS_FILE_EXTENSIONS, MALWARE_KEYWORDS, HIGH_RISK_TLDS } from '../../data/threat-db.js';
import { MITRE_MAPPINGS } from '../../data/kev-mitre.js';
import { safeParseUrl, getRegistrableDomain, getTld } from '../utils/url.js';

/**
 * Download Protection Engine: analyzes downloaded files before execution/completion.
 * Inspects filename spoofing (double extensions, RTLO unicode), dangerous executable
 * / script / Office macro / PDF / archive categories, source URL reputation, and
 * malware category profiling (ransomware, trojan, spyware, adware, worm, rootkit, packed).
 */
export function analyzeDownload(downloadItem = {}, context = {}) {
  const filename = String(downloadItem.filename || downloadItem.name || '').trim();
  const baseName = filename.split(/[\\/]/).pop() || filename;
  const sourceUrl = String(downloadItem.url || downloadItem.finalUrl || '');
  const mime = String(downloadItem.mime || '').toLowerCase();
  const sizeBytes = Number(downloadItem.fileSize || downloadItem.size || 0);
  const sha256 = downloadItem.sha256 ? String(downloadItem.sha256).toLowerCase() : null;

  const findings = [];
  let riskScore = 0;
  const suspectedCategories = new Set();

  // 1. Unicode Right-To-Left Override (RTLO) spoofing (e.g. "report\u202Efdp.exe")
  if (/[\u202A-\u202E\u2066-\u2069]/.test(baseName)) {
    riskScore += 75;
    suspectedCategories.add('Trojan / Disguised Executable');
    findings.push({
      id: 'rtlo-spoofing',
      severity: 'critical',
      title: 'Deceptive Hidden Characters in Filename (RTLO)',
      simple: 'This file uses invisible characters to reverse its name and disguise a dangerous program as a safe document.',
      technical: `Detected Unicode BiDi override character in filename.`,
      mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
    });
  }

  // 2. Parse extensions & detect double-extension spoofing (e.g., invoice.pdf.exe)
  const parts = baseName.toLowerCase().split('.').filter(Boolean);
  const ext = parts.length >= 2 ? parts[parts.length - 1] : '';
  const prevExt = parts.length >= 3 ? parts[parts.length - 2] : '';

  const decoyDocExts = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt', 'mp4', 'zip']);
  if (decoyDocExts.has(prevExt) && (DANGEROUS_FILE_EXTENSIONS.critical.has(ext) || DANGEROUS_FILE_EXTENSIONS.high.has(ext))) {
    riskScore += 72;
    suspectedCategories.add('Trojan / Double-Extension Spoof');
    findings.push({
      id: 'double-extension',
      severity: 'critical',
      title: `Double Extension Spoofing (.${prevExt}.${ext})`,
      simple: `This file pretends to be a ".${prevExt}" document or image, but it is actually a runnable ".${ext}" program.`,
      technical: `Disguised executable filename: ${baseName}`,
      mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
    });
  }

  // 3. Extension severity profiling
  if (DANGEROUS_FILE_EXTENSIONS.critical.has(ext)) {
    riskScore += 42;
    if (['scr', 'pif', 'hta', 'vbs', 'ps1', 'bat', 'cmd'].includes(ext)) {
      riskScore += 22;
      suspectedCategories.add('Script / Dropper / Ransomware Vector');
    } else if (ext === 'apk') {
      suspectedCategories.add('Android Malware / Spyware Risk');
    } else {
      suspectedCategories.add('Executable Risk (Trojan / Adware / Packed PE)');
    }
    findings.push({
      id: 'dangerous-executable',
      severity: 'high',
      title: `Executable / System File (.${ext})`,
      simple: `".${ext}" files can run code directly on your device. Only open this if you completely trust the website you got it from.`,
      technical: `File extension ".${ext}" is classified CRITICAL risk (MIME: ${mime || 'unknown'}).`,
      mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
    });
  } else if (['docm', 'xlsm', 'pptm', 'dotm', 'xltm'].includes(ext)) {
    riskScore += 55;
    suspectedCategories.add('Office Macro Malware');
    findings.push({
      id: 'macro-office-doc',
      severity: 'high',
      title: `Macro-Enabled Office Document (.${ext})`,
      simple: 'Macro-enabled documents are one of the most common ways ransomware and banking trojans infect computers.',
      technical: `Extension ".${ext}" supports VBA macros capable of arbitrary code execution.`,
      mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
    });
  } else if (['iso', 'img', 'vhd', 'vhdx', 'lnk', 'chm'].includes(ext)) {
    riskScore += 48;
    suspectedCategories.add('Mark-of-the-Web Bypass / Malware Container');
    findings.push({
      id: 'container-bypass',
      severity: 'high',
      title: `High-Risk Container / Shortcut File (.${ext})`,
      simple: `Attackers use ".${ext}" files to bypass browser security warnings and sneak malware onto your PC.`,
      technical: `High-risk container/shortcut extension: .${ext}`
    });
  } else if (DANGEROUS_FILE_EXTENSIONS.high.has(ext)) {
    riskScore += 36;
    suspectedCategories.add('Script / Payload Risk');
    findings.push({
      id: 'script-file',
      severity: 'medium',
      title: `Runnable Script File (.${ext})`,
      simple: `This script file can perform automated actions on your system when opened.`,
      technical: `Extension ".${ext}" classified HIGH risk.`
    });
  } else if (['zip', 'rar', '7z'].includes(ext)) {
    riskScore += 14;
    findings.push({
      id: 'archive-file',
      severity: 'low',
      title: `Compressed Archive (.${ext})`,
      simple: 'Archives can hide risky executables or password-protected malware from scanners. Inspect the contents before opening anything inside.',
      technical: `Archive container (.${ext}), size=${sizeBytes} bytes.`
    });
  } else if (ext === 'pdf') {
    riskScore += 6;
    findings.push({
      id: 'pdf-file',
      severity: 'info',
      title: 'PDF Document',
      simple: 'PDFs are usually safe, though malicious PDFs can contain phishing links or embedded scripts. Avoid clicking unexpected links inside.',
      technical: `PDF download (${sizeBytes} bytes).`
    });
  }

  // 4. Suspicious filename keywords
  const lowerName = baseName.toLowerCase();
  const matchedKeywords = MALWARE_KEYWORDS.filter(kw => lowerName.includes(kw));
  if (matchedKeywords.length > 0) {
    riskScore += Math.min(45, 22 + matchedKeywords.length * 10);
    if (matchedKeywords.some(k => /keygen|crack|patch|loader|activator|kmsauto/.test(k))) {
      suspectedCategories.add('Trojan / Stealer / Packed Piracy Malware');
    }
    if (matchedKeywords.some(k => /ransom|stealer|rat_|botnet|miner/.test(k))) {
      suspectedCategories.add('Ransomware / Spyware / Worm / Rootkit');
    }
    findings.push({
      id: 'malware-filename-keyword',
      severity: 'high',
      title: 'Suspicious Malware-Associated Filename',
      simple: 'The file name contains words commonly used to distribute infected software, cracks, or fake invoices.',
      technical: `Matched keywords: ${matchedKeywords.join(', ')}`
    });
  }

  // 5. Spaces padding trick (e.g. "document.pdf       .exe")
  if (/\s{5,}\.[a-z0-9]{2,4}$/i.test(baseName)) {
    riskScore += 45;
    suspectedCategories.add('Extension Hiding Trick');
    findings.push({
      id: 'whitespace-padding',
      severity: 'high',
      title: 'Hidden Whitespace Padding Before Extension',
      simple: 'Extra spaces were placed in the filename to push the real dangerous file type out of sight.',
      technical: `Whitespace-padded extension detected in "${baseName}".`
    });
  }

  // 6. Source URL risk evaluation
  if (sourceUrl) {
    const u = safeParseUrl(sourceUrl);
    if (u) {
      if (u.protocol === 'http:' && (DANGEROUS_FILE_EXTENSIONS.critical.has(ext) || DANGEROUS_FILE_EXTENSIONS.high.has(ext))) {
        riskScore += 30;
        findings.push({
          id: 'insecure-executable-download',
          severity: 'high',
          title: 'Executable Downloaded Over Unencrypted HTTP',
          simple: 'This program was downloaded without encryption, meaning an attacker could have tampered with it in transit.',
          technical: `Insecure download source: ${sourceUrl.slice(0, 140)}`
        });
      }
      const reg = getRegistrableDomain(u.hostname);
      const tld = getTld(u.hostname);
      if (HIGH_RISK_TLDS.has(tld)) {
        riskScore += 20;
        findings.push({
          id: 'risky-download-tld',
          severity: 'medium',
          title: `Downloaded from High-Risk Domain (.${tld})`,
          simple: `The file comes from "${reg}", which uses an extension frequently associated with malware delivery.`,
          technical: `Download origin host: ${u.hostname}`
        });
      }
    }
  }

  // 7. Known bad SHA-256 hash match (from threat intel or VirusTotal result passed in context)
  if (context.virusTotalStats && (context.virusTotalStats.malicious || 0) > 0) {
    const mal = context.virusTotalStats.malicious;
    const total = context.virusTotalStats.total || 70;
    riskScore = Math.max(riskScore, Math.min(100, 60 + mal * 5));
    suspectedCategories.add('Confirmed Malware (VirusTotal)');
    findings.push({
      id: 'vt-malware-hit',
      severity: 'critical',
      title: `Flagged by ${mal}/${total} Antivirus Engines (VirusTotal)`,
      simple: 'Multiple security vendors identified this file as malicious. Delete it immediately and do NOT open it.',
      technical: `SHA-256 ${sha256 || 'n/a'}: malicious=${mal}, suspicious=${context.virusTotalStats.suspicious || 0}, total=${total}.`,
      mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
    });
  }

  // 8. Executable binary magic-byte inspection (when buffer bytes supplied by dashboard drag-drop scanner)
  if (downloadItem.headerBytes && downloadItem.headerBytes.length >= 4) {
    const b = downloadItem.headerBytes;
    const isMZ = b[0] === 0x4D && b[1] === 0x5A; // Windows PE / EXE / DLL
    const isELF = b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46; // Linux ELF
    const isZip = b[0] === 0x50 && b[1] === 0x4B;
    if ((isMZ || isELF) && !DANGEROUS_FILE_EXTENSIONS.critical.has(ext)) {
      riskScore += 80;
      suspectedCategories.add('Disguised Native Executable (Spoofed Header)');
      findings.push({
        id: 'spoofed-magic-bytes',
        severity: 'critical',
        title: 'File Contents Are a Hidden Executable Program!',
        simple: `Even though this file is named ".${ext || 'unknown'}", its internal data is actually an executable program (${isMZ ? 'Windows EXE/DLL' : 'Linux ELF'}).`,
        technical: `Magic bytes mismatch: header=${isMZ ? 'MZ (PE)' : '7F 45 4C 46 (ELF)'}, extension=".${ext}".`,
        mitre: MITRE_MAPPINGS.MALICIOUS_DOWNLOAD
      });
    } else if (isZip && ext === 'pdf') {
      riskScore += 45;
      findings.push({
        id: 'pdf-zip-mismatch',
        severity: 'high',
        title: 'File Header Does Not Match PDF Extension',
        simple: 'This file claims to be a PDF, but its contents look like a ZIP archive.',
        technical: `Magic bytes PK (ZIP) found inside .pdf filename.`
      });
    }
  }

  riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));
  const verdict = riskScore >= 70 ? 'CRITICAL' : riskScore >= 45 ? 'HIGH_RISK' : riskScore >= 20 ? 'CAUTION' : 'SAFE';

  return {
    filename: baseName,
    extension: ext,
    mime,
    sizeBytes,
    sha256,
    riskScore,
    trustScore: 100 - riskScore,
    verdict,
    suspectedCategories: Array.from(suspectedCategories),
    findings
  };
}
