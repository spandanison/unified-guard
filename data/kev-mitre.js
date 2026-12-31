/**
 * Representative MITRE ATT&CK technique and CISA KEV / CVE references mapped to
 * browser-side cybersecurity detections for the Technical View.
 */
export const MITRE_MAPPINGS = {
  PHISHING_URL: { id: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access' },
  CREDENTIAL_HARVEST: { id: 'T1056.003', name: 'Web Portal Capture', tactic: 'Credential Access' },
  DRIVE_BY: { id: 'T1189', name: 'Drive-by Compromise', tactic: 'Initial Access' },
  OBFUSCATED_JS: { id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion' },
  SCRIPT_EXEC: { id: 'T1059.007', name: 'Command & Scripting: JavaScript', tactic: 'Execution' },
  CLIPBOARD_HIJACK: { id: 'T1115', name: 'Clipboard Data', tactic: 'Collection' },
  RESOURCE_HIJACK: { id: 'T1496', name: 'Resource Hijacking (Cryptojacking)', tactic: 'Impact' },
  MALICIOUS_EXT: { id: 'T1176', name: 'Browser Extensions', tactic: 'Persistence' },
  SESSION_HIJACK: { id: 'T1539', name: 'Steal Web Session Cookie', tactic: 'Credential Access' },
  EXFILTRATION: { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' },
  SOCIAL_ENG: { id: 'T1598', name: 'Phishing for Information', tactic: 'Reconnaissance' },
  HOMOGRAPH: { id: 'T1036.005', name: 'Masquerading: Match Legitimate Name/Location', tactic: 'Defense Evasion' },
  PROMPT_INJECTION: { id: 'AML.T0051', name: 'LLM Prompt Injection (MITRE ATLAS)', tactic: 'ML Attack Staging' },
  MALICIOUS_DOWNLOAD: { id: 'T1204.002', name: 'User Execution: Malicious File', tactic: 'Execution' }
};

export const SAMPLE_CISA_KEV = [
  { cve: 'CVE-2024-5274', vendor: 'Google', product: 'Chrome V8', name: 'Type Confusion in V8 JavaScript Engine', dueDate: '2024-06-13' },
  { cve: 'CVE-2024-4671', vendor: 'Google', product: 'Chrome Visuals', name: 'Use-After-Free Vulnerability in Visuals', dueDate: '2024-05-30' },
  { cve: 'CVE-2023-4863', vendor: 'Libwebp', product: 'Chrome / Firefox / Edge', name: 'Heap Buffer Overflow in libwebp', dueDate: '2023-10-04' },
  { cve: 'CVE-2023-34362', vendor: 'Progress', product: 'MOVEit Transfer', name: 'SQL Injection Vulnerability', dueDate: '2023-06-23' },
  { cve: 'CVE-2017-5638', vendor: 'Apache', product: 'Struts 2', name: 'Remote Code Execution via Content-Type Header', dueDate: '2022-05-03' }
];
