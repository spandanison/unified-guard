/** Stage 10: User-Facing Decision — map assessment to recommended action. */
export function decide(assessment = {}) {
  const level = assessment.threatLevel || 'TRUSTED';
  const uncertain = Boolean(assessment.uncertain);
  const actionMap = {
    CRITICAL: 'Leave this website immediately. Do not enter passwords, personal info, payment cards, or connect a crypto wallet.',
    HIGH_RISK: 'Avoid logging in, downloading files, or paying on this website unless you independently verify its official address.',
    CAUTION: 'Proceed carefully. Double-check the URL spelling, privacy permissions, and never share sensitive credentials unnecessarily.',
    LOW_RISK: 'No major threats detected. Practice normal caution before submitting sensitive information.',
    TRUSTED: 'This website appears safe and legitimate based on local security analysis.'
  };
  let action = actionMap[level] || actionMap.TRUSTED;
  if (uncertain) action = `Result is uncertain (confidence ${assessment.confidence}%). ${action} Verify manually before proceeding.`;
  return { recommendedAction: action, uncertain };
}
