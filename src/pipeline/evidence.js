/** Stage 9: Evidence Generation — convert findings into traceable evidence items. */
export function generateEvidence(findings = []) {
  return (findings || []).map(f => ({
    id: f.id,
    engine: f.engine || 'unknown',
    severity: f.severity,
    title: f.title,
    technical: f.technical || '',
    mitre: f.mitre ? f.mitre.id : null
  }));
}
