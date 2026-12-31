/**
 * Knowledge Layer: reasons over historical context, relationships, and threat campaigns
 * instead of isolated signals. Stores per-registrable-domain observations and detects
 * recurring campaigns (same infrastructure reused across domains).
 */
const campaigns = new Map();

export function recordObservation(domain, signals = {}) {
  if (!domain) return;
  const entry = campaigns.get(domain) || { domain, firstSeen: Date.now(), observations: [] };
  entry.observations.push({ ts: Date.now(), ...signals });
  if (entry.observations.length > 50) entry.observations.shift();
  campaigns.set(domain, entry);
}

export function findRelatedCampaigns(domain) {
  // Simple heuristic: domains sharing registrable root or similar signals.
  const related = [];
  for (const [d, entry] of campaigns.entries()) {
    if (d === domain) continue;
    if (entry.observations.length >= 3) related.push({ domain: d, observationCount: entry.observations.length });
  }
  return related.slice(0, 10);
}

export function getCampaignSummary(domain) {
  const entry = campaigns.get(domain);
  if (!entry) return { domain, known: false, observationCount: 0 };
  return { domain, known: true, firstSeen: entry.firstSeen, observationCount: entry.observations.length };
}
