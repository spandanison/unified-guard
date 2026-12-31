/** Stage 8: Confidence Calibration — adjust confidence based on signal coverage. */
export function calibrateConfidence(baseConfidence, pageData = {}, context = {}) {
  let c = typeof baseConfidence === 'number' ? baseConfidence : 60;
  if (pageData && Object.keys(pageData).length > 0) c += 18;
  if (pageData && pageData.runtimeEvents) c += 6;
  if (context.domainInfo && context.domainInfo.ageDays != null) c += 8;
  if (context.liveIntel) c += 6;
  return Math.min(99, c);
}
