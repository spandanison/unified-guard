/** Stage 3: Normalization — clamp and fill defaults. */
export function normalizeFeatures(features = {}) {
  const f = { ...features };
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v || 0));
  f.passwordFieldCount = clamp(f.passwordFieldCount, 0, 20);
  f.formCount = clamp(f.formCount, 0, 50);
  f.externalScriptCount = clamp(f.externalScriptCount, 0, 200);
  f.hiddenIframeCount = clamp(f.hiddenIframeCount, 0, 50);
  f.thirdPartyDomainCount = clamp(f.thirdPartyDomainCount, 0, 200);
  return f;
}
