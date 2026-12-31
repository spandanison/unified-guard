/** Stage 1: Signal Collection — normalize raw page data into a safe object. */
export function collectSignals(pageData = {}) {
  const pd = pageData && typeof pageData === 'object' ? pageData : {};
  return {
    title: pd.title || '',
    textSample: pd.textSample || '',
    hiddenTextSample: pd.hiddenTextSample || '',
    hasPasswordField: Boolean(pd.hasPasswordField || (pd.passwordFieldCount || 0) > 0),
    passwordFieldCount: pd.passwordFieldCount || 0,
    forms: Array.isArray(pd.forms) ? pd.forms : [],
    externalScripts: Array.isArray(pd.externalScripts) ? pd.externalScripts : [],
    scriptSamples: Array.isArray(pd.scriptSamples) ? pd.scriptSamples : [],
    iframes: Array.isArray(pd.iframes) ? pd.iframes : [],
    thirdPartyDomains: Array.isArray(pd.thirdPartyDomains) ? pd.thirdPartyDomains : [],
    qrCodeCount: pd.qrCodeCount || 0,
    reviewSnippets: Array.isArray(pd.reviewSnippets) ? pd.reviewSnippets : [],
    runtimeEvents: pd.runtimeEvents || {}
  };
}
