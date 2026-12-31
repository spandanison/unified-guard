/** Stage 2: Feature Extraction — derive typed features from collected signals. */
export function extractFeatures(signals = {}, rawUrl = '') {
  const s = signals || {};
  return {
    url: rawUrl,
    hasLoginForm: Boolean(s.hasPasswordField),
    passwordFieldCount: s.passwordFieldCount || 0,
    formCount: (s.forms || []).length,
    crossOriginFormCount: (s.forms || []).filter(f => f && f.hasPassword).length,
    externalScriptCount: (s.externalScripts || []).length,
    inlineScriptCount: (s.scriptSamples || []).length,
    hiddenIframeCount: (s.iframes || []).filter(f => f && f.hidden).length,
    crossOriginIframeCount: (s.iframes || []).filter(f => f && f.crossOrigin).length,
    thirdPartyDomainCount: (s.thirdPartyDomains || []).length,
    qrCodeCount: s.qrCodeCount || 0,
    reviewSnippetCount: (s.reviewSnippets || []).length,
    runtimeCanvasFp: (s.runtimeEvents && s.runtimeEvents.canvasFingerprint) || 0,
    runtimeWebglFp: (s.runtimeEvents && s.runtimeEvents.webglFingerprint) || 0,
    runtimeAudioFp: (s.runtimeEvents && s.runtimeEvents.audioFingerprint) || 0,
    runtimeClipboardReads: (s.runtimeEvents && s.runtimeEvents.clipboardReads) || 0,
    runtimeWalletDrainer: Boolean(s.runtimeEvents && s.runtimeEvents.walletDrainerCall),
    runtimePopupAttempts: (s.runtimeEvents && s.runtimeEvents.popupAttempts) || 0
  };
}
