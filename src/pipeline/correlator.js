/** Stage 4: Threat Correlation — combine weak signals into correlated indicators. */
export function correlate(features = {}, context = {}) {
  const correlated = [];
  if (features.hasLoginForm && features.thirdPartyDomainCount > 8) {
    correlated.push({ id: 'login-with-many-trackers', weight: 0.6, note: 'Login form present alongside many third-party domains.' });
  }
  if (features.hiddenIframeCount > 0 && features.externalScriptCount > 5) {
    correlated.push({ id: 'hidden-iframe-with-scripts', weight: 0.7, note: 'Hidden iframe combined with many external scripts.' });
  }
  if (features.runtimeWalletDrainer) {
    correlated.push({ id: 'wallet-drainer-rpc', weight: 1.0, note: 'Web3 drainer RPC call observed.' });
  }
  if (features.runtimeCanvasFp > 0 && features.runtimeWebglFp > 0 && features.runtimeAudioFp > 0) {
    correlated.push({ id: 'triple-fingerprinting', weight: 0.8, note: 'Canvas + WebGL + Audio fingerprinting all observed.' });
  }
  if (context.isBlocklisted) {
    correlated.push({ id: 'blocklisted-domain', weight: 1.0, note: 'Domain is on the user blocklist.' });
  }
  return correlated;
}
