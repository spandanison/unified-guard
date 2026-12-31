/**
 * AegisGuard AI — In-Page Runtime Monitor (MAIN world, document_start).
 * Passively instruments fingerprinting, clipboard hijacking, Web3 drainer RPCs,
 * media permission abuse, and popup spam without breaking site functionality.
 */
(function () {
  if (window.__AEGIS_HOOKS_INSTALLED__) return;
  window.__AEGIS_HOOKS_INSTALLED__ = true;

  const CHANNEL = 'AEGIS_GUARD_EVENT';
  const CRYPTO_RX = [
    /\b0x[a-fA-F0-9]{40}\b/,
    /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/,
    /\bbc1[a-z0-9]{39,59}\b/i,
    /\bT[A-Za-z1-9]{33}\b/
  ];

  const report = (type, detail = null) => {
    try {
      window.postMessage({ source: CHANNEL, type, detail }, '*');
    } catch {
      // Ignore cross-frame messaging errors
    }
  };

  let lastCopiedCrypto = null;
  const looksLikeCrypto = (str) => typeof str === 'string' && CRYPTO_RX.some(rx => rx.test(str));

  document.addEventListener('copy', () => {
    try {
      const sel = String(window.getSelection ? window.getSelection() : '').trim();
      if (looksLikeCrypto(sel)) {
        lastCopiedCrypto = sel;
        report('userInitiatedCopy');
      } else if (sel.length > 0) {
        report('userInitiatedCopy');
      }
    } catch {
      // noop
    }
  }, true);

  // 1. Canvas Fingerprinting monitor
  try {
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function (...args) {
      if (this.width >= 16 && this.height >= 16 && !this.dataset?.aegisSafe) {
        report('canvasFingerprint');
      }
      return origToDataURL.apply(this, args);
    };
  } catch {
    // noop
  }

  // 2. WebGL Fingerprinting monitor
  try {
    const patchWebGL = (proto) => {
      if (!proto || !proto.getParameter) return;
      const orig = proto.getParameter;
      proto.getParameter = function (param) {
        // UNMASKED_VENDOR_WEBGL (37445) / UNMASKED_RENDERER_WEBGL (37446)
        if (param === 37445 || param === 37446) {
          report('webglFingerprint');
        }
        return orig.apply(this, arguments);
      };
    };
    if (window.WebGLRenderingContext) patchWebGL(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchWebGL(WebGL2RenderingContext.prototype);
  } catch {
    // noop
  }

  // 3. AudioContext Fingerprinting monitor
  try {
    const AudioCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (AudioCtx && AudioCtx.prototype.startRendering) {
      const origStart = AudioCtx.prototype.startRendering;
      AudioCtx.prototype.startRendering = function (...args) {
        report('audioFingerprint');
        return origStart.apply(this, args);
      };
    }
  } catch {
    // noop
  }

  // 4. Clipboard hijacking & crypto wallet swap monitor
  try {
    if (navigator.clipboard) {
      if (navigator.clipboard.readText) {
        const origRead = navigator.clipboard.readText.bind(navigator.clipboard);
        navigator.clipboard.readText = function (...args) {
          report('clipboardReads');
          return origRead(...args);
        };
      }
      if (navigator.clipboard.writeText) {
        const origWrite = navigator.clipboard.writeText.bind(navigator.clipboard);
        navigator.clipboard.writeText = function (text, ...rest) {
          report('clipboardWrites');
          if (lastCopiedCrypto && looksLikeCrypto(text) && String(text).trim() !== lastCopiedCrypto) {
            report('clipboardCryptoSwap', 'Clipboard replaced crypto address');
          }
          return origWrite(text, ...rest);
        };
      }
    }
  } catch {
    // noop
  }

  // 5. Camera / Microphone permission request monitor
  try {
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      const origGUM = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
      navigator.mediaDevices.getUserMedia = function (constraints) {
        if (constraints && constraints.video) report('cameraPermissionRequested');
        if (constraints && constraints.audio) report('micPermissionRequested');
        return origGUM(constraints);
      };
    }
  } catch {
    // noop
  }

  // 6. Notification spam monitor
  try {
    if (window.Notification && Notification.requestPermission) {
      const origNotif = Notification.requestPermission.bind(Notification);
      Notification.requestPermission = function (...args) {
        report('notificationPrompts');
        return origNotif(...args);
      };
    }
  } catch {
    // noop
  }

  // 7. Popup spam monitor
  try {
    const origOpen = window.open;
    window.open = function (...args) {
      report('popupAttempts');
      return origOpen.apply(this, args);
    };
  } catch {
    // noop
  }

  // 8. Web3 Wallet Drainer RPC monitor (Ethereum providers)
  const checkEthereumRequest = (args) => {
    try {
      const method = args && args.method ? String(args.method) : '';
      const params = args && args.params ? JSON.stringify(args.params) : '';
      if (method === 'eth_sign') {
        report('walletDrainerCall', 'Deprecated blind signature request: eth_sign');
      } else if (method === 'eth_sendTransaction' && /0x095ea7b3.{64}f{20,}|0xa22cb465/i.test(params)) {
        report('walletDrainerCall', 'Suspicious unlimited token approval / setApprovalForAll');
      } else if (/signTypedData/i.test(method) && /Permit|Seaport|OrderComponents/i.test(params)) {
        report('walletDrainerCall', `High-risk wallet signature request: ${method}`);
      }
    } catch {
      // noop
    }
  };

  const attachProviderHook = (provider) => {
    if (!provider || provider.__aegisWrapped || typeof provider.request !== 'function') return;
    provider.__aegisWrapped = true;
    const origReq = provider.request.bind(provider);
    provider.request = function (args) {
      checkEthereumRequest(args);
      return origReq(args);
    };
  };

  try {
    if (window.ethereum) attachProviderHook(window.ethereum);
    let _eth = window.ethereum;
    Object.defineProperty(window, 'ethereum', {
      configurable: true,
      get() { return _eth; },
      set(val) {
        _eth = val;
        attachProviderHook(val);
      }
    });
  } catch {
    // Some wallets lock window.ethereum as non-configurable
    if (window.ethereum) attachProviderHook(window.ethereum);
  }
})();
