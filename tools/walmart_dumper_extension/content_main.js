// Runs in MAIN world at document_start. Hooks page-scope APIs so we see
// the real values PX/TMX/Inkiru work with (vs ISOLATED world which has its
// own window). Posts events via window.postMessage → content_bridge.js
// picks them up in ISOLATED world and forwards to the background service
// worker via chrome.runtime.sendMessage.

// ────────────────────────────────────────────────────────────────────────
// MOBILE-CONSISTENCY SHIM — runs BEFORE the dumper code below
// ────────────────────────────────────────────────────────────────────────
// Bot tells decoded from TMX telemetry (notes/walmart_tmx_telemetry_decoded.md
// + analyze_fields.py output 2026-05-18):
//   - jso = Windows           (navigator.platform leaked Win32)
//   - f = 2560x1440           (screen.width/height leaked desktop res)
//   - nmtp = 0                (maxTouchPoints=0 but UA claims mobile)
//   - ndm = 16                (deviceMemory=16GB implausible for mobile)
//   - wglv = Google Inc. (Microsoft)   (WebGL vendor leaks ANGLE-Windows)
//   - wglr = ANGLE (Microsoft, Microsoft Basic Render Driver, D3D11)
//                              (WebGL renderer leaks Windows ANGLE driver)
//   - wei = <proxy_ip>,<host_ip>   (WebRTC leaks both proxy + real IP via host candidates)
//
// All of these are TMX/INKIRU bot tells when the User-Agent claims a
// mobile Android device. We override the JS-readable values on
// Navigator.prototype, Screen.prototype, WebGLRenderingContext.prototype,
// and RTCPeerConnection at document_start so TMX's fingerprinting JS
// (which runs inline in the drfdisvc.walmart.com iframe) sees consistent
// mobile values.
//
// All shims wrapped in try/catch so any single failure doesn't break
// the whole script.
(function () {
  try {
    if (window.__pxMobileShimInstalled) return;
    window.__pxMobileShimInstalled = true;

    // ── Function.prototype.toString override ────────────────────────────────
    // PX probes permissions.query.toString() and hashes the body via hc(""+t).
    // Our custom functions show their source, leaking _fakeQuery / _grantedNames
    // and causing PX inc_ids to grow. Mark shimmed functions as "native" so
    // toString() returns "[native code]" instead of the source body.
    const _nativeFns = new WeakSet();
    (function () {
      const _orig = Function.prototype.toString;
      Object.defineProperty(Function.prototype, 'toString', {
        value: function () {
          if (_nativeFns.has(this)) return 'function () { [native code] }';
          return _orig.call(this);
        },
        writable: true, configurable: true,
      });
      _nativeFns.add(Function.prototype.toString);
    })();

    const nativeToString = (name) => `function ${name}() { [native code] }`;

    // Per-session entropy seed for hardware-fingerprint jitter. Derived once
    // per page-load via crypto.getRandomValues so:
    //   - Different signups (different page loads) → different canvas/audio
    //     hashes → TMX can't cross-link sessions by hardware fingerprint.
    //   - All reads WITHIN one session use the same seed → if TMX reads the
    //     same canvas twice in one page, it gets the same value (real
    //     hardware is also deterministic within a session — non-determinism
    //     within one page would itself be a tell).
    const _fpSeed = (function () {
      try {
        const a = new Uint32Array(2);
        (self.crypto || crypto).getRandomValues(a);
        return [a[0] >>> 0, a[1] >>> 0];
      } catch (e) {
        return [(Math.random() * 0x100000000) >>> 0, (Math.random() * 0x100000000) >>> 0];
      }
    })();

    // Position-keyed PRNG: noise at (x,y,channel) is deterministic given the
    // seed, but unrelated coordinates produce uncorrelated noise. So call
    // order doesn't matter — TMX gets the same hash regardless of which
    // canvas it reads first.
    function _fpHash(x, y, z) {
      let h = _fpSeed[0] ^ Math.imul(x | 0, 374761393) ^ Math.imul(y | 0, 668265263) ^ Math.imul(z | 0, 2654435761);
      h = Math.imul(h ^ (h >>> 13), 1274126177);
      h ^= _fpSeed[1];
      h = Math.imul(h ^ (h >>> 16), 2246822519);
      return (h ^ (h >>> 16)) >>> 0;
    }

    // Helper: install a property descriptor with native-toString masking.
    function installValue(target, prop, value, fnNameForToString) {
      try {
        Object.defineProperty(target, prop, {
          value: value,
          writable: true, configurable: true, enumerable: true,
        });
        if (typeof value === 'function' && fnNameForToString) {
          const nts = nativeToString(fnNameForToString);
          try { Object.defineProperty(value, 'name', { value: fnNameForToString, configurable: true }); } catch (e) {}
          try {
            Object.defineProperty(value, 'toString', {
              value: function() { return nts; },
              writable: true, configurable: true,
            });
          } catch (e) {}
        }
      } catch (e) {}
    }

    function installGetter(target, prop, getter) {
      try {
        Object.defineProperty(target, prop, {
          get: getter, configurable: true, enumerable: true,
        });
      } catch (e) {}
    }

    // ── 1. Battery ───────────────────────────────────────────────────────
    // Computed at IIFE scope so the Navigator Proxy (section 6) can intercept
    // navigator.getBattery via p==='getBattery'. This is the reliable path when
    // patchright defines Navigator.prototype.getBattery as non-configurable
    // (making Object.defineProperty fail silently). Two-layer defense:
    //   a) installValue on Navigator.prototype (works if configurable)
    //   b) Navigator Proxy get trap for p==='getBattery' (always works)
    const _batHr = Math.floor(Date.now() / 3600000);
    const _batH1 = (_batHr * 1003) & 0x7FFF;
    const _wmBatObj = {
      level: Math.round((0.28 + (_batH1 % 65) / 100) * 100) / 100,
      charging: (_batH1 & 1) === 0,
      chargingTime: ((_batH1 & 1) === 0) ? (((_batH1 * 17 + 900) % 2701) + 900) : Infinity,
      dischargingTime: ((_batH1 & 1) === 0) ? Infinity : (((_batH1 * 31 + 3000) % 8001) + 3000),
      onchargingchange: null, onchargingtimechange: null,
      ondischargingtimechange: null, onlevelchange: null,
      addEventListener: function addEventListener() {},
      removeEventListener: function removeEventListener() {},
      dispatchEvent: function dispatchEvent() { return true; },
    };
    function _wmGetBattery() { return Promise.resolve(_wmBatObj); }
    if (!window.__pxBatteryRawInstalled) {
      window.__pxBatteryRawInstalled = true;
      installValue(Navigator.prototype, 'getBattery', _wmGetBattery, 'getBattery');
    }

    // ── 2. Navigator.platform / hardware / touch ────────────────────────
    // Real Android Chrome 109+ reports:
    //   navigator.platform           = 'Linux aarch64' (64-bit ARM Android)
    //   navigator.maxTouchPoints     = 5
    //   navigator.deviceMemory       = 4 (typical; phones range 2-8)
    //   navigator.hardwareConcurrency = 8 (newer phones; older phones 4-6)
    // We pick values consistent with a Motorola Edge 30 Ultra (the UA
    // a.py emits via WALMART_MOBILE_UAS).
    installGetter(Navigator.prototype, 'platform', () => 'Linux aarch64');
    installGetter(Navigator.prototype, 'maxTouchPoints', () => 5);
    installGetter(Navigator.prototype, 'deviceMemory', () => 4);
    // hardwareConcurrency=8 is plausible mobile; only override if higher.
    try {
      if (navigator.hardwareConcurrency > 8) {
        installGetter(Navigator.prototype, 'hardwareConcurrency', () => 8);
      }
    } catch (e) {}

    // ── 2a. navigator.plugins / mimeTypes / pdfViewerEnabled ─────────────
    // TMX captures the plugin list as `p=plugin_X^bool!...` and the count
    // as `pl=<n>`. Real Android Chrome reports navigator.plugins.length === 0
    // and navigator.pdfViewerEnabled === false. Chromium 147 (patchright's
    // base) leaks 5 desktop plugins (PDF Viewer × variants) — a clear
    // desktop tell paired with our Android UA. The page-side stealth.js
    // already does this for the top-level identity.walmart.com frame but
    // doesn't reach the cross-origin h.online-metrix.net / drfdisvc iframes
    // where TMX actually runs; the extension reaches all frames.
    try {
      function makeEmptyPluginArray() {
        const arr = Object.create(PluginArray.prototype);
        Object.defineProperty(arr, 'length', { get: () => 0, configurable: true });
        const itemFn = function item() { return null; };
        const namedFn = function namedItem() { return null; };
        const refreshFn = function refresh() {};
        try {
          Object.defineProperty(itemFn, 'toString', { value: function() { return 'function item() { [native code] }'; }, configurable: true, writable: true });
          Object.defineProperty(namedFn, 'toString', { value: function() { return 'function namedItem() { [native code] }'; }, configurable: true, writable: true });
          Object.defineProperty(refreshFn, 'toString', { value: function() { return 'function refresh() { [native code] }'; }, configurable: true, writable: true });
        } catch (e) {}
        Object.defineProperty(arr, 'item', { value: itemFn, configurable: true, writable: true });
        Object.defineProperty(arr, 'namedItem', { value: namedFn, configurable: true, writable: true });
        Object.defineProperty(arr, 'refresh', { value: refreshFn, configurable: true, writable: true });
        // Make for/in and Array.from yield nothing.
        Object.defineProperty(arr, Symbol.iterator, {
          value: function* () {}, configurable: true, writable: true,
        });
        return arr;
      }
      function makeEmptyMimeTypeArray() {
        const arr = Object.create(MimeTypeArray.prototype);
        Object.defineProperty(arr, 'length', { get: () => 0, configurable: true });
        const itemFn = function item() { return null; };
        const namedFn = function namedItem() { return null; };
        try {
          Object.defineProperty(itemFn, 'toString', { value: function() { return 'function item() { [native code] }'; }, configurable: true, writable: true });
          Object.defineProperty(namedFn, 'toString', { value: function() { return 'function namedItem() { [native code] }'; }, configurable: true, writable: true });
        } catch (e) {}
        Object.defineProperty(arr, 'item', { value: itemFn, configurable: true, writable: true });
        Object.defineProperty(arr, 'namedItem', { value: namedFn, configurable: true, writable: true });
        Object.defineProperty(arr, Symbol.iterator, {
          value: function* () {}, configurable: true, writable: true,
        });
        return arr;
      }
      const _emptyPlugins = (typeof PluginArray !== 'undefined') ? makeEmptyPluginArray() : [];
      const _emptyMimes = (typeof MimeTypeArray !== 'undefined') ? makeEmptyMimeTypeArray() : [];
      // Install on prototype and instance — Chromium can set these per-instance
      // at navigator creation, so a prototype-only override gets shadowed.
      installGetter(Navigator.prototype, 'plugins', () => _emptyPlugins);
      installGetter(navigator, 'plugins', () => _emptyPlugins);
      installGetter(Navigator.prototype, 'mimeTypes', () => _emptyMimes);
      installGetter(navigator, 'mimeTypes', () => _emptyMimes);
      installGetter(Navigator.prototype, 'pdfViewerEnabled', () => false);
      installGetter(navigator, 'pdfViewerEnabled', () => false);
    } catch (e) {}


    // ── 3. Screen size (matches a.py mobile viewport) ───────────────────
    // Real Android Chrome reports screen.width/height in CSS pixels
    // (physical / devicePixelRatio). We re-read innerWidth/innerHeight
    // ON EVERY GETTER ACCESS rather than freezing a snapshot at
    // document_start — early reads return desktop host display before
    // Chromium's emulation propagates, and TMX captures both the early
    // value (frozen into screen.width) and the late value (from outerWidth
    // in an iframe loaded after CDP override) into ONE CSV `dpr` field.
    // The mismatch was a primary INKIRU trip.
    // Decoded PX tell: screen.width=979.9 leaked Windows host display.
    //
    // Fallback priority (lazy, re-evaluated on every access):
    //   1. __wmFp.viewport — fp pool value (stable, coherent with UA)
    //   2. visualViewport / innerWidth — live runtime read
    //   3. Native screen.width captured before our shim — Playwright's CDP
    //      emulation sets this correctly at the renderer level even in
    //      cross-origin iframes where __wmFp is not injected (patchright
    //      can't attach a separate CDP session to those frames, so
    //      add_init_script doesn't reach them). If native is already in
    //      mobile range we use it; otherwise fall back to last-resort 393.
    function _clampMobileW(v) { return (v >= 300 && v <= 600) ? Math.round(v) : 0; }
    function _clampMobileH(v) { return (v >= 500 && v <= 1200) ? Math.round(v) : 0; }
    // Capture the native (pre-shim) value exactly once.
    let _nativeW = 0, _nativeH = 0;
    try {
      const _sd = Object.getOwnPropertyDescriptor(Screen.prototype, 'width');
      _nativeW = _sd ? _sd.get.call(screen) : screen.width;
    } catch (e) {}
    try {
      const _sd = Object.getOwnPropertyDescriptor(Screen.prototype, 'height');
      _nativeH = _sd ? _sd.get.call(screen) : screen.height;
    } catch (e) {}
    const _DEFAULT_W = _clampMobileW(_nativeW) || 393;
    const _DEFAULT_H = _clampMobileH(_nativeH) || 852;
    function _liveW() {
      // Prefer fp viewport (stable, known from capture). Fallback to
      // live runtime read only if no fp is loaded.
      const fpW = window.__wmFp && window.__wmFp.viewport && window.__wmFp.viewport.width;
      if (_clampMobileW(fpW)) return _clampMobileW(fpW);
      return (window.visualViewport && _clampMobileW(window.visualViewport.width))
          || _clampMobileW(window.innerWidth)
          || _DEFAULT_W;
    }
    function _liveH() {
      const fpH = window.__wmFp && window.__wmFp.viewport && window.__wmFp.viewport.height;
      if (_clampMobileH(fpH)) return _clampMobileH(fpH);
      return (window.visualViewport && _clampMobileH(window.visualViewport.height))
          || _clampMobileH(window.innerHeight)
          || _DEFAULT_H;
    }
    installGetter(Screen.prototype, 'width', _liveW);
    installGetter(Screen.prototype, 'height', _liveH);
    installGetter(Screen.prototype, 'availWidth', _liveW);
    installGetter(Screen.prototype, 'availHeight', _liveH);
    installGetter(Screen.prototype, 'colorDepth', () => 24);
    installGetter(Screen.prototype, 'pixelDepth', () => 24);
    // On mobile Chrome outerWidth/outerHeight === innerWidth/innerHeight
    // (no desktop browser chrome). Windows Chromium leaks the actual
    // window frame size here — PX reads it via screen size str.
    try { installGetter(window, 'outerWidth',  _liveW); } catch (e) {}
    try { installGetter(window, 'outerHeight', _liveH); } catch (e) {}

    // ── 3a. navigator.connection (NetworkInformation) ───────────────────
    // PX decoded tell: effectiveType=false, rtt=1.55, downlink=400.
    // Chrome's NetworkInformation reads the host OS network, not CDP
    // emulation. Shim it to plausible 4G LTE values (rounded per spec).
    try {
      const _conn = {
        effectiveType: '4g', rtt: 100, downlink: 10.0,
        saveData: false, type: 'wifi', onchange: null,
        addEventListener: function() {}, removeEventListener: function() {},
        dispatchEvent: function() { return true; },
      };
      installGetter(Navigator.prototype, 'connection', () => _conn);
      installGetter(Navigator.prototype, 'mozConnection', () => _conn);
      installGetter(Navigator.prototype, 'webkitConnection', () => _conn);
    } catch (e) {}

    // ── 4. WebGL vendor/renderer ────────────────────────────────────────
    // Read GPU from __wmFp.webgl (injected by add_init_script from the chosen
    // fingerprint). Falls back to ARM/Mali-G72 MP3, which matches patchright's
    // actual WebGL emulation seen by SNR's partytown worker — so when __wmFp
    // isn't available yet (extension races add_init_script in dynamic iframes),
    // SNR and TMX still agree on GPU rather than disagreeing.
    const _fpWgl = window.__wmFp && window.__wmFp.webgl;
    const FAKE_GL_UNMASKED_VENDOR = (_fpWgl && _fpWgl.unmaskedVendor) || 'ARM';
    const FAKE_GL_UNMASKED_RENDERER = (_fpWgl && _fpWgl.unmaskedRenderer) || 'Mali-G72 MP3';
    const FAKE_GL_VENDOR = FAKE_GL_UNMASKED_VENDOR;
    const FAKE_GL_RENDERER = FAKE_GL_UNMASKED_RENDERER;
    function patchGL(GLClass) {
      try {
        const realGetParameter = GLClass.prototype.getParameter;
        const proxiedGetParameter = function getParameter(p) {
          // UNMASKED_VENDOR_WEBGL=37445, UNMASKED_RENDERER_WEBGL=37446,
          // VENDOR=7936, RENDERER=7937
          if (p === 37445) return FAKE_GL_UNMASKED_VENDOR;
          if (p === 37446) return FAKE_GL_UNMASKED_RENDERER;
          if (p === 7936) return FAKE_GL_VENDOR;
          if (p === 7937) return FAKE_GL_RENDERER;
          return realGetParameter.call(this, p);
        };
        installValue(GLClass.prototype, 'getParameter', proxiedGetParameter, 'getParameter');
      } catch (e) {}
    }
    if (typeof WebGLRenderingContext !== 'undefined') patchGL(WebGLRenderingContext);
    if (typeof WebGL2RenderingContext !== 'undefined') patchGL(WebGL2RenderingContext);

    // ── 5. WebRTC IP leak ───────────────────────────────────────────────
    // TMX reads ICE candidates and writes them to `wei=<ip1>,<ip2>...`.
    // We previously only filtered `typ host` — but the captured payload
    // `wei=38.86.17.84,50.146.15.162` (2026-05-19) shows TWO srflx IPs
    // leaking: the proxy egress AND the real public IP (Chrome opens
    // direct UDP to STUN servers, bypassing the HTTP proxy on the data
    // path). The Chrome flag
    // `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` (set in
    // walmart_browser.py) blocks the non-proxied UDP path at the network
    // layer. This JS shim is defense-in-depth:
    //   1. Drop ALL non-relay candidates from onicecandidate events
    //      (host, mDNS, srflx, prflx — anything except `typ relay`).
    //   2. Strip `a=candidate:` and `c=IN IP4 <addr>` lines from the SDP
    //      returned via pc.localDescription / pc.currentLocalDescription
    //      / createOffer / createAnswer so TMX cannot bypass the event
    //      handler by reading SDP directly.
    try {
      const RealRTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;

      // Strip every IP-bearing line from an SDP string. We leave the m=
      // sections and codec info intact so the offer is still a valid SDP.
      function _scrubSdp(sdp) {
        if (!sdp || typeof sdp !== 'string') return sdp;
        return sdp
          .split(/\r?\n/)
          .filter(line => !/^a=candidate:/i.test(line))
          .map(line => /^c=IN IP[46] /i.test(line)
            ? line.replace(/IP4 [^\s]+/, 'IP4 0.0.0.0').replace(/IP6 [^\s]+/, 'IP6 ::')
            : line)
          .join('\r\n');
      }

      function _scrubDesc(desc) {
        if (!desc) return desc;
        try {
          return { type: desc.type, sdp: _scrubSdp(desc.sdp) };
        } catch (e) { return desc; }
      }

      if (RealRTC) {
        const WrappedRTC = function RTCPeerConnection(config, constraints) {
          const pc = new RealRTC(config, constraints);
          // Save real add/remove before overriding them on the instance.
          const _realAddEL = pc.addEventListener.bind(pc);
          const _realRemoveEL = pc.removeEventListener.bind(pc);
          // Map from caller's fn → our wrapped fn, for removeEventListener symmetry.
          const _elMap = new Map();

          let userHandler = null;
          function _internalHandler(ev) {
            if (!ev || !ev.candidate || !ev.candidate.candidate) {
              // null candidate = end-of-gathering; let it through so ICE state advances.
              if (userHandler) userHandler.call(pc, ev);
              return;
            }
            // Block ALL candidates — relay candidates expose proxy IP (38.86.17.84).
            return;
          }
          Object.defineProperty(pc, 'onicecandidate', {
            get() { return userHandler; },
            set(h) {
              userHandler = h;
              // Use _realAddEL so our addEventListener override doesn't double-wrap.
              _realRemoveEL('icecandidate', _internalHandler);
              if (h) _realAddEL('icecandidate', _internalHandler);
            },
            configurable: true, enumerable: true,
          });

          // Intercept direct addEventListener('icecandidate', ...) — TMX bypass path.
          Object.defineProperty(pc, 'addEventListener', {
            value: function(type, fn, opts) {
              if (type === 'icecandidate' && typeof fn === 'function') {
                const wrapped = function(ev) {
                  if (!ev || !ev.candidate || !ev.candidate.candidate) fn.call(this, ev);
                };
                _elMap.set(fn, wrapped);
                return _realAddEL('icecandidate', wrapped, opts);
              }
              return _realAddEL(type, fn, opts);
            },
            writable: true, configurable: true, enumerable: true,
          });
          Object.defineProperty(pc, 'removeEventListener', {
            value: function(type, fn, opts) {
              if (type === 'icecandidate' && _elMap.has(fn)) {
                const wrapped = _elMap.get(fn);
                _elMap.delete(fn);
                return _realRemoveEL('icecandidate', wrapped, opts);
              }
              return _realRemoveEL(type, fn, opts);
            },
            writable: true, configurable: true, enumerable: true,
          });

          // Scrub SDP returned via the descriptor accessors.
          const _ldDesc = Object.getOwnPropertyDescriptor(RealRTC.prototype, 'localDescription');
          const _cldDesc = Object.getOwnPropertyDescriptor(RealRTC.prototype, 'currentLocalDescription');
          if (_ldDesc && _ldDesc.get) {
            Object.defineProperty(pc, 'localDescription', {
              get() { return _scrubDesc(_ldDesc.get.call(pc)); },
              configurable: true, enumerable: true,
            });
          }
          if (_cldDesc && _cldDesc.get) {
            Object.defineProperty(pc, 'currentLocalDescription', {
              get() { return _scrubDesc(_cldDesc.get.call(pc)); },
              configurable: true, enumerable: true,
            });
          }
          return pc;
        };
        WrappedRTC.prototype = RealRTC.prototype;
        Object.defineProperty(WrappedRTC, 'name', { value: 'RTCPeerConnection', configurable: true });
        try {
          const nts = nativeToString('RTCPeerConnection');
          Object.defineProperty(WrappedRTC, 'toString', { value: function() { return nts; }, writable: true, configurable: true });
        } catch (e) {}

        // Patch createOffer/createAnswer to scrub the returned SDP.
        try {
          const realOffer = RealRTC.prototype.createOffer;
          const wrappedOffer = function createOffer() {
            return realOffer.apply(this, arguments).then(_scrubDesc);
          };
          installValue(RealRTC.prototype, 'createOffer', wrappedOffer, 'createOffer');
        } catch (e) {}
        try {
          const realAnswer = RealRTC.prototype.createAnswer;
          const wrappedAnswer = function createAnswer() {
            return realAnswer.apply(this, arguments).then(_scrubDesc);
          };
          installValue(RealRTC.prototype, 'createAnswer', wrappedAnswer, 'createAnswer');
        } catch (e) {}

        window.RTCPeerConnection = WrappedRTC;
        if (window.webkitRTCPeerConnection) window.webkitRTCPeerConnection = WrappedRTC;
      }
    } catch (e) {}

    // ── 5a. navigator.mediaDevices.enumerateDevices ─────────────────────
    // TMX hashes the device list into `medh=(audioin,videoin,audioout,hash)`.
    // Captured value `(0,1,1,...)` shows 0 audio inputs — implausible for a
    // Samsung S901B (built-in mic). Return a plausible mobile device set:
    // 1 audioinput + 1 videoinput + 1 audiooutput, all with the default
    // empty-label profile real Chrome emits before mic permission is granted.
    try {
      if (navigator.mediaDevices && typeof navigator.mediaDevices.enumerateDevices === 'function') {
        const realEnumerate = navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices);
        function _fakeDevice(kind, deviceId, groupId) {
          // Match the MediaDeviceInfo interface — toJSON, kind, label, deviceId, groupId.
          const dev = {
            deviceId: deviceId,
            kind: kind,
            label: '',
            groupId: groupId,
            toJSON() { return { deviceId: deviceId, kind: kind, label: '', groupId: groupId }; },
          };
          try {
            Object.defineProperty(dev.toJSON, 'toString', {
              value: function() { return 'function toJSON() { [native code] }'; },
              configurable: true, writable: true,
            });
          } catch (e) {}
          try { Object.setPrototypeOf(dev, MediaDeviceInfo.prototype); } catch (e) {}
          return dev;
        }
        const _groupAudio = 'a3f' + Math.random().toString(36).slice(2, 14);
        const _groupVideo = 'b2e' + Math.random().toString(36).slice(2, 14);
        // Android Chrome without media permission returns deviceId='' for all
        // devices (not 'default' which is a Windows-specific pattern).
        const _fakeDevices = [
          _fakeDevice('audioinput',  '', _groupAudio),
          _fakeDevice('videoinput',  '', _groupVideo),
          _fakeDevice('audiooutput', '', _groupAudio),
        ];
        function fakeEnumerate() {
          // Best-effort: try the real call; if it returns something useful
          // and has at least one audioinput, fall through. Otherwise replace.
          return realEnumerate().then(real => {
            try {
              const hasMic = (real || []).some(d => d.kind === 'audioinput');
              if (hasMic && real.length >= 2) return real;
            } catch (e) {}
            return _fakeDevices.slice();
          }).catch(() => _fakeDevices.slice());
        }
        installValue(navigator.mediaDevices, 'enumerateDevices', fakeEnumerate, 'enumerateDevices');
      }
    } catch (e) {}

    // ── 5b. Canvas fingerprint jitter ───────────────────────────────────
    // TMX hashes canvas readbacks into `hh`, `ex3..ex7`, etc. Without
    // per-session jitter, every account from this machine hashes to the
    // same value — INKIRU correlates them as "same device" → velocity
    // throttle even with fresh proxies. We perturb a small fraction of
    // pixels by ±1 in the LSB, keyed deterministically off (_fpSeed, x, y)
    // so:
    //   - Same canvas drawn twice in one session → same hash (consistent).
    //   - Same canvas across two sessions → different hash (unlinkable).
    //   - Visual change is sub-perceptible (LSB on RGB).
    try {
      const _ctxProto = CanvasRenderingContext2D.prototype;
      const _canvasProto = HTMLCanvasElement.prototype;

      const _realGetImageData = _ctxProto.getImageData;
      const _realToDataURL = _canvasProto.toDataURL;
      const _realToBlob = _canvasProto.toBlob;

      function _perturbImageData(imageData, ox, oy) {
        try {
          const w = imageData.width | 0;
          const h = imageData.height | 0;
          const d = imageData.data;
          // Skip tiny canvases (likely not fingerprint reads — could be
          // sprite pickers etc.). TMX fingerprint canvases are typically
          // 100x10 or larger.
          if (w * h < 64) return imageData;
          // Perturb ~6% of pixels by ±1 LSB on one channel. Keyed on (x,y)
          // so identical regions in identical canvases get identical noise
          // within a session.
          const stride = w * 4;
          for (let y = 0; y < h; y++) {
            for (let x = 0; x < w; x++) {
              const ph = _fpHash(x + ox, y + oy, 0);
              if ((ph & 0xFFFF) < 0x0FFF) {
                const channel = ph & 3; // 0=R,1=G,2=B,3=A
                if (channel === 3) continue; // never touch alpha
                const idx = y * stride + x * 4 + channel;
                const delta = (ph & 0x10000) ? 1 : -1;
                const nv = d[idx] + delta;
                d[idx] = nv < 0 ? 0 : (nv > 255 ? 255 : nv);
              }
            }
          }
        } catch (e) {}
        return imageData;
      }

      const wrappedGetImageData = function getImageData(sx, sy, sw, sh, settings) {
        const data = _realGetImageData.apply(this, arguments);
        return _perturbImageData(data, sx | 0, sy | 0);
      };
      installValue(_ctxProto, 'getImageData', wrappedGetImageData, 'getImageData');

      // toDataURL / toBlob: we can't intercept the encode step cleanly, but
      // we can perturb by drawing onto an offscreen copy, perturbing it,
      // and encoding that. Cheaper trick: draw the canvas onto itself with
      // a 1-pixel offset of imperceptible noise. We do this lazily.
      function _stampNoiseOnCanvas(canvas) {
        try {
          const w = canvas.width | 0, h = canvas.height | 0;
          if (w * h < 64) return;
          const ctx = canvas.getContext && canvas.getContext('2d', { willReadFrequently: true });
          if (!ctx) return;
          // Bypass our own wrapper to read pristine pixels, perturb, write back.
          const raw = _realGetImageData.call(ctx, 0, 0, w, h);
          _perturbImageData(raw, 0, 0);
          ctx.putImageData(raw, 0, 0);
        } catch (e) {}
      }

      const wrappedToDataURL = function toDataURL() {
        _stampNoiseOnCanvas(this);
        return _realToDataURL.apply(this, arguments);
      };
      installValue(_canvasProto, 'toDataURL', wrappedToDataURL, 'toDataURL');

      const wrappedToBlob = function toBlob() {
        _stampNoiseOnCanvas(this);
        return _realToBlob.apply(this, arguments);
      };
      installValue(_canvasProto, 'toBlob', wrappedToBlob, 'toBlob');
    } catch (e) {}

    // ── 5c. WebAudio fingerprint jitter ─────────────────────────────────
    // TMX uses OfflineAudioContext + DynamicsCompressor to render a known
    // signal and hashes the output samples → `audh`. We perturb the
    // rendered AudioBuffer by adding inaudible per-sample noise (1e-7
    // magnitude) keyed on sample index and the session seed.
    try {
      const _OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (_OAC) {
        const _realStartRendering = _OAC.prototype.startRendering;
        const wrappedStartRendering = function startRendering() {
          const p = _realStartRendering.apply(this, arguments);
          return Promise.resolve(p).then(buffer => {
            try {
              const n = buffer.numberOfChannels | 0;
              for (let c = 0; c < n; c++) {
                const data = buffer.getChannelData(c);
                const len = data.length | 0;
                for (let i = 0; i < len; i++) {
                  // 1e-7 amplitude is ~140 dB below full scale — completely
                  // inaudible, but enough to shift the SHA hash.
                  const nh = _fpHash(c, i, 1);
                  data[i] += ((nh & 0xFFFF) / 0xFFFF - 0.5) * 2e-7;
                }
              }
            } catch (e) {}
            return buffer;
          });
        };
        installValue(_OAC.prototype, 'startRendering', wrappedStartRendering, 'startRendering');
      }

      // AnalyserNode: getFloatFrequencyData / getByteFrequencyData / getByteTimeDomainData.
      // Some fingerprinters use live AudioContext + analyser instead of offline rendering.
      if (typeof AnalyserNode !== 'undefined') {
        const _aproto = AnalyserNode.prototype;
        const _realFloatFreq = _aproto.getFloatFrequencyData;
        const _realByteFreq = _aproto.getByteFrequencyData;
        const _realByteTime = _aproto.getByteTimeDomainData;

        function _perturbFloat(arr) {
          for (let i = 0; i < arr.length; i++) {
            const nh = _fpHash(i, 0, 2);
            arr[i] += ((nh & 0xFFFF) / 0xFFFF - 0.5) * 0.001;
          }
        }
        function _perturbByte(arr) {
          for (let i = 0; i < arr.length; i++) {
            const nh = _fpHash(i, 0, 3);
            if ((nh & 0xFF) < 8) {
              const delta = (nh & 0x100) ? 1 : -1;
              const v = arr[i] + delta;
              arr[i] = v < 0 ? 0 : (v > 255 ? 255 : v);
            }
          }
        }
        installValue(_aproto, 'getFloatFrequencyData', function getFloatFrequencyData(arr) {
          _realFloatFreq.apply(this, arguments); _perturbFloat(arr);
        }, 'getFloatFrequencyData');
        installValue(_aproto, 'getByteFrequencyData', function getByteFrequencyData(arr) {
          _realByteFreq.apply(this, arguments); _perturbByte(arr);
        }, 'getByteFrequencyData');
        installValue(_aproto, 'getByteTimeDomainData', function getByteTimeDomainData(arr) {
          _realByteTime.apply(this, arguments); _perturbByte(arr);
        }, 'getByteTimeDomainData');
      }
    } catch (e) {}

    // ── 5d. Math FPU fingerprint jitter ─────────────────────────────────
    // TMX `mathr` hashes the output of Math.sin/cos/tan/etc. with fixed
    // edge-case inputs (e.g. Math.tan(-1e300), Math.cos(1e300)) whose
    // results vary across CPU FPU implementations. We add a per-session
    // offset that's ~1e-15 relative magnitude (well below any legitimate
    // computation's tolerance but enough to shift the hash). Only override
    // the fingerprintable functions; leave Math.sqrt/log/etc. untouched
    // unless we have evidence they're hashed.
    try {
      // Derive a deterministic small offset per-session.
      function _mathJitter(fnIdx) {
        const h = _fpHash(fnIdx, 0xCAFE, 4);
        // Map to range ±1e-15
        return ((h / 0xFFFFFFFF) - 0.5) * 2e-15;
      }
      const _fns = ['sin', 'cos', 'tan', 'asin', 'acos', 'atan',
                    'sinh', 'cosh', 'tanh', 'asinh', 'acosh', 'atanh',
                    'exp', 'expm1', 'log', 'log1p', 'log2', 'log10',
                    'cbrt'];
      const _origMath = {};
      for (let i = 0; i < _fns.length; i++) {
        const name = _fns[i];
        const real = Math[name];
        if (typeof real !== 'function') continue;
        _origMath[name] = real;
        const jitter = _mathJitter(i);
        const wrapped = function () {
          const r = real.apply(Math, arguments);
          // Only perturb finite outputs — leave NaN/Infinity alone so legit
          // checks like `isNaN(Math.acos(2))` keep working.
          if (typeof r === 'number' && isFinite(r)) return r + jitter;
          return r;
        };
        installValue(Math, name, wrapped, name);
      }
    } catch (e) {}

    // ── 5e. WebGL extensions list — filter + shuffle ─────────────────────
    // TMX hashes `gl.getSupportedExtensions().join(',')` into `gl_h`/`glh_h`.
    // Two operations:
    //   1. Filter desktop-only compressed-texture extensions (S3TC/DXT)
    //      that are absent on real Android GPUs — PX decoded tell (0062 req).
    //   2. Permute order with session-stable Fisher-Yates so the hash
    //      differs per session while the extension SET stays consistent.
    try {
      // Use the real device's extension list from the fingerprint when
      // available. This matches exactly what the target phone reports.
      // Fallback: blocklist desktop-only extensions (S3TC/DXT, PVRTC on
      // desktop, etc.) that are never present on Android ARM GPUs.
      const _DESKTOP_ONLY = new Set([
        'WEBGL_compressed_texture_s3tc',
        'WEBGL_compressed_texture_s3tc_srgb',
        'WEBKIT_WEBGL_compressed_texture_pvrtc',
        'EXT_texture_compression_bptc',
        'EXT_texture_compression_rgtc',
      ]);
      const _fpExtList = _fpWgl && Array.isArray(_fpWgl.extensions) ? new Set(_fpWgl.extensions) : null;
      function _patchExtList(GLClass) {
        if (typeof GLClass === 'undefined') return;
        const proto = GLClass.prototype;
        const real = proto.getSupportedExtensions;
        if (typeof real !== 'function') return;
        const wrapped = function getSupportedExtensions() {
          const list = real.apply(this, arguments);
          if (!Array.isArray(list)) return list;
          // If we have the fingerprint's real extension list, use it as the
          // allowlist. Otherwise just strip known desktop-only extensions.
          const filtered = _fpExtList
            ? list.filter(e => _fpExtList.has(e))
            : list.filter(e => !_DESKTOP_ONLY.has(e));
          const out = filtered.slice();
          for (let i = out.length - 1; i > 0; i--) {
            const r = _fpHash(i, 0xBEEF, 5) % (i + 1);
            const tmp = out[i]; out[i] = out[r]; out[r] = tmp;
          }
          return out;
        };
        installValue(proto, 'getSupportedExtensions', wrapped, 'getSupportedExtensions');
      }
      _patchExtList(window.WebGLRenderingContext);
      _patchExtList(window.WebGL2RenderingContext);
    } catch (e) {}

    // ── 5f. navigator.permissions.query ─────────────────────────────────
    // PX/SNR probe permissions and record errors when the API hangs.
    // Shim query() to resolve immediately with a plausible mobile state.
    try {
      if (navigator.permissions && typeof navigator.permissions.query === 'function') {
        const _promptNames = new Set([
          'camera', 'microphone', 'geolocation', 'notifications',
          'push', 'persistent-storage', 'background-sync', 'ambient-light-sensor',
          'accelerometer', 'gyroscope', 'magnetometer',
        ]);
        const _grantedNames = new Set([
          'clipboard-read', 'clipboard-write', 'storage-access',
        ]);
        function _fakeQuery(desc) {
          const name = (desc && desc.name) || '';
          const state = _grantedNames.has(name) ? 'granted'
                      : _promptNames.has(name)  ? 'prompt'
                      : 'granted';
          return Promise.resolve({ state: state, onchange: null });
        }
        _nativeFns.add(_fakeQuery);
        try {
          Object.defineProperty(navigator.permissions, 'query', {
            value: _fakeQuery, writable: true, configurable: true,
          });
        } catch (e) {}
      }
    } catch (e) {}

    // ── 5g. CanvasRenderingContext2D.prototype.measureText — block Windows fonts ──
    // SNR calls document.createElement('canvas') from inside the partytown service worker,
    // which proxies the canvas object + all method calls to the MAIN thread. Patching
    // measureText here intercepts SNR's font-detection loop and substitutes 'monospace'
    // for any Windows-only font, so Calibri/Cambria/Arial Black/SimSun show fod:false.
    try {
      const _WIN_FONTS = new Set([
        'calibri', 'cambria', 'segoe ui', 'times new roman', 'arial black',
        'simsun', 'mingliu', 'gulim', 'consolas', 'tahoma', 'trebuchet ms',
        'comic sans ms', 'impact', 'georgia', 'verdana', 'courier new',
        'palatino', 'garamond', 'meiryo', 'ms gothic', 'ms mincho',
      ]);
      const _ctx2dProto = CanvasRenderingContext2D.prototype;
      const _realMT = _ctx2dProto.measureText;
      if (typeof _realMT === 'function' && !_ctx2dProto.__wmFontShim) {
        _ctx2dProto.__wmFontShim = true;
        Object.defineProperty(_ctx2dProto, 'measureText', {
          value: function measureText(text) {
            const fontStr = this.font || '';
            const fontLow = fontStr.toLowerCase();
            let isWin = false;
            for (const wf of _WIN_FONTS) {
              if (fontLow.indexOf(wf) !== -1) { isWin = true; break; }
            }
            if (isWin) {
              const saved = this.font;
              const m = fontStr.match(/(\d+(?:\.\d+)?(?:px|em|rem|pt|%))/i);
              try { this.font = (m ? m[1] : '16px') + ' monospace'; } catch (e) {}
              const r = _realMT.call(this, text);
              try { this.font = saved; } catch (e) {}
              return r;
            }
            return _realMT.call(this, text);
          },
          writable: true, configurable: true,
        });
      }
    } catch (e) {}

    // ── 6. navigator.userAgentData (High-Entropy UA Client Hints) ──────────
    // Proxy-wrap window.navigator so userAgentData is fully replaced.
    // Direct defineProperty on the frozen UAD object fails in Chromium 147+.
    // The Proxy also clears plugins/mimeTypes/pdfViewerEnabled (Android has none).
    // __wmFp.uad brands/model/platformVersion are preferred over hand-typed defaults.
    try {
      // Read __wmFp.uad lazily at access time (not once at init).
      // Root cause of GREASE mismatch: in cross-origin drfdisvc iframes
      // window.__wmFp is not yet set when content_main.js runs at
      // document_start, so a const _fpUad captured at init was null and
      // brands fell back to patchright's CDP default (Not A Brand v24).
      // The main-page frame had __wmFp set, so SNR saw the real fp brands.
      // Result: TMX (drfdisvc) showed Not A Brand v24, SNR showed Not/A)Brand
      // v99 — a cross-vendor GREASE inconsistency. Lazy reads fix both frames.
      const _fbChromeVer = (function() {
        try { return (navigator.userAgent.match(/Chrome\/(\d+)/) || ['','148'])[1]; } catch(e) { return '148'; }
      })();
      function _getFpUad() { return (window.__wmFp && window.__wmFp.uad) || null; }

      // Publish model to cross-origin drfdisvc.walmart.com frames via a
      // shared .walmart.com cookie. add_init_script does not reach cross-origin
      // iframes in patchright, so drfdisvc frames read __wmFp.uad.model from
      // this cookie instead. Main frame runs first (drfdisvc is injected by
      // page JS) so the cookie is available when drfdisvc content_main.js runs.
      try {
        const _uad = window.__wmFp && window.__wmFp.uad;
        const _m = (_uad && _uad.model) || '';
        if (_m && _m !== 'K') {
          document.cookie = '__wm_md=' + encodeURIComponent(_m) +
              '; domain=.walmart.com; path=/; SameSite=Lax; max-age=600';
        }
        const _fv = (_uad && _uad.uaFullVersion) || '';
        if (_fv && _fv.indexOf('.0.0.0') === -1) {
          document.cookie = '__wm_fv=' + encodeURIComponent(_fv) +
              '; domain=.walmart.com; path=/; SameSite=Lax; max-age=600';
        }
      } catch (_ce) {}

      function _getLiveChromeVer() {
        try {
          const _cv = (document.cookie.match(/(?:^|;\s*)__wm_cv=([^;]+)/) || [])[1];
          if (_cv) return decodeURIComponent(_cv);
        } catch(e) {}
        try { return (navigator.userAgent.match(/Chrome\/(\d+)/) || ['', _fbChromeVer])[1]; } catch(e) {}
        return _fbChromeVer;
      }
      function _getUaBrands() {
        const u = _getFpUad();
        if (u && Array.isArray(u.brands) && u.brands.length) {
          return u.brands.map(b => ({ brand: b.brand, version: b.version }));
        }
        const cv = _getLiveChromeVer();
        return [
          { brand: 'Chromium',      version: cv },
          { brand: 'Google Chrome', version: cv },
          { brand: 'Not/A)Brand',   version: '99' },
        ];
      }
      function _getUaBrandsFull() {
        const u = _getFpUad();
        if (u && Array.isArray(u.fullVersionList) && u.fullVersionList.length) {
          return u.fullVersionList.map(b => ({ brand: b.brand, version: b.version }));
        }
        let _fvCookie = _getLiveChromeVer() + '.0.0.0';
        try {
          const _fc = (document.cookie.match(/(?:^|;\s*)__wm_fv=([^;]+)/) || [])[1];
          if (_fc) _fvCookie = decodeURIComponent(_fc);
        } catch(e) {}
        return [
          { brand: 'Chromium',      version: _fvCookie },
          { brand: 'Google Chrome', version: _fvCookie },
          { brand: 'Not/A)Brand',   version: '99.0.0.0' },
        ];
      }

      function _getHighEntropyValues(hints) {
        const hs = Array.isArray(hints) ? hints : [];
        const u = _getFpUad();
        let uaModel = (u && u.model) || '';
        let platVer = (u && u.platformVersion) || '13.0.0';
        let fullVer = (u && u.uaFullVersion) || '';
        if (!fullVer) {
          try {
            const _fc = (document.cookie.match(/(?:^|;\s*)__wm_fv=([^;]+)/) || [])[1];
            if (_fc) fullVer = decodeURIComponent(_fc);
          } catch(e) {}
        }
        if (!fullVer) fullVer = '109.0.5414.119';
        if (!uaModel || uaModel === 'K') {
          try {
            const mm = (navigator.userAgent || '').match(/Android (\d+);\s*([^)]+?)\s*(?:Build|\))/i);
            if (mm) {
              if (!u) platVer = mm[1] + '.0.0';
              if (mm[2].trim() && mm[2].trim() !== 'K') uaModel = mm[2].trim();
            }
          } catch (e) {}
        }
        if (!uaModel || uaModel === 'K') {
          try {
            const _cm = (document.cookie.match(/(?:^|;\s*)__wm_md=([^;]+)/) || [])[1];
            if (_cm) uaModel = decodeURIComponent(_cm);
          } catch (e) {}
        }
        const brands = _getUaBrands();
        const brandsFull = _getUaBrandsFull();
        const allVals = {
          architecture: (u && u.architecture) || 'arm',
          bitness: (u && u.bitness) || '64',
          brands: brands,
          fullVersionList: brandsFull,
          mobile: true,
          model: uaModel,
          platform: 'Android',
          platformVersion: platVer,
          uaFullVersion: fullVer,
          wow64: false,
        };
        const result = { brands: brands.map(b => ({ ...b })), mobile: true, platform: 'Android' };
        const src = hs.length ? hs : Object.keys(allVals);
        for (const h of src) {
          if (h in allVals) {
            const v = allVals[h];
            result[h] = Array.isArray(v) ? v.map(x => ({ ...x })) : v;
          }
        }
        return Promise.resolve(result);
      }
      _nativeFns.add(_getHighEntropyValues);

      const _fakeUAD = {
        get brands() { return _getUaBrands(); },
        mobile: true,
        platform: 'Android',
        getHighEntropyValues: _getHighEntropyValues,
        toJSON: () => ({ brands: _getUaBrands(), mobile: true, platform: 'Android' }),
      };
      const _mkEmpty = () => Object.assign([], { item: () => null, namedItem: () => null, refresh: () => {} });

      window.__uad_shim = 'none';
      if (typeof Proxy !== 'undefined') {
        try {
          const _origNav = window.navigator;
          const _navPx = new Proxy(_origNav, {
            get(t, p) {
              if (p === 'getBattery')       return _wmGetBattery;
              if (p === 'userAgentData')    return _fakeUAD;
              if (p === 'plugins')          return _mkEmpty();
              if (p === 'mimeTypes')        return _mkEmpty();
              if (p === 'pdfViewerEnabled') return false;
              if (p === 'platform') return 'Linux armv81';
              // Strip EdgA/Edge and replace K model placeholder — patchright's
              // Chrome binary injects EdgA into both. PX/TMX/SNR read both fields.
              if (p === 'userAgent') {
                try {
                  let _ua = t.userAgent
                    .replace(/\s+EdgA\/[\d.]+/gi, '')
                    .replace(/\s+Edge\/[\d.]+/gi, '')
                    .trim();
                  if (_ua.includes('; K)')) {
                    let _m = (window.__wmFp && window.__wmFp.uad && window.__wmFp.uad.model) || '';
                    if (!_m || _m === 'K') {
                      try { const _c = (document.cookie.match(/(?:^|;\s*)__wm_md=([^;]+)/) || [])[1]; if (_c) _m = decodeURIComponent(_c); } catch(_e) {}
                    }
                    if (_m && _m !== 'K') _ua = _ua.replace('; K)', '; ' + _m + ')');
                  }
                  return _ua;
                } catch (e) { return t.userAgent; }
              }
              if (p === 'appVersion') {
                try {
                  let _av = t.appVersion
                    .replace(/\s+EdgA\/[\d.]+/gi, '')
                    .replace(/\s+Edge\/[\d.]+/gi, '')
                    .trim();
                  if (_av.includes('; K)')) {
                    let _m = (window.__wmFp && window.__wmFp.uad && window.__wmFp.uad.model) || '';
                    if (!_m || _m === 'K') {
                      try { const _c = (document.cookie.match(/(?:^|;\s*)__wm_md=([^;]+)/) || [])[1]; if (_c) _m = decodeURIComponent(_c); } catch(_e) {}
                    }
                    if (_m && _m !== 'K') _av = _av.replace('; K)', '; ' + _m + ')');
                  }
                  return _av;
                } catch (e) { return t.appVersion; }
              }
              try { const v = t[p]; return typeof v === 'function' ? v.bind(t) : v; } catch (e) { return undefined; }
            },
          });
          Object.defineProperty(window, 'navigator', { get: () => _navPx, configurable: true, enumerable: true });
          window.__uad_shim = 'proxy-ok';
        } catch (e) { window.__uad_shim = 'proxy-err:' + e; }
      } else {
        // No Proxy — fall back to in-place patch
        try {
          const _realUAD = navigator.userAgentData;
          if (_realUAD) {
            try { Object.defineProperty(_realUAD, 'brands', { get: () => _getUaBrands(), configurable: true, enumerable: true }); } catch (e) {}
            try { Object.defineProperty(_realUAD, 'getHighEntropyValues', { value: _getHighEntropyValues, writable: true, configurable: true }); } catch (e) {}
          }
          window.__uad_shim = 'inplace-ok';
        } catch (e) { window.__uad_shim = 'inplace-err:' + e; }
      }
    } catch (e) {}

    // ── 7b. Audio fingerprint (OfflineAudioContext / audh) ──────────────────
    // TMX computes audh by iterating renderedBuffer.getChannelData(0) inside
    // the oncomplete callback — NOT in a Promise.then(). The §5c startRendering
    // patch fires in the microtask queue, AFTER oncomplete, so TMX has already
    // hashed the unmodified buffer by the time §5c runs.
    // Fix: intercept the oncomplete setter on the prototype. When TMX assigns
    // its callback, we wrap it: perturb the buffer first, then call TMX's fn.
    try {
      if (typeof OfflineAudioContext !== 'undefined') {
        const _audioSalt = (Math.random() * 2 - 1) * 2e-5; // ±2e-5, above float32 precision
        const _oacProto = OfflineAudioContext.prototype;
        const _ocPropDesc = Object.getOwnPropertyDescriptor(_oacProto, 'oncomplete');
        if (_ocPropDesc && typeof _ocPropDesc.set === 'function') {
          const _ocOrigSet = _ocPropDesc.set;
          const _ocOrigGet = _ocPropDesc.get;
          Object.defineProperty(_oacProto, 'oncomplete', {
            get: _ocOrigGet,
            set: function(fn) {
              const salt = _audioSalt;
              _ocOrigSet.call(this, typeof fn !== 'function' ? fn : function(e) {
                try {
                  const ch = e.renderedBuffer.getChannelData(0);
                  const n = Math.min(200, ch.length);
                  for (let i = 0; i < n; i++) {
                    ch[i] += salt * (i * 0.7 + 1.3);
                  }
                } catch (_e) {}
                fn.call(this, e);
              });
            },
            configurable: true,
            enumerable: true,
          });
        }
      }
    } catch (e) {}

    // ── 7. Function.prototype.toString masking ──────────────────────────
    // ── Apify-inspired additions (canPlayType, Intl, history) ──
    // canPlayType codec map. Mobile Chrome 109 on Android supports a known
    // subset (H.264 main, AAC, VP8/9, WebM, AV1, Opus). Bot inherits the
    // host's actual codec support which on a Windows desktop reports extra
    // codecs Android Chrome lacks. Probed by PX/TMX as a UA-vs-codec
    // coherence check.
    try {
      const _CODECS = {
        'audio/mp4':                              'maybe',
        'audio/mp4; codecs="mp4a.40.2"':          'probably',
        'audio/mp4; codecs="mp4a.40.5"':          'probably',
        'audio/ogg':                              'maybe',
        'audio/ogg; codecs="vorbis"':             'probably',
        'audio/ogg; codecs="opus"':               'probably',
        'audio/wav':                              'maybe',
        'audio/wav; codecs="1"':                  'probably',
        'audio/webm':                             'maybe',
        'audio/webm; codecs="vorbis"':            'probably',
        'audio/webm; codecs="opus"':              'probably',
        'audio/aac':                              '',
        'audio/flac':                             'probably',
        'audio/mpeg':                             'probably',
        'video/mp4':                              'maybe',
        'video/mp4; codecs="avc1.42E01E"':        'probably',
        'video/mp4; codecs="avc1.42E01E, mp4a.40.2"': 'probably',
        'video/mp4; codecs="avc1.4D401E"':        'probably',
        'video/mp4; codecs="avc1.64001E"':        'probably',
        'video/webm':                             'maybe',
        'video/webm; codecs="vp8"':               'probably',
        'video/webm; codecs="vp9"':               'probably',
        'video/webm; codecs="vp8, vorbis"':       'probably',
        'video/webm; codecs="vp9, opus"':         'probably',
        'video/ogg':                              'maybe',
        'video/ogg; codecs="theora"':             '',
        'application/x-mpegURL':                  '',
      };
      const _HME = window.HTMLMediaElement && HTMLMediaElement.prototype;
      if (_HME && typeof _HME.canPlayType === 'function' && !_HME.__wmCodecShim) {
        _HME.__wmCodecShim = true;
        const _orig = _HME.canPlayType;
        installValue(_HME, 'canPlayType', function canPlayType(type) {
          if (typeof type !== 'string') return _orig.call(this, type);
          if (Object.prototype.hasOwnProperty.call(_CODECS, type)) return _CODECS[type];
          const bare = type.split(';')[0].trim();
          if (Object.prototype.hasOwnProperty.call(_CODECS, bare)) return _CODECS[bare];
          return '';
        });
      }
    } catch (e) {}

    // Intl APIs default-locale shim. Intl.DateTimeFormat() without an
    // explicit locale returns the host OS locale (en-US on this Windows
    // box) instead of navigator.language. PX reads
    // Intl.DateTimeFormat().resolvedOptions().locale; coerce calls without
    // an explicit locale to use navigator.language (which we shim).
    try {
      const _lang = (navigator.language || 'en-US');
      ['DateTimeFormat','NumberFormat','Collator','RelativeTimeFormat','PluralRules','ListFormat'].forEach(function(name) {
        try {
          const orig = Intl[name];
          if (!orig || orig.__wmIntlShim) return;
          const ctor = function() {
            const args = Array.prototype.slice.call(arguments);
            if (args.length === 0 || args[0] == null) args[0] = _lang;
            return new (Function.prototype.bind.apply(orig, [null].concat(args)));
          };
          ctor.prototype = orig.prototype;
          ctor.__wmIntlShim = true;
          ['supportedLocalesOf'].forEach(function(m){
            if (typeof orig[m] === 'function') ctor[m] = orig[m].bind(orig);
          });
          installValue(Intl, name, ctor);
        } catch (e) {}
      });
    } catch (e) {}

    // history.length — real users have multi-entry history. A freshly-
    // launched headless browser shows length=1, a documented bot tell.
    try {
      if (window.history && window.history.length <= 1) {
        const _hl = 2 + Math.floor(Math.random() * 5);  // 2..6
        installGetter(History.prototype, 'length', () => _hl);
      }
    } catch (e) {}

    // bot-detection JS calls .toString() on the overridden functions to
    // see if they look native. Our installValue() already sets a custom
    // toString on each, but also patch Function.prototype.toString so
    // Function.prototype.toString.call(navigator.getBattery) returns
    // native-code string.
    try {
      const realFTS = Function.prototype.toString;
      const overridden = new WeakSet();
      Function.prototype.toString = new Proxy(realFTS, {
        apply(t, thisArg, args) {
          if (thisArg && thisArg.toString && thisArg.toString !== realFTS) {
            try {
              const own = Object.getOwnPropertyDescriptor(thisArg, 'toString');
              if (own && own.value && own.value !== realFTS) {
                return own.value.call(thisArg);
              }
            } catch (e) {}
          }
          return Reflect.apply(t, thisArg, args);
        },
      });
    } catch (e) {}

    // Cross-world probe: write what TMX would see into a data-attribute
    // on documentElement. DOM is shared across MAIN/ISOLATED worlds AND
    // across CDP sessions, so a.py can read this via raw CDP against any
    // frame and confirm the shim landed. document_start runs BEFORE
    // documentElement exists — defer the write to readystatechange.
    function _writeProbe() {
      try {
        if (!document.documentElement) return false;
        const probe = {
          url: location.href.slice(0, 80),
          screen: screen.width + 'x' + screen.height,
          platform: navigator.platform,
          mtp: navigator.maxTouchPoints,
          ndm: navigator.deviceMemory,
          hwc: navigator.hardwareConcurrency,
          plg: (navigator.plugins && navigator.plugins.length) || 0,
          mim: (navigator.mimeTypes && navigator.mimeTypes.length) || 0,
          pdf: !!navigator.pdfViewerEnabled,
          ts: Date.now(),
        };
        // Verify userAgentData shim (brands.version should be 109, not 147).
        try {
          const uad = navigator.userAgentData;
          if (uad) probe.uad_brands = (uad.brands || []).map(b => b.brand + '/' + b.version).join(',');
        } catch (e) {}
        document.documentElement.setAttribute('data-pxshim', JSON.stringify(probe));
        return true;
      } catch (e) { return false; }
    }
    if (!_writeProbe()) {
      try {
        document.addEventListener('readystatechange', _writeProbe, { once: false });
        // Also try at end of microtask
        Promise.resolve().then(_writeProbe);
      } catch (e) {}
    }
  } catch (e) { /* never break dumper if shim throws */ }
})();

// Marker BEFORE the IIFE — if content_main is being injected at all (even
// if a later line throws), this console.log will fire. If we don't see it,
// the script isn't being injected (CSP block, manifest reject, etc.).
try { console.log('[WMDUMP] content_main injected at', location.href, Date.now()); } catch (e) {}

(function () {
  if (window.__wmDump_installed__) return;
  window.__wmDump_installed__ = true;

  // ── Helpers ──────────────────────────────────────────────────────────────
  function POST(kind, data) {
    try {
      window.postMessage(
        { __wmdump: true, kind: kind, data: data, t: Date.now(), url: location.href },
        '*'
      );
    } catch (e) {}
  }

  function matchesVendor(url) {
    if (!url || typeof url !== 'string') return false;
    return /px-cloud\.net|px-cdn\.net|perimeterx\.net|online-metrix\.net|drfdisvc\.walmart\.com|identity\.walmart\.com\/px\/|akam\/|sensor_data|\/si\/elh9ie|\/orchestra\/idp\/graphql|\/inkiru|\/io\//i.test(url);
  }

  function headersToObj(h) {
    try {
      if (h instanceof Headers) {
        const o = {};
        for (const [k, v] of h) o[k] = v;
        return o;
      }
      if (Array.isArray(h)) return Object.fromEntries(h);
      return h || {};
    } catch (e) { return {}; }
  }

  function bodyToStr(b) {
    try {
      if (b == null) return null;
      if (typeof b === 'string') return b.slice(0, 200000);
      if (b instanceof URLSearchParams) return b.toString();
      if (b instanceof FormData) {
        const o = {};
        for (const [k, v] of b.entries()) o[k] = String(v).slice(0, 8000);
        return JSON.stringify(o);
      }
      if (b instanceof Blob) return '<blob:' + b.size + ' bytes>';
      if (b instanceof ArrayBuffer) return '<arraybuffer:' + b.byteLength + ' bytes>';
      if (b && b.buffer instanceof ArrayBuffer) return '<typed-array:' + b.byteLength + ' bytes>';
      return String(b).slice(0, 200000);
    } catch (e) { return '<bodyToStr-err:' + e + '>'; }
  }

  let req_seq = 0;

  // ── localStorage hooks ───────────────────────────────────────────────────
  try {
    const _setItem = Storage.prototype.setItem;
    const _removeItem = Storage.prototype.removeItem;
    const _clear = Storage.prototype.clear;
    Storage.prototype.setItem = function (k, v) {
      try {
        POST('storage_set', {
          area: this === localStorage ? 'local' : 'session',
          key: k,
          value: String(v == null ? '' : v).slice(0, 16000),
          len: String(v == null ? '' : v).length,
        });
      } catch (e) {}
      return _setItem.apply(this, arguments);
    };
    Storage.prototype.removeItem = function (k) {
      try {
        POST('storage_remove', {
          area: this === localStorage ? 'local' : 'session',
          key: k,
        });
      } catch (e) {}
      return _removeItem.apply(this, arguments);
    };
    Storage.prototype.clear = function () {
      try {
        POST('storage_clear', { area: this === localStorage ? 'local' : 'session' });
      } catch (e) {}
      return _clear.apply(this, arguments);
    };
  } catch (e) { POST('hook_err', { what: 'storage', err: String(e) }); }

  // ── fetch hook ───────────────────────────────────────────────────────────
  try {
    const _fetch = window.fetch.bind(window);
    window.fetch = async function (input, init) {
      const url = typeof input === 'string' ? input : (input && input.url) || '<unknown>';
      const interesting = matchesVendor(url);
      const seq = ++req_seq;
      if (interesting) {
        let reqHeaders = {};
        let reqBody = null;
        try {
          if (init) {
            reqHeaders = headersToObj(init.headers);
            reqBody = bodyToStr(init.body);
          } else if (input && typeof input !== 'string') {
            reqHeaders = headersToObj(input.headers);
          }
        } catch (e) {}
        POST('fetch_req', {
          seq: seq, url: url,
          method: (init && init.method) || (input && input.method) || 'GET',
          headers: reqHeaders, body: reqBody,
        });
      }
      let resp;
      try {
        resp = await _fetch(input, init);
      } catch (e) {
        if (interesting) POST('fetch_err', { seq: seq, url: url, err: String(e) });
        throw e;
      }
      if (interesting) {
        try {
          const clone = resp.clone();
          const respHeaders = {};
          for (const [k, v] of clone.headers) respHeaders[k] = v;
          let respBody = '';
          try { respBody = await clone.text(); } catch (e) { respBody = '<text-err:' + e + '>'; }
          POST('fetch_resp', {
            seq: seq, url: url,
            status: resp.status,
            headers: respHeaders,
            body: (respBody || '').slice(0, 200000),
          });
        } catch (e) {
          POST('fetch_resp_err', { seq: seq, url: url, err: String(e) });
        }
      }
      return resp;
    };
  } catch (e) { POST('hook_err', { what: 'fetch', err: String(e) }); }

  // ── XHR hook ─────────────────────────────────────────────────────────────
  try {
    const xhrOpen = XMLHttpRequest.prototype.open;
    const xhrSend = XMLHttpRequest.prototype.send;
    const xhrSetHeader = XMLHttpRequest.prototype.setRequestHeader;

    XMLHttpRequest.prototype.open = function (method, url) {
      this.__wm_method = method;
      this.__wm_url = url;
      this.__wm_headers = {};
      return xhrOpen.apply(this, arguments);
    };

    XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
      try {
        if (!this.__wm_headers) this.__wm_headers = {};
        this.__wm_headers[k] = String(v);
      } catch (e) {}
      return xhrSetHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function (body) {
      const url = this.__wm_url || '<unknown>';
      if (matchesVendor(url)) {
        const seq = ++req_seq;
        POST('xhr_req', {
          seq: seq, url: url,
          method: this.__wm_method || 'GET',
          headers: this.__wm_headers || {},
          body: bodyToStr(body),
        });
        const _self = this;
        this.addEventListener('loadend', function () {
          try {
            const raw = _self.getAllResponseHeaders() || '';
            const respHeaders = {};
            raw.split(/\r?\n/).forEach((line) => {
              const i = line.indexOf(':');
              if (i > 0) respHeaders[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
            });
            let respBody = '';
            try { respBody = _self.responseText || ''; } catch (e) { respBody = '<binary or cross-origin>'; }
            POST('xhr_resp', {
              seq: seq, url: url,
              status: _self.status,
              headers: respHeaders,
              body: respBody.slice(0, 200000),
            });
          } catch (e) {
            POST('xhr_resp_err', { seq: seq, url: url, err: String(e) });
          }
        });
      }
      return xhrSend.apply(this, arguments);
    };
  } catch (e) { POST('hook_err', { what: 'xhr', err: String(e) }); }

  // ── sendBeacon hook (PX uses it sometimes) ───────────────────────────────
  try {
    const _beacon = navigator.sendBeacon && navigator.sendBeacon.bind(navigator);
    if (_beacon) {
      navigator.sendBeacon = function (url, data) {
        if (matchesVendor(url)) {
          POST('beacon', {
            seq: ++req_seq, url: url, body: bodyToStr(data),
          });
        }
        return _beacon(url, data);
      };
    }
  } catch (e) { POST('hook_err', { what: 'beacon', err: String(e) }); }

  // ── Periodic snapshot of window state ────────────────────────────────────
  function snapshot() {
    const out = { t: Date.now(), url: location.href };

    try {
      const ls = {};
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k != null) {
          try { ls[k] = String(localStorage.getItem(k) || '').slice(0, 32000); }
          catch (e) { ls[k] = '<read-err:' + e + '>'; }
        }
      }
      out.localStorage = ls;
    } catch (e) { out.localStorage_err = String(e); }

    try {
      const ss = {};
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k != null) {
          try { ss[k] = String(sessionStorage.getItem(k) || '').slice(0, 32000); }
          catch (e) { ss[k] = '<read-err:' + e + '>'; }
        }
      }
      out.sessionStorage = ss;
    } catch (e) { out.sessionStorage_err = String(e); }

    try { out.document_cookie = document.cookie; } catch (e) { out.cookies_err = String(e); }

    try {
      const globals = {};
      for (const k of Object.getOwnPropertyNames(window)) {
        if (!/^_?(px|PX|tmx|TMX|inkiru|akam|io_|if_|_io|bm_|ak_)/i.test(k)) continue;
        try {
          const v = window[k];
          if (v == null) globals[k] = String(v);
          else if (typeof v === 'function') globals[k] = '<function>';
          else if (typeof v === 'object') {
            try { globals[k] = JSON.stringify(v).slice(0, 8000); }
            catch (e) { globals[k] = '<object:' + Object.prototype.toString.call(v) + '>'; }
          } else globals[k] = String(v);
        } catch (e) { globals[k] = '<read-err:' + e + '>'; }
      }
      out.window_globals = globals;
    } catch (e) { out.globals_err = String(e); }

    POST('snapshot', out);
  }

  // First snapshot ASAP, then every second.
  setTimeout(snapshot, 50);
  setInterval(snapshot, 1000);

  POST('init', { ua: navigator.userAgent, vendor: matchesVendor.toString().slice(0, 200) });
})();
