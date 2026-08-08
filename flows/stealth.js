// Walmart Chrome stealth init script. Loaded by run_browser_signup via
// context.add_init_script(). Runs in MAIN WORLD before any page script.
//
// Strategy: install Function.prototype.toString proxy first so our patched
// functions/getters print "[native code]" when PX inspects them (PX line 9551
// of init.js explicitly watches Function.prototype.toString for tampering).
// Then perform property/method overrides and register their native-code
// disguises in a shared WeakMap.
(() => {
  'use strict';

  // ---- Function.prototype.toString proxy ----
  const nativeFunctionStrings = new WeakMap();
  const originalToString = Function.prototype.toString;
  const toStringProxy = new Proxy(originalToString, {
    apply(target, thisArg, args) {
      if (nativeFunctionStrings.has(thisArg)) {
        return nativeFunctionStrings.get(thisArg);
      }
      return Reflect.apply(target, thisArg, args);
    },
  });
  Function.prototype.toString = toStringProxy;
  // The proxy itself must look native too.
  nativeFunctionStrings.set(toStringProxy, 'function toString() { [native code] }');

  // Helper: define a getter on `obj` for property `name` returning `value`.
  // Registers the getter function so toString reports [native code].
  function defineNativeGetter(obj, name, value) {
    const getter = function () { return value; };
    nativeFunctionStrings.set(getter, `function get ${name}() { [native code] }`);
    try {
      Object.defineProperty(obj, name, {
        get: getter,
        configurable: true,
        enumerable: true,
      });
    } catch (e) {
      // Some properties refuse redefinition; swallow and continue.
    }
  }

  // Helper: define a getter on BOTH the prototype and the instance.
  // Many DOM properties are set per-instance by Chromium's C++ at navigator
  // creation, so a prototype-only override gets shadowed and never read.
  function defineNativeGetterOnPair(proto, instance, name, value) {
    defineNativeGetter(proto, name, value);
    defineNativeGetter(instance, name, value);
  }

  // Helper: define a method on `proto` that survives even if the property is
  // initially non-writable / non-configurable. Object.defineProperty wins
  // where direct assignment silently fails.
  function defineNativeMethod(proto, name, fn) {
    nativeFunctionStrings.set(fn, `function ${name}() { [native code] }`);
    try {
      Object.defineProperty(proto, name, {
        value: fn,
        configurable: true,
        enumerable: false,
        writable: true,
      });
    } catch (e) {
      // Last resort
      try { proto[name] = fn; } catch (_) {}
    }
  }

  // ---- navigator.webdriver ----
  // The most common bot signal. Vanilla playwright leaves this as `true`;
  // real browsers report `false`.
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'webdriver', false);

  // ---- navigator.platform ----
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'platform', 'Linux aarch64');

  // ---- navigator.plugins ----
  // Real Android Chrome has navigator.plugins.length === 0. We return a plain
  // empty Array (with PluginArray fingerprint via Object.setPrototypeOf) so
  // consumers that iterate via Array.from / for-of / spread don't throw on a
  // missing internal slot.
  const emptyPluginArray = [];
  emptyPluginArray.item = function (i) { return null; };
  emptyPluginArray.namedItem = function (n) { return null; };
  emptyPluginArray.refresh = function () {};
  nativeFunctionStrings.set(emptyPluginArray.item, 'function item() { [native code] }');
  nativeFunctionStrings.set(emptyPluginArray.namedItem, 'function namedItem() { [native code] }');
  nativeFunctionStrings.set(emptyPluginArray.refresh, 'function refresh() { [native code] }');
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'plugins', emptyPluginArray);

  // ---- navigator.mimeTypes ----
  const emptyMimeTypeArray = [];
  emptyMimeTypeArray.item = function (i) { return null; };
  emptyMimeTypeArray.namedItem = function (n) { return null; };
  nativeFunctionStrings.set(emptyMimeTypeArray.item, 'function item() { [native code] }');
  nativeFunctionStrings.set(emptyMimeTypeArray.namedItem, 'function namedItem() { [native code] }');
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'mimeTypes', emptyMimeTypeArray);

  // ---- navigator.pdfViewerEnabled ----
  // Mobile Chrome has no PDF viewer.
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'pdfViewerEnabled', false);

  // ---- screen.colorDepth + screen.pixelDepth ----
  defineNativeGetterOnPair(Screen.prototype, screen, 'colorDepth', 24);
  defineNativeGetterOnPair(Screen.prototype, screen, 'pixelDepth', 24);

  // ---- navigator.deviceMemory ----
  // Mobile Pixel 7 / Galaxy A53 class typically reports 8 GB.
  defineNativeGetterOnPair(Navigator.prototype, navigator, 'deviceMemory', 8);

  // ---- WebGL UNMASKED_VENDOR / UNMASKED_RENDERER + supported extensions ----
  // qemu Android-emulator-shaped values from notes/snr/sample-obs-plaintext.json.
  const QEMU_WEBGL_VENDOR = 'Google (NVIDIA Corporation)';
  const QEMU_WEBGL_RENDERER = 'Android Emulator OpenGL ES Translator (NVIDIA GeForce GTX 1660 Ti with Max-Q Design/PCIe/SSE2)';
  const QEMU_WEBGL_EXTENSIONS = [
    'ANGLE_instanced_arrays',
    'EXT_blend_minmax',
    'EXT_color_buffer_half_float',
    'OES_element_index_uint',
    'OES_fbo_render_mipmap',
    'OES_standard_derivatives',
    'OES_texture_float',
    'OES_texture_float_linear',
    'OES_texture_half_float',
    'OES_texture_half_float_linear',
    'OES_vertex_array_object',
    'WEBGL_color_buffer_float',
    'WEBGL_compressed_texture_astc',
    'WEBGL_compressed_texture_etc',
    'WEBGL_compressed_texture_etc1',
    'WEBGL_debug_renderer_info',
    'WEBGL_debug_shaders',
    'WEBGL_depth_texture',
    'WEBGL_lose_context',
    'WEBGL_multi_draw',
  ];

  function patchWebGL(ctx) {
    if (!ctx) return;
    const proto = ctx.prototype;
    const origGetParameter = proto.getParameter;
    const patchedGetParameter = function (param) {
      // 0x9245 (37445) = UNMASKED_VENDOR_WEBGL via WEBGL_debug_renderer_info
      // 0x9246 (37446) = UNMASKED_RENDERER_WEBGL via WEBGL_debug_renderer_info
      if (param === 0x9245) return QEMU_WEBGL_VENDOR;
      if (param === 0x9246) return QEMU_WEBGL_RENDERER;
      return Reflect.apply(origGetParameter, this, arguments);
    };
    defineNativeMethod(proto, 'getParameter', patchedGetParameter);

    const patchedGetExt = function () {
      return QEMU_WEBGL_EXTENSIONS.slice();
    };
    defineNativeMethod(proto, 'getSupportedExtensions', patchedGetExt);
  }

  patchWebGL(window.WebGLRenderingContext);
  patchWebGL(window.WebGL2RenderingContext);

  // ---- window.openDatabase fake (Chrome 109 still had WebSQL; Chrome 147 dropped it) ----
  const fakeOpenDatabase = function () {
    // snr just checks truthy presence; never actually calls. But if PX did
    // call it, returning null avoids leaking that we're not really doing
    // anything.
    return null;
  };
  nativeFunctionStrings.set(fakeOpenDatabase, 'function openDatabase() { [native code] }');
  Object.defineProperty(window, 'openDatabase', {
    value: fakeOpenDatabase,
    configurable: true,
    enumerable: false,
    writable: true,
  });

  // ---- requestAnimationFrame throttle (mobile 60Hz) ----
  // The browser's rAF fires at the host monitor's refresh rate (e.g., 144Hz
  // on a gaming monitor). TMX's `rev` field samples those intervals; a real
  // Android phone reports ~16.67ms (60Hz). Pace callbacks via setTimeout so
  // the inter-frame interval matches mobile.
  const TARGET_FRAME_MS = 1000 / 60;  // ~16.67
  const origRequestAnimationFrame = window.requestAnimationFrame.bind(window);
  let rafLastFire = 0;
  let rafCounter = 0;
  const rafCallbacks = new Map();
  const patchedRequestAnimationFrame = function (callback) {
    const id = ++rafCounter;
    const now = performance.now();
    const dueAt = Math.max(rafLastFire + TARGET_FRAME_MS, now);
    rafLastFire = dueAt;
    const delay = dueAt - now;
    const timeoutId = setTimeout(() => {
      rafCallbacks.delete(id);
      try { callback(performance.now()); } catch (e) {}
    }, delay);
    rafCallbacks.set(id, timeoutId);
    return id;
  };
  const origCancelAnimationFrame = window.cancelAnimationFrame.bind(window);
  const patchedCancelAnimationFrame = function (id) {
    const timeoutId = rafCallbacks.get(id);
    if (timeoutId !== undefined) {
      clearTimeout(timeoutId);
      rafCallbacks.delete(id);
    }
  };
  defineNativeMethod(window, 'requestAnimationFrame', patchedRequestAnimationFrame);
  defineNativeMethod(window, 'cancelAnimationFrame', patchedCancelAnimationFrame);

  // ---- navigator.userAgentData (UA-CH) ----
  // CDP `Emulation.setUserAgentOverride` with `userAgentMetadata` SHOULD
  // propagate to navigator.userAgentData in all contexts, but in practice
  // snr POSTs leak the real installed Chrome (e.g. Chrome 147 / "Not.A/Brand"
  // GREASE label) instead of our spoof (Chrome 109 / "Not_A Brand"). Two
  // sec-ch-ua values in one session is a clean bot signal, so we hard-replace
  // navigator.userAgentData with a fake matching the spoofed UA.
  //
  // Brand label history: "Not_A Brand" (underscore + space) is Chrome 99-119
  // GREASE; "Not.A/Brand" (dot + slash) is Chrome 120+; "Not;A=Brand" is
  // Chrome 128+. Leaking the wrong label betrays the installed Chrome major.
  //
  // Values are pinned to Chrome 109 / sdk_gphone64_x86_64 / Android 13 to
  // match _build_user_agent_metadata in walmart_browser.py. UA rotation
  // would template these.
  const UA_CH_BRANDS = [
    { brand: 'Not_A Brand',    version: '99'  },
    { brand: 'Google Chrome',  version: '109' },
    { brand: 'Chromium',       version: '109' },
  ];
  const UA_CH_FULL_VERSION_LIST = [
    { brand: 'Not_A Brand',    version: '99.0.0.0'      },
    { brand: 'Google Chrome',  version: '109.0.5414.123' },
    { brand: 'Chromium',       version: '109.0.5414.123' },
  ];
  const UA_CH_HIGH_ENTROPY = {
    architecture:    '',
    bitness:         '',
    brands:          UA_CH_BRANDS,
    fullVersionList: UA_CH_FULL_VERSION_LIST,
    mobile:          true,
    model:           'sdk_gphone64_x86_64',
    platform:        'Android',
    platformVersion: '13',
    uaFullVersion:   '109.0.5414.123',
    wow64:           false,
    formFactors:     ['Mobile'],  // Chrome 117+ added this hint
  };

  if (typeof navigator.userAgentData !== 'undefined') {
    const realProto = Object.getPrototypeOf(navigator.userAgentData);

    const fakeGetHighEntropyValues = function (hints) {
      // Real API resolves async on the next microtask; returning a Promise
      // does the same. The low-entropy fields are always included; only
      // requested hints are added on top.
      const out = {
        brands:   UA_CH_BRANDS.slice(),
        mobile:   true,
        platform: 'Android',
      };
      if (Array.isArray(hints)) {
        for (const h of hints) {
          if (h in UA_CH_HIGH_ENTROPY) out[h] = UA_CH_HIGH_ENTROPY[h];
        }
      }
      return Promise.resolve(out);
    };
    const fakeToJSON = function () {
      return {
        brands:   UA_CH_BRANDS.slice(),
        mobile:   true,
        platform: 'Android',
      };
    };
    nativeFunctionStrings.set(fakeGetHighEntropyValues, 'function getHighEntropyValues() { [native code] }');
    nativeFunctionStrings.set(fakeToJSON, 'function toJSON() { [native code] }');

    const fakeUAData = Object.create(realProto);
    const brandsGetter   = function () { return UA_CH_BRANDS.slice(); };
    const mobileGetter   = function () { return true; };
    const platformGetter = function () { return 'Android'; };
    nativeFunctionStrings.set(brandsGetter,   'function get brands() { [native code] }');
    nativeFunctionStrings.set(mobileGetter,   'function get mobile() { [native code] }');
    nativeFunctionStrings.set(platformGetter, 'function get platform() { [native code] }');

    Object.defineProperties(fakeUAData, {
      brands:                { get: brandsGetter,   configurable: true, enumerable: true },
      mobile:                { get: mobileGetter,   configurable: true, enumerable: true },
      platform:              { get: platformGetter, configurable: true, enumerable: true },
      getHighEntropyValues:  { value: fakeGetHighEntropyValues, configurable: true, enumerable: false, writable: true },
      toJSON:                { value: fakeToJSON,                configurable: true, enumerable: false, writable: true },
    });

    defineNativeGetterOnPair(Navigator.prototype, navigator, 'userAgentData', fakeUAData);
  }

  // ---- WebRTC disable (defense-in-depth alongside --disable-features=WebRtc) ----
  // ICE candidate discovery via RTCPeerConnection leaks the host's external IP
  // even when HTTP traffic routes through a proxy. TMX's `wei` field captures
  // the discovered IP. Null out the constructors so any code path that
  // attempts WebRTC simply gets undefined.
  try {
    Object.defineProperty(window, 'RTCPeerConnection', {
      value: undefined,
      configurable: true,
      enumerable: false,
      writable: true,
    });
    Object.defineProperty(window, 'webkitRTCPeerConnection', {
      value: undefined,
      configurable: true,
      enumerable: false,
      writable: true,
    });
    Object.defineProperty(window, 'mozRTCPeerConnection', {
      value: undefined,
      configurable: true,
      enumerable: false,
      writable: true,
    });
  } catch (e) {
    // Swallow if any of these are non-configurable on this build
  }
})();
