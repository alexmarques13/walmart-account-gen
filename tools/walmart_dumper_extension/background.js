// MV3 service worker. Accumulates events from:
//   - content_main.js (forwarded via content_bridge.js)
//   - chrome.webRequest (network observation, no body access in MV3)
//   - chrome.cookies (snapshots all cookies including HttpOnly)
//
// Persists to chrome.storage.local on a debounce so the popup can read
// even after the SW restarts.

const VENDOR_URL_GLOBS = [
  '*://*.px-cloud.net/*',
  '*://*.px-cdn.net/*',
  '*://*.perimeterx.net/*',
  '*://*.online-metrix.net/*',
  '*://drfdisvc.walmart.com/*',
  '*://identity.walmart.com/*',
  '*://*.walmart.com/akam/*',
  '*://*.walmart.com/_bm/*',
  '*://*.walmart.com/sensor_data*',
];

const COOKIE_DOMAINS = [
  '.walmart.com',
  'identity.walmart.com',
  '.identity.walmart.com',
];

const MAX_BUFFER = 100000;
let buffer = [];
let persistTimer = null;

// On install / startup, rehydrate from storage so a SW restart doesn't lose data.
chrome.runtime.onInstalled.addListener(rehydrate);
chrome.runtime.onStartup.addListener(rehydrate);
rehydrate();

function rehydrate() {
  try {
    chrome.storage.local.get(['events'], (got) => {
      if (got && Array.isArray(got.events)) {
        buffer = got.events.slice(-MAX_BUFFER);
      }
    });
  } catch (e) {}
}

function push(evt) {
  buffer.push(evt);
  if (buffer.length > MAX_BUFFER) buffer = buffer.slice(-MAX_BUFFER);
  schedulePersist();
}

function schedulePersist() {
  if (persistTimer) return;
  persistTimer = setTimeout(() => {
    persistTimer = null;
    try { chrome.storage.local.set({ events: buffer }); } catch (e) {}
  }, 500);
}

// ── Receive events from content scripts + popup commands ─────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;
  if (msg.__wmdump === true) {
    push({
      ...msg,
      sender: sender && sender.url,
      tab_id: sender && sender.tab && sender.tab.id,
      received_at: Date.now(),
    });
    return false;
  }
  if (msg.action === 'getStats') {
    sendResponse({ count: buffer.length });
    return false;
  }
  if (msg.action === 'getBuffer') {
    sendResponse({ buffer });
    return false;
  }
  if (msg.action === 'clearBuffer') {
    buffer = [];
    chrome.storage.local.set({ events: [] }, () => sendResponse({ ok: true }));
    return true;
  }
});

// ── webRequest: network observation ──────────────────────────────────────────
const requests = new Map();

function headerListToObj(headers) {
  if (!headers) return {};
  const o = {};
  for (const h of headers) o[h.name.toLowerCase()] = h.value;
  return o;
}

try {
  chrome.webRequest.onBeforeRequest.addListener(
    (d) => {
      const r = {
        id: d.requestId,
        url: d.url,
        method: d.method,
        type: d.type,
        initiator: d.initiator,
        frame_url: d.documentUrl,
        started_at: Date.now(),
      };
      if (d.requestBody) {
        try {
          if (d.requestBody.raw) {
            r.request_body_raw_size = d.requestBody.raw.reduce(
              (s, r) => s + (r.bytes ? r.bytes.byteLength : 0), 0
            );
          }
          if (d.requestBody.formData) r.request_body_form = d.requestBody.formData;
        } catch (e) {}
      }
      requests.set(d.requestId, r);
    },
    { urls: VENDOR_URL_GLOBS },
    ['requestBody']
  );

  chrome.webRequest.onSendHeaders.addListener(
    (d) => {
      const r = requests.get(d.requestId);
      if (r) r.request_headers = headerListToObj(d.requestHeaders);
    },
    { urls: VENDOR_URL_GLOBS },
    ['requestHeaders', 'extraHeaders']
  );

  chrome.webRequest.onResponseStarted.addListener(
    (d) => {
      const r = requests.get(d.requestId);
      if (r) {
        r.status = d.statusCode;
        r.from_cache = d.fromCache;
        r.ip = d.ip;
        r.response_headers = headerListToObj(d.responseHeaders);
      }
    },
    { urls: VENDOR_URL_GLOBS },
    ['responseHeaders', 'extraHeaders']
  );

  chrome.webRequest.onCompleted.addListener(
    (d) => {
      const r = requests.get(d.requestId);
      if (r) {
        r.completed_at = Date.now();
        push({ __wmdump: true, kind: 'webrequest', data: r });
        requests.delete(d.requestId);
      }
    },
    { urls: VENDOR_URL_GLOBS }
  );

  chrome.webRequest.onErrorOccurred.addListener(
    (d) => {
      const r = requests.get(d.requestId);
      if (r) {
        r.error = d.error;
        push({ __wmdump: true, kind: 'webrequest_err', data: r });
        requests.delete(d.requestId);
      }
    },
    { urls: VENDOR_URL_GLOBS }
  );
} catch (e) {
  // webRequest may not be available; degrade gracefully.
}

// ── Cookie snapshots (catches HttpOnly cookies JS can't see) ─────────────────
async function snapshotCookies() {
  const all = [];
  for (const domain of COOKIE_DOMAINS) {
    try {
      const cookies = await chrome.cookies.getAll({ domain });
      for (const c of cookies) {
        all.push({
          name: c.name,
          value: c.value,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite,
          expirationDate: c.expirationDate,
          hostOnly: c.hostOnly,
          session: c.session,
        });
      }
    } catch (e) {}
  }
  push({ __wmdump: true, kind: 'cookies_snapshot', t: Date.now(), data: all });
}

// Snapshot every 3s
setInterval(snapshotCookies, 3000);
// And once on SW start
snapshotCookies();

// ── userScripts: navigator.getBattery shim that bypasses page CSP ───────
// content_scripts with world:"MAIN" are subject to walmart.com's strict-dynamic
// CSP (which it sends via <meta http-equiv="Content-Security-Policy"> — DNR
// can't strip meta CSP, only header CSP). The chrome.userScripts API has the
// privilege to inject MAIN-world scripts that bypass page CSP entirely.
// Requires "userScripts" permission + Developer Mode enabled in chrome://extensions/.
// Unpacked-extension loads implicitly enable developer mode, so this works
// in the bot context.
const BATTERY_SHIM_USER_SCRIPT = `
(function(){
  try {
    if (window.__pxBatteryShimInstalled) return;
    window.__pxBatteryShimInstalled = true;
    const lvl = 0.28 + Math.random() * 0.65;
    const charging = Math.random() < 0.55;
    const cTime = charging ? Math.floor(900 + Math.random() * 2700) : Infinity;
    const dTime = charging ? Infinity : Math.floor(3000 + Math.random() * 8000);
    const battery = {
      charging: charging,
      chargingTime: cTime,
      dischargingTime: dTime,
      level: Math.round(lvl * 100) / 100,
      onchargingchange: null,
      onchargingtimechange: null,
      ondischargingtimechange: null,
      onlevelchange: null,
      addEventListener: function addEventListener() {},
      removeEventListener: function removeEventListener() {},
      dispatchEvent: function dispatchEvent() { return true; },
    };
    function getBattery() { return Promise.resolve(battery); }
    Object.defineProperty(getBattery, 'name', { value: 'getBattery', configurable: true });
    const nativeToString = 'function getBattery() { [native code] }';
    Object.defineProperty(getBattery, 'toString', {
      value: function() { return nativeToString; },
      writable: true, configurable: true,
    });
    try {
      const realFTS = Function.prototype.toString;
      Function.prototype.toString = new Proxy(realFTS, {
        apply(target, thisArg, args) {
          if (thisArg === getBattery) return nativeToString;
          return Reflect.apply(target, thisArg, args);
        },
      });
    } catch (e) {}
    try {
      Object.defineProperty(Navigator.prototype, 'getBattery', {
        value: getBattery, writable: true, enumerable: true, configurable: true,
      });
    } catch (e) {}
    try {
      Object.defineProperty(navigator, 'getBattery', {
        value: getBattery, writable: true, enumerable: true, configurable: true,
      });
    } catch (e) {}
  } catch (e) { /* never break */ }
})();
`;

async function registerBatteryUserScript() {
  try {
    if (!chrome.userScripts) {
      console.error('[WMDUMP] chrome.userScripts unavailable — Developer Mode not enabled?');
      return;
    }
    // Unregister any previous version (re-register on SW restart)
    try {
      await chrome.userScripts.unregister({ ids: ['battery-shim'] });
    } catch (e) {}
    await chrome.userScripts.register([{
      id: 'battery-shim',
      matches: ['*://*.walmart.com/*'],
      js: [{ code: BATTERY_SHIM_USER_SCRIPT }],
      runAt: 'document_start',
      world: 'MAIN',
      allFrames: true,
    }]);
    console.log('[WMDUMP] battery-shim user script registered (MAIN world, document_start, all frames)');
  } catch (e) {
    console.error('[WMDUMP] failed to register battery-shim user script:', e && e.message);
  }
}
registerBatteryUserScript();

// ── chrome.debugger injection — bypasses page CSP AND patchright wrapping ─
// Belt-and-suspenders alongside content_scripts + userScripts. The
// chrome.debugger API gives us CDP access from the SW; we use it to call
// `Page.addScriptToEvaluateOnNewDocument` on every new walmart tab.
// That CDP method registers the script with Chrome at a level below CSP
// enforcement — it runs on every new document of the tab regardless of
// meta CSP, and regardless of whether patchright is wrapping the browser.
// Trade-off: a "DevTools is currently attached" banner appears in the
// tab. In bot context (headed, automated) this is acceptable.
const DEBUGGER_PROTOCOL_VERSION = '1.3';
const _debugAttached = new Set(); // tabIds we've attached to

async function attachDebuggerAndInject(tabId) {
  if (_debugAttached.has(tabId)) return;
  try {
    await chrome.debugger.attach({ tabId }, DEBUGGER_PROTOCOL_VERSION);
    _debugAttached.add(tabId);
    await chrome.debugger.sendCommand({ tabId }, 'Page.enable');
    await chrome.debugger.sendCommand({ tabId }, 'Page.addScriptToEvaluateOnNewDocument', {
      source: BATTERY_SHIM_USER_SCRIPT,
    });
    console.log('[WMDUMP] debugger battery shim registered for tab', tabId);
  } catch (e) {
    // Common error: "Another debugger is already attached" — happens when
    // the tab is automated by patchright (which uses CDP). We can't
    // attach a second debugger, so this path is gated to only the cases
    // where patchright doesn't hold the CDP connection (manual tabs).
    // For patchright-driven sessions, the userScripts + content_script
    // paths are the relevant ones.
    if (String(e && e.message || e).includes('already attached')) {
      // expected for patchright-driven tabs — content_script path handles it
    } else {
      console.error('[WMDUMP] debugger.attach failed for tab', tabId, e && e.message);
    }
  }
}

if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status !== 'loading') return;
    if (!tab.url || !/^https?:\/\/[^/]*walmart\.com/.test(tab.url)) return;
    attachDebuggerAndInject(tabId);
  });
  chrome.tabs.onRemoved.addListener((tabId) => {
    _debugAttached.delete(tabId);
  });
}
