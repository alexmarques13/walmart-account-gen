#!/usr/bin/env node
// jsdom-as-PX-engine runner. Subprocessed from Python.
//
// Env in:
//   PX_APP_ID         e.g. "PXu6b0qd2S"
//   PX_ROOT_URL       e.g. "https://drfdisvc.walmart.com"  (optional)
//   PX_USER_AGENT     full UA string
//   PX_PAGE_URL       page the bundle "thinks" it's loaded from
//   PX_REFERRER       referrer
//   PX_INIT_JS_PATH   absolute path to init.js bundle
//
// Stdout: JSON object with captured network activity. NOT human-readable
// noise — Python parses this directly.
const fs = require('fs');
const { JSDOM } = require('jsdom');

const APP_ID    = process.env.PX_APP_ID || 'PXu6b0qd2S';
const ROOT_URL  = process.env.PX_ROOT_URL || '';
const UA        = process.env.PX_USER_AGENT || 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Mobile Safari/537.36';
const PAGE_URL  = process.env.PX_PAGE_URL || 'https://identity.walmart.com/account/login';
const REFERRER  = process.env.PX_REFERRER || 'https://advertising.walmart.com/';
const INIT_PATH = process.env.PX_INIT_JS_PATH;
if (!INIT_PATH) { process.stderr.write('PX_INIT_JS_PATH env required\n'); process.exit(2); }

const PX_INIT = fs.readFileSync(INIT_PATH, 'utf8');

let HTML = '<!DOCTYPE html><html><head>' +
  '<script>window._pxAppId=' + JSON.stringify(APP_ID) + ';';
if (ROOT_URL) HTML += 'window._pxRootUrl=' + JSON.stringify(ROOT_URL) + ';';
HTML += '</script></head><body></body></html>';

const dom = new JSDOM(HTML, {
  url: PAGE_URL, referrer: REFERRER, contentType: 'text/html',
  runScripts: 'dangerously', pretendToBeVisual: true,
});
const { window } = dom;

const captured = { xhr: [], fetch: [], beacon: [], script_src: [], img_src: [], iframe_src: [] };

class HookedXHR {
  constructor() { this._headers = {}; this.readyState = 0; this.status = 0; }
  open(method, url) { this._method = method; this._url = url; captured.xhr.push({stage:'open',method,url}); }
  setRequestHeader(n, v) { this._headers[n] = v; }
  send(body) {
    captured.xhr.push({stage:'send', method: this._method, url: this._url, headers: this._headers, body: body == null ? null : String(body).slice(0, 2000)});
    setTimeout(() => { this.readyState = 4; this.status = 200; if (this.onreadystatechange) try { this.onreadystatechange(); } catch (e) {} if (this.onload) try { this.onload(); } catch (e) {} }, 0);
  }
  getResponseHeader() { return null; }
  getAllResponseHeaders() { return ''; }
  abort() {} setDisableHeaderCheck() {}
}
HookedXHR.prototype.toString = function() { return 'function XMLHttpRequest() { [native code] }'; };
window.XMLHttpRequest = HookedXHR;

window.fetch = function(url, opts) { const u = typeof url === 'string' ? url : url.url; captured.fetch.push({url: u, method: (opts && opts.method) || 'GET'}); return Promise.resolve(new window.Response('', {status: 200})); };
window.navigator.sendBeacon = function(url, data) { captured.beacon.push({url, dataPreview: data ? String(data).slice(0, 2000) : null}); return true; };

const origCreate = window.document.createElement.bind(window.document);
window.document.createElement = function(tag) {
  const el = origCreate(tag);
  const t = String(tag).toLowerCase();
  if (t === 'script' || t === 'img' || t === 'iframe') {
    let _src = '';
    Object.defineProperty(el, 'src', {
      get: () => _src,
      set: (v) => { _src = v; const k = t + '_src'; captured[k].push(v); },
      configurable: true,
    });
  }
  return el;
};

Object.defineProperty(window.navigator, 'userAgent', { value: UA, configurable: true });
window.navigator.platform = 'Linux armv7l';
window.navigator.languages = ['en-US', 'en'];
window.navigator.hardwareConcurrency = 8;
window.navigator.deviceMemory = 4;
window.navigator.maxTouchPoints = 5;
window.navigator.cookieEnabled = true;
window.navigator.vendor = 'Google Inc.';
window.navigator.permissions = { query: async () => ({state: 'prompt'}) };

// Derive Chrome version from UA for client hints
const chromeMatch = UA.match(/Chrome\/(\d+)/);
const chromeVer = chromeMatch ? chromeMatch[1] : '109';
const chromeFull = chromeMatch ? chromeMatch[1] + '.0.5414.123' : '109.0.5414.123';
window.navigator.userAgentData = {
  brands: [
    {brand: chromeVer === '109' ? 'Not_A Brand' : 'Google Chrome', version: chromeVer === '109' ? '99' : chromeVer},
    {brand: chromeVer === '109' ? 'Google Chrome' : 'Not.A/Brand', version: chromeVer === '109' ? chromeVer : '8'},
    {brand: 'Chromium', version: chromeVer},
  ],
  mobile: UA.indexOf('Mobile') !== -1,
  platform: UA.indexOf('Android') !== -1 ? 'Android' : 'Linux',
  getHighEntropyValues: async () => ({
    architecture: 'arm', bitness: '64', model: 'Pixel 7', platformVersion: '13.0.0',
    fullVersionList: [
      {brand: 'Not_A Brand', version: '99.0.0.0'},
      {brand: 'Google Chrome', version: chromeFull},
      {brand: 'Chromium', version: chromeFull},
    ],
  }),
};
window.navigator.storage = { estimate: async () => ({usage: 0, quota: 1e9}) };
window.crypto = window.crypto || {};
if (!window.crypto.getRandomValues) window.crypto.getRandomValues = (a) => { for (let i=0; i<a.length; i++) a[i] = Math.floor(Math.random()*256); return a; };

const origGetContext = window.HTMLCanvasElement.prototype.getContext;
window.HTMLCanvasElement.prototype.getContext = function(type) {
  if (type === 'webgl' || type === 'webgl2' || type === 'experimental-webgl') {
    return {
      VENDOR: 0x1F00, RENDERER: 0x1F01, ARRAY_BUFFER: 0x8892, STATIC_DRAW: 0x88E4,
      FRAGMENT_SHADER: 0x8B30, VERTEX_SHADER: 0x8B31, MAX_VERTEX_ATTRIBS: 0x8869,
      getParameter: (p) => p === 0x1F00 ? 'Google Inc. (Qualcomm)' : p === 0x1F01 ? 'ANGLE (Qualcomm, Adreno (TM) 730)' : 16,
      getSupportedExtensions: () => ['WEBGL_debug_renderer_info'],
      getExtension: () => ({UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246}),
      createBuffer: () => ({}), bindBuffer: () => {}, bufferData: () => {},
      createProgram: () => ({}), createShader: () => ({}), shaderSource: () => {},
      compileShader: () => {}, attachShader: () => {}, linkProgram: () => {}, useProgram: () => {},
      getAttribLocation: () => 0, getUniformLocation: () => null,
      vertexAttribPointer: () => {}, enableVertexAttribArray: () => {}, drawArrays: () => {},
      readPixels: () => {},
    };
  }
  return origGetContext.call(this, type);
};
window.performance.getEntriesByType = () => [];
window.performance.getEntries = () => [];

try {
  const scriptEl = window.document.createElement('script');
  scriptEl.textContent = PX_INIT;
  window.document.body.appendChild(scriptEl);
} catch (e) {
  process.stderr.write('init.js threw: ' + e.message + '\n');
  process.exit(3);
}

(async () => {
  for (let i = 0; i < 80; i++) await new Promise(r => setTimeout(r, 50));

  // Find the primary beacon URL — it's the img.src that goes to /api/v2/collector
  let beacon_url = null;
  for (const u of captured.img_src) {
    if (typeof u === 'string' && u.indexOf('/api/v2/collector') !== -1) { beacon_url = u; break; }
  }

  process.stdout.write(JSON.stringify({
    beacon_url,
    img_src: captured.img_src,
    xhr: captured.xhr,
    script_src: captured.script_src,
    iframe_src: captured.iframe_src,
    fetch: captured.fetch,
    beacon: captured.beacon,
  }));
  process.exit(0);
})();
