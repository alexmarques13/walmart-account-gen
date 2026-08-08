"""Live JS instrumentation for capturing what PX's runtime actually does.

Use:
  from utils.px_probe import install_probe, dump_probe
  await install_probe(context)        # before any page navigates
  ...
  await dump_probe(page, dest_dir)    # after PX has had time to run

The probe overrides canvas/WebGL/Audio/Performance/XHR/fetch/JSON.stringify
so we can capture exactly what PX's collector is calling, with what args, and
what it gets back. Each hook also preserves `.toString()` returning
"[native code]" so PX's own anti-tampering Function.toString checks don't
trigger.
"""

import asyncio
import json
from pathlib import Path

# JS source kept as one string so it can be injected via add_init_script.
_PROBE_JS = r"""
(() => {
  if (window.__pxprobe_installed) return;
  window.__pxprobe_installed = true;
  window.__pxprobe_log = [];

  // Native-code masquerade: every hooked function's .toString() should look
  // like "function foo() { [native code] }" so PX's anti-tampering checks
  // don't see our patch.
  const wrapToString = (fn, origName) => {
    try {
      Object.defineProperty(fn, 'toString', {
        value: function() { return 'function ' + origName + '() { [native code] }'; },
        writable: true, configurable: true,
      });
      Object.defineProperty(fn, 'name', {value: origName, writable: false, configurable: true});
    } catch (e) {}
    return fn;
  };

  const log = (event, data) => {
    try {
      window.__pxprobe_log.push({
        t: Math.round(performance.now()),
        event,
        data
      });
    } catch (e) {}
  };

  const trunc = (v, n) => {
    n = n || 400;
    try {
      if (typeof v === 'string') return v.length > n ? v.slice(0, n) + '...[+' + (v.length - n) + ']' : v;
      if (v && v.byteLength !== undefined) return '<bytes len=' + v.byteLength + '>';
      return v;
    } catch (e) { return '<unser>'; }
  };

  // === Canvas ===
  try {
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = wrapToString(function(...args) {
      const result = origToDataURL.apply(this, args);
      log('canvas.toDataURL', {
        width: this.width, height: this.height,
        type: args[0] || 'image/png',
        resultLen: result ? result.length : 0,
        resultHead: result ? result.slice(0, 80) : null,
      });
      return result;
    }, 'toDataURL');
  } catch (e) { log('hook.canvas.error', String(e)); }

  // === WebGL ===
  try {
    const ctxes = [WebGLRenderingContext];
    if (window.WebGL2RenderingContext) ctxes.push(WebGL2RenderingContext);
    for (const Ctx of ctxes) {
      const origGP = Ctx.prototype.getParameter;
      Ctx.prototype.getParameter = wrapToString(function(pname) {
        const r = origGP.call(this, pname);
        log('webgl.getParameter', { pname, result: trunc(String(r), 200) });
        return r;
      }, 'getParameter');

      const origGSE = Ctx.prototype.getSupportedExtensions;
      Ctx.prototype.getSupportedExtensions = wrapToString(function() {
        const r = origGSE.call(this);
        log('webgl.getSupportedExtensions', { count: r ? r.length : 0, extensions: r });
        return r;
      }, 'getSupportedExtensions');

      const origGE = Ctx.prototype.getExtension;
      Ctx.prototype.getExtension = wrapToString(function(name) {
        const r = origGE.call(this, name);
        log('webgl.getExtension', { name, returned: !!r });
        return r;
      }, 'getExtension');
    }
  } catch (e) { log('hook.webgl.error', String(e)); }

  // === Canvas 2D fillText / measureText (font detection) ===
  try {
    const origFillText = CanvasRenderingContext2D.prototype.fillText;
    CanvasRenderingContext2D.prototype.fillText = wrapToString(function(text, x, y) {
      log('ctx2d.fillText', { text: trunc(String(text), 80), x, y, font: this.font });
      return origFillText.apply(this, arguments);
    }, 'fillText');

    const origMeasure = CanvasRenderingContext2D.prototype.measureText;
    CanvasRenderingContext2D.prototype.measureText = wrapToString(function(text) {
      const r = origMeasure.call(this, text);
      log('ctx2d.measureText', { text: trunc(String(text), 80), font: this.font, width: r.width });
      return r;
    }, 'measureText');
  } catch (e) { log('hook.ctx2d.error', String(e)); }

  // === AudioContext ===
  try {
    for (const ACName of ['AudioContext', 'webkitAudioContext', 'OfflineAudioContext', 'webkitOfflineAudioContext']) {
      const AC = window[ACName];
      if (!AC) continue;
      const orig = AC;
      window[ACName] = function(...args) {
        const inst = new orig(...args);
        log('new ' + ACName, {
          args: args.map(a => typeof a === 'object' ? JSON.stringify(a) : a),
          sampleRate: inst.sampleRate,
          state: inst.state,
        });
        return inst;
      };
      Object.setPrototypeOf(window[ACName], orig);
      window[ACName].prototype = orig.prototype;
      wrapToString(window[ACName], ACName);
    }
  } catch (e) { log('hook.audio.error', String(e)); }

  // === Performance API ===
  try {
    if (performance.getEntries) {
      const orig = performance.getEntries.bind(performance);
      performance.getEntries = wrapToString(function() {
        const r = orig();
        log('performance.getEntries', { count: r.length, sample: r.slice(0, 5).map(e => ({name: e.name && e.name.slice(0, 100), type: e.entryType})) });
        return r;
      }, 'getEntries');
    }
    if (performance.getEntriesByType) {
      const orig = performance.getEntriesByType.bind(performance);
      performance.getEntriesByType = wrapToString(function(type) {
        const r = orig(type);
        log('performance.getEntriesByType', { type, count: r.length, sample: r.slice(0, 8).map(e => e.name && e.name.slice(0, 100)) });
        return r;
      }, 'getEntriesByType');
    }
    if (performance.getEntriesByName) {
      const orig = performance.getEntriesByName.bind(performance);
      performance.getEntriesByName = wrapToString(function(name, type) {
        const r = orig(name, type);
        log('performance.getEntriesByName', { name, type, count: r.length });
        return r;
      }, 'getEntriesByName');
    }
  } catch (e) { log('hook.performance.error', String(e)); }

  // === Speech synthesis voices ===
  try {
    if (window.speechSynthesis && speechSynthesis.getVoices) {
      const orig = speechSynthesis.getVoices.bind(speechSynthesis);
      speechSynthesis.getVoices = wrapToString(function() {
        const r = orig();
        log('speechSynthesis.getVoices', { count: r.length, sample: r.slice(0, 8).map(v => ({name: v.name, lang: v.lang, default: v.default})) });
        return r;
      }, 'getVoices');
    }
  } catch (e) { log('hook.speech.error', String(e)); }

  // === document.fonts.check (font availability detection) ===
  try {
    if (document.fonts && document.fonts.check) {
      const orig = document.fonts.check.bind(document.fonts);
      document.fonts.check = wrapToString(function(font, text) {
        const r = orig(font, text);
        log('document.fonts.check', { font, text: trunc(String(text || ''), 40), result: r });
        return r;
      }, 'check');
    }
  } catch (e) { log('hook.fonts.error', String(e)); }

  // === Navigator plugins/mimeTypes — getter spy ===
  try {
    let pluginAccesses = 0, mimeAccesses = 0;
    const origPluginsDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'plugins');
    if (origPluginsDesc && origPluginsDesc.get) {
      Object.defineProperty(Navigator.prototype, 'plugins', {
        get: function() {
          pluginAccesses++;
          if (pluginAccesses <= 5) log('nav.plugins.access', { count: pluginAccesses });
          return origPluginsDesc.get.call(this);
        },
        configurable: true,
      });
    }
    const origMimeDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'mimeTypes');
    if (origMimeDesc && origMimeDesc.get) {
      Object.defineProperty(Navigator.prototype, 'mimeTypes', {
        get: function() {
          mimeAccesses++;
          if (mimeAccesses <= 5) log('nav.mimeTypes.access', { count: mimeAccesses });
          return origMimeDesc.get.call(this);
        },
        configurable: true,
      });
    }
  } catch (e) { log('hook.nav.error', String(e)); }

  // === XHR open + send ===
  try {
    const origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = wrapToString(function(method, url) {
      this.__pxprobe_url = url;
      this.__pxprobe_method = method;
      return origOpen.apply(this, arguments);
    }, 'open');

    const origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = wrapToString(function(body) {
      const url = this.__pxprobe_url || '';
      if (/px-cloud|px-cdn|perimeterx|collector|\/b\/s|\/bundle|\/akam\//.test(url)) {
        log('xhr.send', {
          url: trunc(url, 200),
          method: this.__pxprobe_method,
          bodyLen: body ? (body.length || body.byteLength || 0) : 0,
          bodyHead: typeof body === 'string' ? body.slice(0, 200) : null,
        });
      }
      return origSend.apply(this, arguments);
    }, 'send');
  } catch (e) { log('hook.xhr.error', String(e)); }

  // === fetch ===
  try {
    if (window.fetch) {
      const origFetch = window.fetch;
      window.fetch = wrapToString(function(input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (/px-cloud|px-cdn|perimeterx|collector|\/b\/s|\/bundle|\/akam\//.test(url)) {
          log('fetch', {
            url: trunc(url, 200),
            method: (init && init.method) || 'GET',
            bodyHead: init && typeof init.body === 'string' ? init.body.slice(0, 200) : null,
          });
        }
        return origFetch.apply(this, arguments);
      }, 'fetch');
    }
  } catch (e) { log('hook.fetch.error', String(e)); }

  // === JSON.stringify — capture every "PX-shaped" object before serialization
  try {
    const origStringify = JSON.stringify;
    JSON.stringify = wrapToString(function(value, replacer, space) {
      const r = origStringify.call(this, value, replacer, space);
      try {
        if (value && typeof value === 'object' && !Array.isArray(value)) {
          const keys = Object.keys(value);
          // PX-shaped objects: 3-100 keys, none too long
          if (keys.length >= 3 && keys.length <= 100) {
            log('JSON.stringify', { keys: keys.slice(0, 50), keyCount: keys.length, resultLen: r.length, resultHead: r.slice(0, 300) });
          }
        }
      } catch (e) {}
      return r;
    }, 'stringify');
  } catch (e) { log('hook.json.error', String(e)); }

  log('instrumentation.installed', {});
})();
"""

async def install_probe(page):
    """Inject the probe into the page's *current* document via evaluate.

    Must be called AFTER page.goto. We do NOT use add_init_script (which
    would register the probe before navigation and let it instrument the
    very first script-run in the document): on walmart specifically that
    path produces ERR_TUNNEL_CONNECTION_FAILED / ERR_NAME_NOT_RESOLVED on
    the goto itself. Likely some interaction between patchright's stealth
    init scripts and ours; not fully diagnosed. Cost of evaluate-after-goto
    is we miss whatever PX/walmart-inline JS runs before this call returns.
    """
    await page.evaluate(_PROBE_JS)
    print(f'added probe for {page}')


async def dump_probe(page, dest_dir):
    """Pull the log out of the page and save to disk."""
    try:
        entries = await page.evaluate("() => (window.__pxprobe_log || [])")
    except Exception as e:
        return 0, str(e)
    out = Path(dest_dir) / '_pxprobe_log.json'
    out.write_text(json.dumps(entries, indent=2, default=str), encoding='utf-8')
    return len(entries), str(out)


async def periodic_dump(page, dest_dir, interval: float = 1.0):
    """Dump the probe log to disk every `interval` seconds. Run as a
    background task (asyncio.create_task) so the latest snapshot is always
    on disk — Ctrl+C / browser close / crash never loses more than one
    interval's worth of probe events. Cancel via task.cancel() to stop.
    """
    try:
        while True:
            try:
                await dump_probe(page, dest_dir)
            except Exception:
                # Page may be closing or transient eval glitch; keep going
                # until the task itself is cancelled.
                pass
            await asyncio.sleep(interval)
    except asyncio.CancelledError:
        # Final best-effort dump on shutdown; ignore failure (page may be
        # already closed). The prior tick's snapshot is on disk regardless.
        try:
            await dump_probe(page, dest_dir)
        except Exception:
            pass
        raise
