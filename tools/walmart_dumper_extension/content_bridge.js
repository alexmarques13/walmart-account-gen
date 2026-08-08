// Runs in ISOLATED world. The MAIN-world content script posts via
// window.postMessage; we forward to the background service worker via
// chrome.runtime.sendMessage (which content_main can't reach directly).

try { console.log('[WMDUMP] content_bridge injected (ISOLATED) at', location.href, Date.now()); } catch (e) {}

window.addEventListener('message', (ev) => {
  try {
    if (!ev || !ev.data || ev.data.__wmdump !== true) return;
    // Drop our own re-broadcast if any.
    if (ev.source !== window) return;
    chrome.runtime.sendMessage(ev.data).catch(() => {});
  } catch (e) {
    // Background may be inactive (MV3 service worker), Chrome will
    // wake it on the next sendMessage; nothing to do.
  }
});
