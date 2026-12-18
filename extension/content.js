(() => {
  "use strict";
  if (window.top !== window) return;
  const handledEvents = new WeakSet();
  let protectionEnabled = true;
  chrome.storage.local.get("protectionEnabled").then(state => { protectionEnabled = state.protectionEnabled !== false; }).catch(() => {});
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.protectionEnabled) protectionEnabled = changes.protectionEnabled.newValue !== false;
  });

  function findAnchor(node) {
    if (!(node instanceof Element)) return null;
    return node.closest("a[href]");
  }

  function resolveTarget(anchor) {
    const target = (anchor.getAttribute("target") || "").trim().toLowerCase();
    if (!target || target === "_self") return "same";
    if (target === "_blank") return "new";
    return "skip";
  }

  function isSupportedLink(anchor, event) {
    if (!anchor || anchor.hasAttribute("download")) return false;
    if (event.defaultPrevented || !event.isTrusted) return false;
    if (event.shiftKey) return false; // Preserve the browser's open-in-new-window gesture.
    if (event.button !== 0 && event.button !== 1) return false;
    const href = anchor.href;
    if (!href) return false;
    let parsed;
    try { parsed = new URL(href, document.baseURI); } catch { return false; }
    if (!(["http:", "https:"].includes(parsed.protocol))) return false;
    if (parsed.href === location.href) return false;
    if (parsed.origin === location.origin && parsed.pathname === location.pathname && parsed.search === location.search && parsed.hash) return false;
    if (resolveTarget(anchor) === "skip") return false;
    return true;
  }

  function showInlineStatus(text) {
    const id = "phishshield-scan-status";
    document.getElementById(id)?.remove();
    const node = document.createElement("div");
    node.id = id;
    node.textContent = text;
    node.style.cssText = "position:fixed;z-index:2147483647;top:12px;right:12px;background:#172554;color:#fff;padding:10px 14px;border-radius:9px;font:13px/1.4 system-ui,sans-serif;box-shadow:0 8px 24px #0004;max-width:320px";
    (document.documentElement || document.body).appendChild(node);
    setTimeout(() => node.remove(), 4000);
  }

  async function processClick(event) {
    if (!protectionEnabled || handledEvents.has(event)) return;
    const anchor = findAnchor(event.target);
    if (!isSupportedLink(anchor, event)) return;
    const targetMode = resolveTarget(anchor);
    const newTab = targetMode === "new" || event.button === 1 || event.ctrlKey || event.metaKey;
    const url = anchor.href;

    event.preventDefault();
    event.stopImmediatePropagation();
    handledEvents.add(event);

    showInlineStatus("PHISHSHIELD is checking this link…");
    let response;
    try {
      response = await chrome.runtime.sendMessage({
        type: "SCAN_URL",
        url,
        sourcePage: location.href
      });
    } catch (error) {
      response = { ok: false, error: error?.message || "The scan could not be completed." };
    }

    const result = response?.result;
    if (!response?.ok || !result || !result.isActionable) {
      const warningResponse = await chrome.runtime.sendMessage({
        type: "OPEN_WARNING",
        newTab,
        warning: {
          url,
          classification: "UNKNOWN",
          riskScore: null,
          reasons: ["The link could not be checked reliably. Do not enter sensitive information unless you can verify the destination."],
          sourcePage: location.href,
          scannedAt: new Date().toISOString()
        }
      }).catch(() => null);
      if (!warningResponse?.ok) showInlineStatus("PHISHSHIELD could not open the warning page. The link was not opened.");
      return;
    }

    if (result.classification === "LOW_RISK") {
      if (newTab) await chrome.runtime.sendMessage({ type: "OPEN_IN_NEW_TAB", url: result.normalizedUrl });
      else location.assign(result.normalizedUrl);
      return;
    }

    const warningResponse = await chrome.runtime.sendMessage({
      type: "OPEN_WARNING",
      newTab,
      warning: {
        url: result.normalizedUrl,
        classification: result.classification,
        riskScore: result.riskScore,
        reasons: result.reasons,
        features: result.features,
        sourcePage: location.href,
        scannedAt: new Date().toISOString()
      }
    }).catch(() => null);
    if (!warningResponse?.ok) showInlineStatus("PHISHSHIELD could not open the warning page. The link was not opened.");
  }

  document.addEventListener("click", processClick, true);
  document.addEventListener("auxclick", processClick, true);
})();
