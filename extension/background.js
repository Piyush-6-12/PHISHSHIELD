import { analyzeUrl } from "./risk-engine.js";
import { FEED_REFRESH_INTERVAL_MS, OPENPHISH_FEED_NAME, OPENPHISH_FEED_URL, isKnownPhishingUrl, parseThreatFeed } from "./threat-feed.js";

const HISTORY_LIMIT = 100;
const FEED_ALARM = "phishshield-openphish-refresh";
let knownPhishingUrls = new Set();
let feedRefreshPromise = null;

async function loadThreatFeedCache() {
  const state = await chrome.storage.local.get(["knownPhishingUrls", "threatFeedUpdatedAt"]);
  knownPhishingUrls = new Set(Array.isArray(state.knownPhishingUrls) ? state.knownPhishingUrls : []);
  return state;
}

const feedReady = loadThreatFeedCache().catch(() => {
  knownPhishingUrls = new Set();
  return {};
});

async function refreshThreatFeed(force = false) {
  await feedReady;
  if (feedRefreshPromise) return feedRefreshPromise;

  feedRefreshPromise = (async () => {
    const state = await chrome.storage.local.get(["threatFeedUpdatedAt"]);
    const updatedAt = Number(state.threatFeedUpdatedAt || 0);
    if (!force && updatedAt && Date.now() - updatedAt < FEED_REFRESH_INTERVAL_MS) {
      return { ok: true, cached: true, count: knownPhishingUrls.size, updatedAt };
    }

    try {
      const response = await fetch(OPENPHISH_FEED_URL, {
        cache: "no-store",
        redirect: "follow",
        signal: AbortSignal.timeout(12000)
      });
      if (!response.ok) throw new Error("Feed request failed with status " + response.status);
      const text = await response.text();
      const urls = parseThreatFeed(text);
      if (!urls.length) throw new Error("The feed did not contain valid HTTP or HTTPS URLs.");

      const refreshedAt = Date.now();
      await chrome.storage.local.set({
        knownPhishingUrls: urls,
        threatFeedUpdatedAt: refreshedAt,
        threatFeedError: ""
      });
      knownPhishingUrls = new Set(urls);
      return { ok: true, cached: false, count: urls.length, updatedAt: refreshedAt };
    } catch (error) {
      await chrome.storage.local.set({ threatFeedError: String(error?.message || "Feed unavailable").slice(0, 240) });
      return { ok: false, cached: knownPhishingUrls.size > 0, count: knownPhishingUrls.size, updatedAt, error: true };
    }
  })();

  try {
    return await feedRefreshPromise;
  } finally {
    feedRefreshPromise = null;
  }
}

async function getThreatFeedStatus() {
  await feedReady;
  const state = await chrome.storage.local.get(["threatFeedUpdatedAt", "threatFeedError"]);
  return {
    name: OPENPHISH_FEED_NAME,
    available: knownPhishingUrls.size > 0,
    count: knownPhishingUrls.size,
    updatedAt: Number(state.threatFeedUpdatedAt || 0),
    error: Boolean(state.threatFeedError)
  };
}

async function saveHistory(result, sourcePage) {
  const { history = [] } = await chrome.storage.local.get("history");
  const row = {
    scannedAt: new Date().toISOString(),
    url: result.normalizedUrl || result.input,
    hostname: result.hostname || "",
    classification: result.classification,
    riskScore: result.riskScore,
    feedMatch: result.features?.knownPhishingFeedMatch === true,
    sourcePage: String(sourcePage || "").slice(0, 300)
  };
  await chrome.storage.local.set({ history: [row, ...history].slice(0, HISTORY_LIMIT) });
}

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(["protectionEnabled", "history"]);
  await chrome.storage.local.set({
    protectionEnabled: current.protectionEnabled ?? true,
    history: current.history ?? []
  });
  chrome.alarms.create(FEED_ALARM, { periodInMinutes: 720 });
  await refreshThreatFeed(true);
});

chrome.runtime.onStartup.addListener(() => {
  void refreshThreatFeed(false);
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm?.name === FEED_ALARM) void refreshThreatFeed(true);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    if (message?.type === "GET_SETTINGS") {
      const state = await chrome.storage.local.get(["protectionEnabled", "history"]);
      const feedStatus = await getThreatFeedStatus();
      sendResponse({
        ok: true,
        protectionEnabled: state.protectionEnabled !== false,
        history: state.history || [],
        feedStatus
      });
      return;
    }

    if (message?.type === "SET_PROTECTION") {
      await chrome.storage.local.set({ protectionEnabled: Boolean(message.enabled) });
      sendResponse({ ok: true, protectionEnabled: Boolean(message.enabled) });
      return;
    }

    if (message?.type === "SCAN_URL") {
      await feedReady;
      if (!knownPhishingUrls.size) void refreshThreatFeed(false);

      const result = analyzeUrl(message.url);
      if (isKnownPhishingUrl(message.url, knownPhishingUrls)) {
        result.classification = "HIGH_RISK";
        result.riskScore = 100;
        result.reasons.unshift("This exact URL appears in the OpenPhish Community Feed, a list of reported phishing URLs.");
        result.features = { ...result.features, knownPhishingFeedMatch: true, threatFeed: OPENPHISH_FEED_NAME };
        result.isActionable = true;
      } else if (knownPhishingUrls.size) {
        result.features = { ...result.features, knownPhishingFeedMatch: false, threatFeed: OPENPHISH_FEED_NAME };
      } else {
        result.features = { ...result.features, threatFeedAvailable: false };
        if (result.isActionable) result.reasons.push("The known-phishing feed is currently unavailable; this result is based on local URL indicators only.");
      }

      await saveHistory(result, message.sourcePage || sender?.url || "");
      sendResponse({ ok: true, result, feedStatus: await getThreatFeedStatus() });
      void refreshThreatFeed(false);
      return;
    }

    if (message?.type === "OPEN_IN_NEW_TAB") {
      const url = String(message.url || "");
      if (/^https?:\/\//i.test(url)) {
        await chrome.tabs.create({ url });
        sendResponse({ ok: true });
      } else {
        sendResponse({ ok: false, error: "Unsupported destination." });
      }
      return;
    }

    if (message?.type === "OPEN_WARNING") {
      const incoming = message.warning || {};
      const rawUrl = String(incoming.url || "").slice(0, 4096);
      let parsedUrl;
      try { parsedUrl = new URL(rawUrl); } catch { parsedUrl = null; }
      const allowedUrl = parsedUrl && ["http:", "https:"].includes(parsedUrl.protocol) ? parsedUrl.href : "";
      const allowedClasses = new Set(["CAUTION", "HIGH_RISK", "UNKNOWN"]);
      const classification = allowedClasses.has(incoming.classification) ? incoming.classification : "UNKNOWN";
      const reasons = Array.isArray(incoming.reasons)
        ? incoming.reasons.slice(0, 12).map(item => String(item).slice(0, 400))
        : ["The destination could not be checked reliably."];
      const id = crypto.randomUUID();
      await chrome.storage.session.set({ ["pending_" + id]: {
        url: allowedUrl || rawUrl || "Unavailable",
        classification,
        riskScore: Number.isFinite(incoming.riskScore) ? Math.max(0, Math.min(100, incoming.riskScore)) : null,
        reasons,
        features: incoming.features && typeof incoming.features === "object" ? incoming.features : {},
        sourcePage: String(incoming.sourcePage || sender?.url || "").slice(0, 300),
        scannedAt: String(incoming.scannedAt || new Date().toISOString()).slice(0, 40)
      }});
      const warningUrl = chrome.runtime.getURL("warning.html?id=" + encodeURIComponent(id));
      if (message.newTab) {
        await chrome.tabs.create({ url: warningUrl });
      } else if (Number.isInteger(sender?.tab?.id)) {
        await chrome.tabs.update(sender.tab.id, { url: warningUrl });
      } else {
        throw new Error("The source tab is unavailable; the link was not opened.");
      }
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: "Unknown message type." });
  })().catch(error => {
    sendResponse({ ok: false, error: error?.message || "Unexpected extension error." });
  });
  return true;
});
