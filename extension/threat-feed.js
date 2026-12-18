export const OPENPHISH_FEED_NAME = "OpenPhish Community Feed";
export const OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
export const FEED_REFRESH_INTERVAL_MS = 12 * 60 * 60 * 1000;

export function normalizeFeedUrl(value) {
  try {
    const parsed = new URL(String(value ?? "").trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    parsed.hash = "";
    return parsed.href;
  } catch {
    return null;
  }
}

export function parseThreatFeed(text) {
  const urls = new Set();
  for (const line of String(text ?? "").split(/\r?\n/)) {
    const normalized = normalizeFeedUrl(line);
    if (normalized) urls.add(normalized);
  }
  return [...urls];
}

export function isKnownPhishingUrl(input, knownUrls) {
  const normalized = normalizeFeedUrl(input);
  if (!normalized || !knownUrls) return false;
  const lookup = knownUrls instanceof Set ? knownUrls : new Set(knownUrls);
  return lookup.has(normalized);
}
