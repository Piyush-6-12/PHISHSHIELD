import { analyzeUrl } from "../extension/risk-engine.js";
import { OPENPHISH_FEED_URL, isKnownPhishingUrl, parseThreatFeed } from "../extension/threat-feed.js";

const response = await fetch(OPENPHISH_FEED_URL, { cache: "no-store", redirect: "follow" });
if (!response.ok) throw new Error("OpenPhish feed download failed: HTTP " + response.status);
const text = await response.text();
const urls = parseThreatFeed(text);
if (!urls.length) throw new Error("The feed did not contain valid HTTP or HTTPS URLs.");

const baseline = { LOW_RISK: 0, CAUTION: 0, HIGH_RISK: 0, UNKNOWN: 0 };
const afterFeedMatch = { LOW_RISK: 0, CAUTION: 0, HIGH_RISK: 0, UNKNOWN: 0 };
let exactMatches = 0;

for (const url of urls) {
  const result = analyzeUrl(url);
  baseline[result.classification] += 1;
  if (isKnownPhishingUrl(url, new Set(urls))) {
    exactMatches += 1;
    result.classification = "HIGH_RISK";
    result.riskScore = 100;
    result.features = { ...result.features, knownPhishingFeedMatch: true };
  }
  afterFeedMatch[result.classification] += 1;
}

console.log(JSON.stringify({
  source: "OpenPhish Community Feed",
  sourceUrl: OPENPHISH_FEED_URL,
  downloadedAt: new Date().toISOString(),
  feedEntries: urls.length,
  baselineUrlHeuristicClassification: baseline,
  exactFeedMatches: exactMatches,
  classificationAfterExactFeedMatch: afterFeedMatch,
  interpretation: "This validates feed parsing and exact-match handling. It is not an independent detection-accuracy or false-positive benchmark."
}, null, 2));
