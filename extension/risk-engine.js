/*
 * PHISHSHIELD local URL risk engine.
 * This is an explainable heuristic scorer, not a machine-learning model and
 * not a guarantee that a low-risk URL is safe.
 */
const SUSPICIOUS_TERMS = [
  "account", "authenticate", "bank", "billing", "confirm", "credential",
  "invoice", "login", "log-in", "password", "payment", "recover", "secure",
  "signin", "sign-in", "support", "unlock", "update", "verify", "wallet", "webscr"
];
const HIGH_RISK_TLDS = new Set([
  "zip", "mov", "click", "top", "work", "country", "gq", "tk", "ml", "cf", "ga", "fit", "rest"
]);
const SHORTENER_HOSTS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "shorturl.at", "rebrand.ly", "rb.gy", "ow.ly"
]);

function shannonEntropy(value) {
  if (!value) return 0;
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isIpv4(hostname) {
  const parts = hostname.split(".");
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function hostLabels(hostname) {
  return hostname.replace(/^\[|\]$/g, "").split(".").filter(Boolean);
}

export function analyzeUrl(input) {
  const raw = String(input ?? "").trim();
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return {
      input: raw,
      normalizedUrl: null,
      classification: "UNKNOWN",
      riskScore: null,
      reasons: ["The URL could not be parsed."],
      features: {},
      isActionable: false
    };
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return {
      input: raw,
      normalizedUrl: parsed.href,
      classification: "UNKNOWN",
      riskScore: null,
      reasons: ["Only HTTP and HTTPS destinations are supported."],
      features: { protocol: parsed.protocol },
      isActionable: false
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const labels = hostLabels(hostname);
  const tld = labels.length > 1 ? labels[labels.length - 1] : "";
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const lowerHost = hostname.toLowerCase();
  const combined = `${lowerHost}${pathAndQuery}`;
  const reasons = [];
  let score = 0;

  const ipAddress = isIpv4(hostname) || hostname.startsWith("[");
  const punycode = hostname.includes("xn--");
  const hasCredentials = Boolean(parsed.username || parsed.password);
  const atCount = (raw.match(/@/g) || []).length;
  const urlLength = raw.length;
  const digitCount = (hostname.match(/\d/g) || []).length;
  const digitRatio = hostname.length ? digitCount / hostname.length : 0;
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const subdomainCount = Math.max(0, labels.length - 2);
  const encodedCount = (raw.match(/%[0-9a-f]{2}/gi) || []).length;
  const queryCount = parsed.search ? parsed.search.slice(1).split("&").filter(Boolean).length : 0;
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === "https:" ? 443 : 80);
  const nonStandardPort = ![80, 443].includes(port);
  const entropy = shannonEntropy(hostname);
  const suspiciousTerms = SUSPICIOUS_TERMS.filter(term => combined.includes(term));
  const shortener = SHORTENER_HOSTS.has(hostname);
  const suspiciousTld = HIGH_RISK_TLDS.has(tld);

  if (ipAddress) { score += 22; reasons.push("The destination uses an IP address instead of a conventional domain name."); }
  if (punycode) { score += 25; reasons.push("The hostname contains an internationalized/punycode label that can be used for look-alike domains."); }
  if (hasCredentials) { score += 35; reasons.push("The URL contains embedded username or password information."); }
  if (atCount > 0) { score += 18; reasons.push("The URL contains an @ character, which can make the actual destination harder to notice."); }
  if (parsed.protocol !== "https:") { score += 6; reasons.push("The destination does not use HTTPS encryption."); }
  if (urlLength > 120) { score += 10; reasons.push("The URL is unusually long."); }
  else if (urlLength > 80) { score += 5; reasons.push("The URL is longer than common short links."); }
  if (subdomainCount >= 4) { score += 12; reasons.push("The hostname contains many subdomain labels."); }
  else if (subdomainCount >= 2) { score += 7; reasons.push("The hostname contains multiple subdomain labels."); }
  if (suspiciousTerms.length > 0) { score += Math.min(12, 5 + (suspiciousTerms.length - 1) * 2); reasons.push(`The URL contains credential or account-related terms: ${suspiciousTerms.slice(0, 4).join(", ")}.`); }
  if (suspiciousTld) { score += 10; reasons.push(`The top-level domain .${tld} is included in this prototype's caution list; this alone does not prove abuse.`); }
  if (hyphenCount >= 4) { score += 6; reasons.push("The hostname contains several hyphens."); }
  else if (hyphenCount >= 2) { score += 3; reasons.push("The hostname contains multiple hyphens."); }
  if (digitRatio > 0.30) { score += 6; reasons.push("The hostname has an unusually high proportion of digits."); }
  if (encodedCount >= 4) { score += 5; reasons.push("The URL contains several percent-encoded characters."); }
  if (queryCount >= 6) { score += 5; reasons.push("The URL contains many query parameters."); }
  if (nonStandardPort) { score += 7; reasons.push("The URL uses a non-standard port."); }
  if (shortener) { score += 16; reasons.push("The link uses a URL-shortening service, so the final destination is not visible in the link itself."); }
  if (entropy > 3.8 && hostname.length > 16) { score += 5; reasons.push("The hostname has a high character entropy for its length."); }

  score = Math.max(0, Math.min(100, score));
  let classification = "LOW_RISK";
  if (score >= 30) classification = "HIGH_RISK";
  else if (score >= 15) classification = "CAUTION";
  if (reasons.length === 0) reasons.push("No configured URL warning indicators were detected. This is not a guarantee that the website is safe.");

  return {
    input: raw,
    normalizedUrl: parsed.href,
    hostname,
    classification,
    riskScore: score,
    reasons,
    features: {
      protocol: parsed.protocol,
      urlLength,
      hostnameLength: hostname.length,
      subdomainCount,
      digitRatio: Number(digitRatio.toFixed(3)),
      hyphenCount,
      encodedCount,
      queryCount,
      suspiciousTerms,
      suspiciousTld,
      ipAddress,
      punycode,
      hasCredentials,
      shortener,
      nonStandardPort,
      hostnameEntropy: Number(entropy.toFixed(3))
    },
    isActionable: true
  };
}
