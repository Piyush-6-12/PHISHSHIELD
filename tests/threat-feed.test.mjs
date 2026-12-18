import test from "node:test";
import assert from "node:assert/strict";
import { isKnownPhishingUrl, normalizeFeedUrl, parseThreatFeed } from "../extension/threat-feed.js";

test("feed parser keeps only valid HTTP and HTTPS URLs and removes duplicates", () => {
  const parsed = parseThreatFeed([
    "# community feed",
    "https://phish.example.test/login",
    "https://phish.example.test/login",
    "javascript:alert(1)",
    "not-a-url",
    "http://host.example.test/a"
  ].join("\n"));

  assert.deepEqual(parsed, [
    "https://phish.example.test/login",
    "http://host.example.test/a"
  ]);
});

test("normalization removes fragments but preserves path and query", () => {
  assert.equal(
    normalizeFeedUrl("HTTPS://EXAMPLE.TEST/login?next=home#section"),
    "https://example.test/login?next=home"
  );
});

test("exact feed matches are detected without treating the whole host as malicious", () => {
  const feed = new Set(["https://phish.example.test/login"]);
  assert.equal(isKnownPhishingUrl("https://phish.example.test/login#top", feed), true);
  assert.equal(isKnownPhishingUrl("https://phish.example.test/other", feed), false);
  assert.equal(isKnownPhishingUrl("https://other.example.test/login", feed), false);
  assert.equal(isKnownPhishingUrl("javascript:alert(1)", feed), false);
});
