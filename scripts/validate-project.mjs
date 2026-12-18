import fs from 'node:fs';
import assert from 'node:assert/strict';
const root = new URL('../', import.meta.url);
const manifest = JSON.parse(fs.readFileSync(new URL('extension/manifest.json', root), 'utf8'));
assert.equal(manifest.manifest_version, 3);
assert.equal(manifest.background.type, 'module');
assert.ok(manifest.permissions.includes('storage'));
assert.ok(manifest.permissions.includes('alarms'));
assert.ok(fs.existsSync(new URL('scripts/evaluate-openphish-feed.mjs', root)), 'missing feed evaluation script');
for (const file of ['background.js','content.js','risk-engine.js','popup.html','popup.js','warning.html','warning.js','ui.css','threat-feed.js']) {
  assert.ok(fs.existsSync(new URL(`extension/${file}`, root)), `missing extension/${file}`);
}
const content = fs.readFileSync(new URL('extension/content.js', root), 'utf8');
const background = fs.readFileSync(new URL('extension/background.js', root), 'utf8');
assert.ok(content.includes('type: "OPEN_WARNING"'), 'content script must delegate warning creation to the service worker');
assert.ok(!content.includes('chrome.storage.session'), 'content scripts must not write session-scoped warning records');
assert.ok(background.includes('chrome.storage.session.set'), 'service worker must own transient warning storage');
assert.ok(background.includes('message?.type === "OPEN_WARNING"'), 'service worker must handle warning requests');
console.log('Project structure and warning-storage ownership validation passed.');
