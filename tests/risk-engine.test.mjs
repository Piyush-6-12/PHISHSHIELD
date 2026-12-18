import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl } from '../extension/risk-engine.js';

const cases = [
  ['https://www.google.com/search?q=browser', 'LOW_RISK'],
  ['https://www.wikipedia.org/wiki/Phishing', 'LOW_RISK'],
  ['https://developer.chrome.com/docs/extensions/', 'LOW_RISK'],
  ['https://www.microsoft.com/en-in/', 'LOW_RISK'],
  ['https://example.com/', 'LOW_RISK'],
  ['https://docs.python.org/3/library/urllib.parse.html', 'LOW_RISK'],
  ['https://www.amityonline.com/', 'LOW_RISK'],
  ['https://github.com/openai', 'LOW_RISK'],
  ['https://www.gov.in/', 'LOW_RISK'],
  ['https://www.cloudflare.com/learning/', 'LOW_RISK'],
  ['http://192.0.2.44/login?verify=1', 'HIGH_RISK'],
  ['https://user:pass@example.com/login', 'HIGH_RISK'],
  ['https://xn--pple-43d.com/secure-account', 'HIGH_RISK'],
  ['http://secure-account-validation-paypal.example/login?password=reset', 'CAUTION'],
  ['https://bit.ly/short-demo', 'CAUTION'],
  ['https://login.example.zip/', 'CAUTION'],
  ['https://bank.example.evil.test/account/verify', 'CAUTION'],
  ['http://example.com/ordinary-page', 'LOW_RISK'],
  ['https://example.com/a%20b', 'LOW_RISK'],
  ['https://example.com/search?q=one', 'LOW_RISK'],
  ['ftp://files.example.com/file.zip', 'UNKNOWN'],
  ['not a URL', 'UNKNOWN'],
  ['javascript:alert(1)', 'UNKNOWN'],
  ['https://t.co/demo', 'CAUTION']
];

test('PHISHSHIELD fixture classification regression', async (t) => {
  for (const [url, expected] of cases) {
    await t.test(url, () => {
      const result = analyzeUrl(url);
      assert.equal(result.classification, expected, `unexpected classification for ${url}; score=${result.riskScore}`);
    });
  }
});

test('malformed and unsupported URLs never produce an allow decision', () => {
  for (const url of ['bad', 'javascript:alert(1)', 'ftp://example.com']) {
    const result = analyzeUrl(url);
    assert.equal(result.isActionable, false);
    assert.equal(result.classification, 'UNKNOWN');
  }
});

test('low-risk output includes the caution that no URL is guaranteed safe', () => {
  const result = analyzeUrl('https://example.com');
  assert.equal(result.classification, 'LOW_RISK');
  assert.match(result.reasons.join(' '), /not a guarantee/i);
});
