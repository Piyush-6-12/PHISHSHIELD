# PHISHSHIELD

PHISHSHIELD is a Manifest V3 browser extension for desktop Microsoft Edge and Google Chrome. It checks supported HTTP/HTTPS hyperlink clicks before navigation, explains URL warning indicators, and shows an extension-owned warning page when a link is suspicious or is an exact match for the cached OpenPhish Community Feed.

## Features

- Intercepts supported standard anchor clicks before navigation.
- Checks URL structure locally for signals such as IP-address hosts, punycode labels, embedded credentials, account-related terms, URL shorteners, unusual ports, and other URL patterns.
- Checks an exact normalized URL against a locally cached copy of the OpenPhish Community Feed.
- Uses an extension-owned warning page for CAUTION, HIGH_RISK, and UNKNOWN results.
- Provides a protection toggle, manual URL scanning, and a local history of up to 100 scans.
- Refreshes the public feed on install/startup and every 12 hours.
- Does not upload scanned URLs or source-page URLs to OpenPhish or another analysis service.

## Supported browsers and scope

- Desktop Microsoft Edge (Chromium-based).
- Desktop Google Chrome.
- Standard HTTP/HTTPS anchor links on supported webpages.
- Same-tab and new-tab link handling for ordinary clicks, Ctrl-clicks, middle-clicks, and target="_blank" links.

The prototype does not intercept links clicked in native desktop/mobile applications, browser-internal pages, operating-system UI, or every custom JavaScript navigation pattern. It does not inspect email bodies, page text, QR codes, DNS history, redirect chains, or full page content. It does not use a trained machine-learning model.

## Known-phishing feed

PHISHSHIELD downloads the OpenPhish Community Feed and stores its URL entries locally. A matching URL is classified as HIGH_RISK with a score of 100. If the feed cannot be refreshed, local URL heuristics continue to run.

The Community Feed is a text file updated every 12 hours and is for non-commercial use only. Its use is subject to the provider's terms:

- Feed repository: https://github.com/openphish/public_feed
- Feed details: https://openphish.com/phishing_feeds.html
- Terms of use: https://openphish.com/terms.html

## Permissions and privacy

The extension requests access to HTTP and HTTPS websites because it needs to inspect supported anchor clicks across sites. It also uses local storage for settings, the cached feed, and scan history, plus the alarms permission for periodic feed refresh.

When a supported link is clicked, PHISHSHIELD reads the anchor destination and the current source-page URL. These values and the result are stored in local extension storage for the recent-scan history. The extension does not send those URLs to a remote scanning service. It downloads the shared OpenPhish feed as a public text file, independently of the URLs being scanned.

## Install in Microsoft Edge

1. Extract this repository to a normal local folder.
2. Open edge://extensions.
3. Turn on Developer mode.
4. Select Load unpacked.
5. Choose the extension folder in this repository (not the parent folder).
6. Confirm that PHISHSHIELD appears without a manifest error. Pin it from the Extensions menu if desired.

## Install in Google Chrome

1. Extract this repository to a normal local folder.
2. Open chrome://extensions.
3. Turn on Developer mode.
4. Select Load unpacked.
5. Choose the extension folder in this repository.

## Run checks

Node.js 20 or later is recommended. No third-party npm package is required.

    npm test
    npm run validate
    npm run evaluate:feed

The feed evaluation downloads the OpenPhish Community Feed as text and passes its URL strings to the local analyzer. It does not open or visit any feed destination. Its output reports aggregate counts only. This validates feed parsing and exact-match behaviour; it is not an independent detection-accuracy or false-positive benchmark.

## Safe browser test

Use the local browser-test page in evidence/browser-test-site/. A current feed URL may be entered into the extension's manual scanner, or placed temporarily as a test anchor. For click interception, allow PHISHSHIELD to show its warning and do not press Continue anyway.

## Important limitations

- A URL absent from the feed can still be malicious; exact feed matching does not detect unknown campaigns.
- URL heuristics can produce false positives. Private or loopback IP addresses and non-standard ports can receive warnings.
- A LOW_RISK result is not a certificate of safety.
- This prototype does not analyze destination page content, redirect chains, DNS history, or domain registration history.
- The Community Feed is non-commercial; check its terms before using it outside an academic/non-commercial context.

## Project files

- extension/ — Manifest V3 extension files and icons.
- tests/ — unit tests for URL heuristics and feed matching.
- scripts/ — project structure validation and feed evaluation.
- evidence/browser-test-site/ — local test pages.
- documents/INSTALLATION_AND_TESTING.md — installation and manual testing steps.
- evidence/TEST_RESULTS.md — the recorded automated and Edge browser test results.

No separate software licence is included in this repository. Public access allows review of the source; it does not place the code in the public domain.
