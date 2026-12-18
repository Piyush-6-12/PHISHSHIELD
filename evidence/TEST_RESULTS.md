# PHISHSHIELD Test Results

**Release:** 1.1.1  
**Test date:** 18 December 2026  
**Environment:** Node.js v26.2.0; Microsoft Edge 159.0.4402.55 on Windows 11

## Automated checks

| Check | Result |
|---|---:|
| URL heuristic and feed unit tests | 30 passed, 0 failed |
| Project structure / Manifest V3 validator | Passed |
| OpenPhish Community Feed entries downloaded | 300 |
| Heuristic-only baseline: LOW_RISK | 225 |
| Heuristic-only baseline: CAUTION | 75 |
| Heuristic-only baseline: HIGH_RISK | 0 |
| Exact feed entries matched | 300 of 300 |
| Classification after exact feed matching | 300 HIGH_RISK |

The feed evaluation downloads the OpenPhish Community Feed as a text file and processes URL strings locally. It does not open or request the listed phishing destinations. The 300/300 result validates the feed parser and exact-match path because each feed entry is compared with the same downloaded set. It is not an independent detection-accuracy, false-positive, or real-world efficacy benchmark.

## Microsoft Edge browser checks

The unpacked PHISHSHIELD 1.1.0 extension was loaded in the user's Microsoft Edge profile.

| Browser check | Observed result |
|---|---|
| Extension loaded and reloaded | Passed; version 1.1.0 shown |
| Protection status | Active after enabling the toggle |
| OpenPhish feed cache | 300 URLs shown in the popup |
| Manual scan of a current feed entry | HIGH_RISK, score 100/100; exact feed-match reason shown |
| Same-tab warning flow | Reserved TEST-NET URL was intercepted and warning page opened |
| New-tab warning flow | Reserved TEST-NET URL opened a warning page in a new tab; source tab remained available |
| New-tab “Go back to safety” | Warning tab closed; source page remained |
| Safe Microsoft HTTPS link | Continued to Microsoft without a PHISHSHIELD warning |

No destination from the live phishing feed was opened. A current feed entry was scanned through the popup and the result was verified. Click-interception tests used the reserved documentation address 192.0.2.44, not a live malicious destination.

## Known limitations found during testing

- URL-only heuristics can produce false positives. For example, a loopback IP address such as 127.0.0.1 on a non-standard local test port was classified HIGH_RISK because the current rules treat IP hosts and non-standard ports as warning indicators.
- A URL absent from the current feed can still be malicious.
- Exact URL matching does not automatically detect redirects, URL variants, new campaigns, or malicious page content.
- Microsoft Edge browser acceptance was performed. Google Chrome is supported by the Manifest V3 implementation but was not separately browser-tested in this release session.

## Feed attribution

The OpenPhish Community Feed is updated every 12 hours and is limited to non-commercial use. Use is subject to the provider's Terms of Use:

- https://github.com/openphish/public_feed
- https://openphish.com/phishing_feeds.html
- https://openphish.com/terms.html
