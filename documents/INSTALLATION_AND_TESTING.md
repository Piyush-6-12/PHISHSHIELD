# PHISHSHIELD Installation and Testing

## 1. Install in Microsoft Edge

1. Extract the project folder to a normal local directory.
2. Open edge://extensions.
3. Turn on Developer mode.
4. Select Load unpacked.
5. Choose the project's extension folder (not the parent folder).
6. Confirm that PHISHSHIELD appears without a manifest error.
7. Open the extension popup. Confirm that click protection is active and the known-phishing list status is visible.

## 2. Install in Google Chrome

Follow the same steps at chrome://extensions, selecting the same extension folder.

## 3. Automated checks

Run from the project root:

    npm test
    npm run validate
    npm run evaluate:feed

The feed evaluation downloads the OpenPhish Community Feed as a text list and evaluates the URL strings locally. It does not navigate to a feed URL or load phishing page content. Its aggregate output validates feed parsing and exact URL-match behaviour; it is not an independent detection-accuracy benchmark.

## 4. Browser acceptance checklist

Use the local test site under evidence/browser-test-site/ and record the browser version, date, and result for each item.

| Test | Expected result |
|---|---|
| Open the local test page | Page loads and the extension content script runs |
| Click the Microsoft HTTPS fixture | Low-risk result proceeds without a warning |
| Click the reserved TEST-NET IP fixture | PHISHSHIELD warning appears before navigation |
| Ctrl-click / middle-click a warning fixture | Warning opens in a new tab; the target is not opened |
| Click Go back to safety in a same-tab warning | The browser returns to the source page |
| Click Go back to safety in a new-tab warning | Only the warning tab closes |
| Turn click protection off | Supported links follow normal browser navigation |
| Turn click protection on again | Link checks resume |
| Use popup manual scan | Classification, score, reasons, and history are displayed |
| Scan a current OpenPhish Community Feed entry | Exact match is classified HIGH_RISK; the destination is not opened |
| Restart the browser | Cached feed remains available and refresh occurs when due |

**Safety rule:** For a real-feed test, use the destination only as an input to the popup scanner or as a temporary anchor on the local test page. Let PHISHSHIELD intercept the link and display its warning. Do not press Continue anyway, do not open the destination directly, and do not enter credentials.

## 5. Privacy and limitations

Scanned URLs and source-page URLs are stored in local extension storage for recent history. They are not submitted to OpenPhish. The extension downloads the OpenPhish Community Feed itself and caches it locally; the feed refresh interval is 12 hours.

The extension needs access to HTTP and HTTPS sites to intercept standard anchor clicks. It does not scrape page text or submit scanned URLs to a remote analysis service.

Private or loopback IP addresses and non-standard ports may trigger heuristic warnings. A feed miss is not proof that a URL is safe. A LOW_RISK result is not a security certificate, and heuristic results can include false positives.
