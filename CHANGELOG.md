# Changelog`n`n## 1.1.1 — 18 December 2026`n`n- Corrected a malformed ellipsis character in the content-script status message.`n- Rechecked extension files, tests, and the browser release package.

## 1.1.0 — 18 December 2026

- Added local caching and periodic refresh of the OpenPhish Community Feed.
- Added exact URL matching against the cached feed; exact matches are shown as HIGH_RISK.
- Added feed availability and refresh information to the popup.
- Kept URL analysis and scan history local; scanned URLs are not sent to a remote analysis service.
- Added feed parser and exact-match regression tests.
- Improved warning-page recovery so a warning tab closes when there is no previous page.
- Clarified Microsoft Edge and Google Chrome desktop support and installation steps.
- Fixed malformed ellipsis text in browser UI strings.
