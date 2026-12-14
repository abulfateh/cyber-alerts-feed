# Cyber Alerts — optimization review

**Status**: isolated candidate; this branch does not deploy GitHub Pages. Production notifications, archived data, routes, filters, registration and backend settings remain unchanged.
**Baseline**: `f22def2ce815035b54e1667ac0c36fe402e1257f`.

## Changes
- Search appears before filters; Push settings are reachable above the result list and visibly separate from browsing filters. Added keyboard skip link, proper grouped touch targets and clear search.
- Report history is constructed only when expanded, and open histories stay open when refreshing the feed. Search waits 130 ms after typing; explicit clear still happens immediately.
- The first-load error has a retry action. A failed refresh keeps the last successful data and calls out the stale view. No local push settings or archive schema changes.

## Verification
- Isolated Chromium with synthetic fixtures at 320×568, 390×844, 740×360, and 1200×850. Checked no horizontal overflow, search by CVE, keyboard skip and clear focus, News, vendor filters, reset, report history and open-history preservation, unsafe source-link rejection, cold-load retry and failed refresh with retained results.
- Same fixture and first 24 cards: initial hidden report sections went from 92 to zero; opening a four-report card rendered its four reports. This is a DOM construction count, not a device battery, load speed, or Core Web Vitals claim.
- Verified the push controls render; requests were stubbed and no device was enrolled or sent a push. No physical iPhone test or full accessibility conformance audit was performed.
- Post-test source review found changes localized to the dashboard HTML. No dependencies, data migrations, deployed Worker adjustments, or automatic publishing.

## Rollback and deployment
Production still uses the baseline or its independently maintained current revision. Use this branch only as a tested candidate. If deploying later, compare against the then-current main, merge only the reviewed dashboard changes, verify in GitHub Pages, and roll back by reverting only the merge commit if necessary.
