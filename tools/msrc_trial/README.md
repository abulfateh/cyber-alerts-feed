# MSRC coverage trial

This branch evaluates publication and revision metadata from Microsoft's public [CVRF index](https://api.msrc.microsoft.com/cvrf/v3.0/updates), [VEX index](https://msrc.microsoft.com/csaf/vex/changes.csv) and [advisory index](https://msrc.microsoft.com/csaf/advisories/changes.csv). It uses a fixed inclusive UTC window from 2026-12-17 00:00:00 through 2026-12-18 09:35:04.807. The indexes are snapshots from the first successful reads. Later document downloads can contain revisions after the cutoff. The parser checks every history entry and filters by its own time.

The workflow has read-only repository access, no production secrets, no schedule and no publication step. It runs only on pushes changing `tools/msrc_trial/request.txt` on `trial/msrc-coverage-20261218`. Keep it on that branch.

## Running a continuation

Inspect the most recent report, including any server cooldown. To resume a saved trial, change the label on the third line of `request.txt` in a new commit on the trial branch. The first line is `collect` and the second is a maximum of 1–250 document requests. One worker issues serial requests with at least 1.5 seconds between starts. The collection step has an eight-minute soft budget and a ten-minute hard timeout.

The workflow restores the most recent trial cache. A missing prior snapshot stops a continuation before network access. GitHub caches are temporary. Preserve the run artifacts for review. If a cache expires, review the last artifacts and any rate limit before authorizing a new snapshot. Never use this trial's state as a production checkpoint.

The client stops on HTTP 429 or 503. It saves the server's Retry-After deadline or a conservative fallback of 15 minutes. A continuation respects that state. Documents that fail twice stay open and are held out of automatic retries. Do not loop on errors. Inspect failures before continuing. The collector validates identities, timestamps and the end of each downloaded document before recording progress.

## Reading results

* `report.json` summarizes completed documents, controls, failed requests and open work. A successful Actions job can produce a partial result.
* `documents.json` contains per-source counts, digests and in-window revision metadata. The trial discards the response bodies.
* `revisions.json` groups candidate evidence by identifier, normalized UTC timestamp and version. Documented legacy versions allow an additional numbering scheme. All evidence paths stay attached to the group. Conflicts require review.
* `unmatched.json` lists exact index timestamps without corresponding document evidence.
* `outstanding.json` lists queued documents still needing verification. The queue includes extra paths for the same identifier, documents changed after cutoff and suspicious month dates.
* `snapshot.json` records index checksums, capture times, failures and any cooldown.

An exact timestamp match is a prioritization aid. It cannot establish identical contents or the need for an alert. A drained queue only describes these sources and this fixed window. Full Security Update Guide coverage, older gaps, materiality, publication and notification delivery are outside this experiment.

Run offline tests from the repository root with Python 3.11 or newer.

```sh
python3 -B -m unittest discover -s tools/msrc_trial -v
```

## Exception review and incremental trial

The audit mode checks the original snapshot against `baseline.sha256`. It reads the anomalous months from Microsoft in XML and JSON and compares conflicting version histories across CVRF and VEX. The raw evidence is retained. The reviewed alias applies only to the matching source, identifier, UTC time and version labels. A document with no readable rows and anomalous dates stays in the historical exception register. Its contents cannot establish historical coverage.

For incremental tests, use `incremental` on the first line, a cap of 1–200 documents per batch on the second and a new trial label on the third. A label starting with `live-control-` also tests one simulated omission in memory before the scan. That test withholds a known revision and an index path, then reads a real monthly file and related VEX document from Microsoft. Those reads count separately from the live delta. The control cannot move a cursor or create an alert.

Each fresh delta compares three full indexes against the last completed trial snapshot, looks back one hour and follows related paths. New paths, changed dates and dates beyond the cutoff all trigger review. The first scan starts at the fixed window's end. If work exceeds the cap, a separate cache retains the frozen indexes, cutoff and successful reads. A continuation finishes that scope before the next fresh scan. Missing paths, unmatched index dates and conflicting revisions block completion. A completed trial cursor advances only the trial. Verify continuity by matching the previous cutoff to the preceding successful run. A lost cache can break continuity.

* `incremental.json` records wall time, requests, the optional control and four overlapping replays. Replay counts must be read separately. Each replay uses the frozen final indexes and cached histories with later rows withheld from the starting state. It compares the delta with all eligible reference rows and their provenance. No historical index snapshots or busy-period network timings are implied.
* `canonical.json` contains the reviewed reference, while `delta.json` contains added keys and evidence changes in this scan. They are publication and revision metadata. Alert eligibility is evaluated outside this experiment.
* `review.json`, `review-queue.json`, `reads.json` and `pending.json` provide audit details and open issues. A successful delta can coexist with unverified historical coverage. A silent edit without any change in the consulted indexes or a related path can escape a delta. Reconciliation against independent sources and periodic full checks remain necessary before adoption.

## Parallel comparison

The shadow mode reads an isolated checkout of the public feed. Its own comparison ledger is separate from the incremental cursor, the original monitoring task and the feed. It records a new interval through the earlier of the MSRC cutoff and the public feed timestamp. The first comparison starts after the baseline cutoff. A stale or malformed snapshot cannot advance the comparison. Repeated snapshots do not count as additional evidence.

The artifact includes the two cutoffs, feed commit, feed digest, a window comparison, a cumulative comparison and up to 48 recent interval summaries. These compare CVE and advisory identifiers for Microsoft vulnerability publications with candidate revision metadata. The event publication time is distinct from the time of the MSRC revision. No private execution logs are imported. Unmatched IDs can reflect timing, editorial criteria or scope. Review the underlying evidence before classifying a difference as a missed alert. The parallel process has no write access to the repository and cannot issue notifications.

The comparison on the default branch pins this reader to a reviewed commit. Changes to alerts.json trigger a comparison. The hourly timer remains a fallback. Workflow edits also trigger a deployment check. All three share one concurrency group and the same cache. Repository contents are read-only. A missing cache stops the job before fetching. The original deployment seed is never automatically replayed after initialization.

Before opening a network client the reader compares the feed timestamp, file digest and scan cutoff against the latest completed interval. A duplicate or a superseded snapshot produces a skip record and adds no interval. A same-time feed correction reuses the last interval and cached evidence. A pending batch is resumed before claiming any newer interval. On an error the public comparison cursor stays in place. Only a completed comparison for a fresh snapshot adds an interval. Run success alone is insufficient to count one. A gateway error (502 or 504) without a server deadline permits one retry after 15 seconds in the whole scan. Rate limits, explicit retry deadlines and service unavailability stop the scan. Failed scans never count as compared intervals.
