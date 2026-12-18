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
