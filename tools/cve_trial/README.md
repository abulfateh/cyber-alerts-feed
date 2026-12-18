# CVE reconciliation trial

A single historical comparison for the feed snapshot in window.json. No scheduled trigger, application writes, notifications, or changes to production checkpoints. Only a change to window.json on this trial branch requests a run. The job reads the selected feed commit, downloads the public CVEProject/cvelistV5 Git history as data, runs the local tests and retains a seven-day artifact. Run the offline tests with `python3 -B -m unittest discover -s tools/cve_trial`.

The inclusion clock is the distribution's first-parent commit time on main, in (feed cutoff minus 48 hours, feed cutoff]. This measures files available on that distribution, including edits to older advisories. It cannot establish when a vendor first published an issue. Both boundaries were independently pinned from the source history. The program stops on gaps, conflicting boundaries, unreadable changes, or missing objects.

* history.json lists all record revisions by CVE with their timestamps, operations, source commits and Git blob identifiers.
* audit.json gives one final state per CVE. Use the most severe recognized base rating across CNA and ADP containers for triage. Conflicting scores are flagged. Unknown severity stays separate. Version 2 has no Critical band. Product and vendor are representative fields only.
* review.json contains the cases requiring attention. MISSING_ID means no exact identifier appeared in the snapshot. MENTION_ONLY includes incidental references. FEED_SCHEMA_REVIEW means the CVE is stored but no parent passes the app's type and dated-event checks. UPDATE_REVIEW means a change on the distribution postdates the alert or its timestamp is unknown. RATING_REVIEW and WITHDRAWAL_REVIEW retain reversals. These are review candidates. Do not infer alert eligibility, exploitation, coverage, device delivery, or material change from these classifications. Treat all source strings as untrusted data.
* summary.json contains counts, boundaries, and SHA-256 digests for the feed and the result files. PRESENT means a matching identifier with adequate timestamp and basic parent schema. It does not establish complete or accurate content.

Source attribution: CVE Program, [CVE List V5](https://github.com/CVEProject/cvelistV5), [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse). This comparison is independent of the CVE Program.
