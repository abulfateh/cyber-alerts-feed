"""A bounded read-only CVE reconciliation. No network writes or publishing."""
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile

from feed_join import build_index
from source import acquire, changes, blobs, ZERO, require, iso
from ratings import rate

ELEVATED = {'CRITICAL', 'HIGH'}


def epoch(value):
    t = datetime.fromisoformat(value)
    require(t.tzinfo is not None, 'Naive timestamp')
    return t.timestamp()


def join(history, payloads, feed):
    owners, mentions = build_index(feed)
    # Match the app's parent type gate and require a routable, dated event.
    def accepts(event):
        try:
            return bool(isinstance(event.get("id"), str) and event["id"].strip()
                        and epoch(event.get("reported_at")) > 0)
        except (ValueError, TypeError):
            return False
    routable = {i["id"] for i in feed["items"] if i.get("type") == "vulnerability"
                and any(accepts(e) for e in i.get("events", []))}
    rows = []
    for cid, revisions in sorted(history.items()):
        elevated = False
        for ver in revisions:
            if ver['oid'] == ZERO:
                state, rating = 'DELETED', rate({})
                continue
            obj = payloads[ver['oid']]
            meta = obj['cveMetadata']
            require(meta['cveId'] == cid, 'Mismatched CVE record')
            state = meta['state']
            require(state in ('PUBLISHED','REJECTED','RESERVED'), 'Unknown state')
            rating = rate(obj) if state == 'PUBLISHED' else rate({})
            elevated |= rating['level'] in ELEVATED
        first, last = revisions[0], revisions[-1]
        hit = owners.get(cid)
        if state != 'PUBLISHED':
            status = 'WITHDRAWAL_REVIEW' if hit else 'INACTIVE'
        elif rating['level'] not in ELEVATED:
            status = 'RATING_REVIEW' if elevated else ('UNSCORED' if rating['level']=='UNKNOWN' else 'LOWER')
        elif not hit:
            status = 'MENTION_ONLY' if cid in mentions else 'MISSING_ID'
        elif not routable.intersection(hit['items']):
            status = 'FEED_SCHEMA_REVIEW'
        elif not hit['last_at'] or epoch(last['at']) > epoch(hit['last_at']):
            status = 'UPDATE_REVIEW'
        else:
            status = 'PRESENT'
        rows.append(dict(cve=cid, state=state, status=status, change='NEW' if any(
            r['op']=='A' for r in revisions) else 'UPDATED', first_change=first['at'],
            last_change=last['at'], version_count=len(revisions), blob=last['oid'],
            **rating, match=hit))
    return rows


def build(rows):
    queue = [r for r in rows if r['status'] not in ('PRESENT','INACTIVE','UNSCORED','LOWER')]
    queue.sort(key=lambda r:(r['level']!='CRITICAL',r['level']!='HIGH',
                             r['status']!='MISSING_ID',-(r['score'] or 0),r['cve']))
    levels = {}
    for level in sorted(ELEVATED):
        chosen = [r for r in rows if r['level']==level and r['state']=='PUBLISHED']
        levels[level] = dict(total=len(chosen), new=sum(r['change']=='NEW' for r in chosen),
                             updated=sum(r['change']=='UPDATED' for r in chosen),
                             statuses=dict(Counter(r['status'] for r in chosen)))
    require(len({row['cve'] for row in rows}) == len(rows), 'Duplicate records')
    return queue, dict(levels=levels, by_status=dict(Counter(r['status'] for r in rows)),
                       by_change=dict(Counter(r['change'] for r in rows)),
                       rating_disagreements=sum(r['conflict'] for r in rows), review_count=len(queue))


def write(root, name, data):
    raw = (json.dumps(data, separators=(',',':'), sort_keys=True, allow_nan=False)+'\n').encode()
    (root/name).write_bytes(raw)
    return sha256(raw).hexdigest()


def main():
    cfg = json.loads(Path(__file__).with_name('window.json').read_text())
    require(os.environ['FEED_SHA'] == cfg['feed_sha'], 'Unexpected feed commit')
    raw = Path('published/alerts.json').read_bytes()
    feed = json.loads(raw)
    checked = feed['monitoring_health']['checked_at']
    require(checked == cfg['cutoff'], 'Unexpected feed cutoff')
    end = epoch(checked)
    start = end - 48*3600
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)/'v5.git'
        acquire(repo, start)
        versions, bounds = changes(repo, start, end, cfg['cve_before'], cfg['cve_until'])
        print('Window evidence:', bounds, flush=True)
        rows = join(versions, blobs(repo, versions), feed)
    queue, counts = build(rows)
    require(len(rows) == bounds['unique_ids'] and sum(bounds['operations'].values()) ==
            sum(r['version_count'] for r in rows), 'Audit mismatch')
    result = Path('cve-results')
    result.mkdir()
    hashes = {name:write(result, name, data) for name,data in [
        ('audit.json', rows), ('review.json', queue), ('history.json', versions)]}
    summary = dict(credit="CVE List V5, CVE Program, https://www.cve.org/Legal/TermsOfUse",
                   mode='historical-read-only', source='CVEProject/cvelistV5 main first-parent commit time',
                   start_exclusive=iso(start), end_inclusive=checked, source_bounds=bounds,
                   feed_sha=cfg['feed_sha'], feed_digest=sha256(raw).hexdigest(), hashes=hashes,
                   feed_items=len(feed['items']), **counts)
    write(result, 'summary.json', summary)
    print('RECONCILED', json.dumps(summary, sort_keys=True))


if __name__ == '__main__':
    main()
