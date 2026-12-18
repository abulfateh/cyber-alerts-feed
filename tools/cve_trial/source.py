"""Read CVE List V5 as data from an isolated bare repository. No checkout."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess

UPSTREAM = 'https://github.com/CVEProject/cvelistV5.git'
CVEFILE = re.compile(rb'cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,})\.json')
SHA = re.compile(r'[0-9a-f]{40}')
ZERO = '0' * 40


def require(condition, message):
    if not condition:
        raise ValueError(message)


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace('+00:00', 'Z')


def git(repo, *args, data=None, timeout=180):
    return subprocess.run(['git', '-C', str(repo), *args], input=data,
                          stdout=subprocess.PIPE, check=True, timeout=timeout).stdout


def acquire(repo, start):
    Path(repo).mkdir()
    git(repo, 'init', '-q', '--bare')
    git(repo, 'remote', 'add', 'origin', UPSTREAM)
    git(repo, 'config', 'remote.origin.promisor', 'true')
    git(repo, 'config', 'remote.origin.partialclonefilter', 'blob:none')
    git(repo, 'fetch', '-q', '--no-tags', '--no-recurse-submodules', '--filter=blob:none',
        '--shallow-since=' + iso(start - 86400), 'origin', '+refs/heads/main:refs/remotes/origin/main',
        timeout=270)


def changes(repo, start, end, base, tip):
    """Select a contiguous first-parent interval and verify both ends independently."""
    require(SHA.fullmatch(base) and SHA.fullmatch(tip), 'Invalid boundaries')
    ids = git(repo, 'rev-list', '--first-parent', '--timestamp', 'refs/remotes/origin/main').splitlines()
    history = [(int(line.split()[0]), line.split()[1].decode()) for line in ids]
    require(history and history[0][0] > end and history[-1][0] <= start,
            'History does not surround the requested window')
    window = [(t, s) for t, s in reversed(history) if start < t <= end]
    require(next(s for t, s in history if t <= start) == base and window and window[-1][1] == tip,
            'Source boundary mismatch')
    raw = git(repo, 'log', '--first-parent', '--diff-merges=first-parent', '--reverse',
              '--no-renames', '--no-ext-diff', '--no-textconv', '--no-abbrev', '--raw',
              '--format=@%H', base+'..'+tip, '--')
    revisions = {}
    seen = []
    stats = Counter()
    moments = dict((s, t) for t, s in window)
    for line in raw.splitlines():
        if line.startswith(b'@'):
            commit = line[1:].decode()
            seen.append(commit)
            continue
        if not line:
            continue
        meta, path = line.split(b'\t', 1)
        match = CVEFILE.fullmatch(path)
        if not match:
            require(b'CVE-' not in path, 'Unrecognized CVE path')
            continue
        oldmode, newmode, old, new, op = meta.decode().split()
        require(op in {'A', 'M', 'D'} and newmode in {'100644', '100755', '000000'}, 'Unexpected change type')
        cid = match.group(1).decode()
        require(path.decode() == 'cves/'+cid[4:8]+'/'+cid[9:-3]+'xxx/'+cid+'.json', 'Path mismatch')
        require(SHA.fullmatch(new) and ((new == ZERO) == (op == 'D')), 'Invalid blob')
        versions = revisions.setdefault(cid, [])
        require(not versions or versions[-1]['oid'] == old, 'Noncontiguous record history')
        versions.append(dict(oid=new, at=iso(moments[commit]), op=op, commit=commit))
        stats[op] += 1
    require(seen == [s for _,s in window], 'Missing or reordered commits')
    require(revisions, 'Unexpected empty distribution window')
    return revisions, dict(commits=len(window), first_commit=window[0][1], last_commit=tip,
                           predecessor=base, first_time=iso(window[0][0]), last_time=iso(window[-1][0]),
                           operations=dict(stats), unique_ids=len(revisions))


def blobs(repo, revisions, prefetch=True):
    """Batch fetch required objects only. No external URLs from the records."""
    keys = sorted({v['oid'] for changes in revisions.values() for v in changes if v['oid'] != ZERO})
    print('Revision payloads:', len(keys), flush=True)
    if prefetch:
        for offset in range(0, len(keys), 1800):
            want = ''.join(key+'\n' for key in keys[offset:offset+1800]).encode()
            git(repo, 'fetch', '-q', '--no-tags', '--no-write-fetch-head', '--no-recurse-submodules',
                '--filter=blob:none', '--stdin', 'origin', data=want)
    records = {}
    for offset in range(0, len(keys), 160):
        chunk = keys[offset:offset+160]
        raw = git(repo, '--no-lazy-fetch', 'cat-file', '--batch',
                  data=''.join(k+'\n' for k in chunk).encode())
        pos = 0
        for key in chunk:
            eol = raw.index(b'\n', pos)
            oid, kind, size = raw[pos:eol].decode().split()
            require(oid == key and kind == 'blob' and 0 < int(size) <= 12_000_000, 'Invalid CVE object')
            pos = eol + 1
            records[key] = json.loads(raw[pos:pos+int(size)])
            pos += int(size) + 1
        require(pos == len(raw), 'Unexpected batch size')
    return records
