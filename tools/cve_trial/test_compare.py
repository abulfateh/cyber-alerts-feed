from pathlib import Path
import tempfile
import unittest
import os
from unittest.mock import patch
import json
from source import changes, blobs, git
from compare import join, build, epoch

CID = 'CVE-2026-143945'
T = '2026-12-17T18:44:54Z'
EMPTY = {'items':[]}


def record(score):
    return {'cveMetadata': {'cveId':CID,'state':'PUBLISHED'},'containers':{
        'cna':{'metrics':[{'cvssV3_0':{'baseScore':score}}]}}}


def example(feed, score=9.8):
    changeset = {CID:[{'oid':'a','op':'A','at':T},{'oid':'b','op':'M','at':T}]}
    return join(changeset,{'a':record(9.8),'b':record(score)},feed)


class Reconcile(unittest.TestCase):
    def test_missing_once_and_suppression(self):
        q, r = build(example(EMPTY))
        self.assertEqual(len(q),1)
        self.assertEqual(q[0]['status'],'MISSING_ID')
        self.assertEqual(r['levels']['CRITICAL']['new'],1)
        item = dict(id='one',cves=[CID],first_reported_at=T,updated_at=T,
                    type='Vulnerability Alert',events=[{'id':'evt1','reported_at':T}])
        self.assertEqual(example({'items':[item]})[0]['status'],'FEED_SCHEMA_REVIEW')
        item['type']='vulnerability'
        self.assertEqual(build(example({'items':[item]}))[0],[])
        item['updated_at']='2026-12-16T08:00:00Z'
        self.assertEqual(example({'items':[item]})[0]['status'],'UPDATE_REVIEW')

    def test_notices(self):
        self.assertEqual(example({'items':[dict(id='news',title=CID)]})[0]['status'],'MENTION_ONLY')
        self.assertEqual(example(EMPTY,3.9)[0]['status'],'RATING_REVIEW')

    def test_timebox(self):
        with tempfile.TemporaryDirectory() as tmp:
            git(tmp,'init','-q')
            git(tmp,'config','user.email','fixture@example.invalid')
            git(tmp,'config','user.name','fixture')
            folder = Path(tmp)/'cves/2026/143xxx'
            folder.mkdir(parents=True)
            def commit(hour,score):
                (folder/(CID+'.json')).write_text(json.dumps(record(score)))
                git(tmp,'add','.')
                stamp = '2026-12-17T%02d:00:00Z' % hour
                with patch.dict(os.environ,{'GIT_AUTHOR_DATE':stamp,'GIT_COMMITTER_DATE':stamp}):
                    git(tmp,'commit','-q','-m','fixture')
                return git(tmp,'rev-parse','HEAD').decode().strip()
            base=commit(16,6)
            commit(17,8)
            tip=commit(18,9.8)
            later=commit(19,2)
            git(tmp,'update-ref','refs/remotes/origin/main',later)
            start, end = epoch('2026-12-17T16:00:00Z'),epoch(T)
            v, audit=changes(tmp,start,end,base,tip)
            self.assertEqual(audit['commits'],2)
            self.assertEqual(join(v,blobs(tmp,v,False),EMPTY)[0]['score'],9.8)
            with self.assertRaises(ValueError):
                changes(tmp,start,end,base,later)
