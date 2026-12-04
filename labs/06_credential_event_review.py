#!/usr/bin/env python3
"""Read synthetic authentication metadata; no passwords, tokens, or hashes are collected."""
import argparse,json,collections
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/auth_events.json'));a=p.parse_args()
events=json.loads(Path(a.file).read_text())['events'];fails=collections.Counter()
for e in events:
    if e['result']=='denied':fails[e['account']]+=1
    if e.get('mfa')=='absent' and e['result']=='success':print('REVIEW_NO_MFA',e['account'],e['source'])
for name,count in fails.items():
    if count>=3:print('REVIEW_FAILURE_CLUSTER',name,count)
print('No real credential collection or authentication attempts performed.')
