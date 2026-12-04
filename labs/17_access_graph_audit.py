#!/usr/bin/env python3
"""Audit fictional directory group membership. Never connects to Active Directory."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/fictional_ad.json'));a=p.parse_args()
obj=json.loads(Path(a.file).read_text());assert obj['synthetic'] is True
for name,roles in obj['group_membership'].items():
    if any(r.lower() in ('domain admins','enterprise admins') for r in roles):
        print('REVIEW_PRIVILEGED_IDENTITY:',name,'roles=',','.join(roles))
for r in obj['delegations']:
    if r['permission']=='GenericAll' and r['scope']=='all users':
        print('REVIEW_EXCESSIVE_DELEGATION:',r['principal'])
print('Review outputs against an explicit intended-access baseline.')
