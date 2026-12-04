#!/usr/bin/env python3
"""Offline deauth-event analyzer. This program never transmits 802.11 frames."""
import argparse,csv,collections
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/wireless_events.csv'));a=p.parse_args()
rows=list(csv.DictReader(open(a.file,newline='')))
c=collections.Counter((r['minute'],r['bssid']) for r in rows if r['subtype']=='deauth')
for (minute,bssid),num in sorted(c.items()):
    status='REVIEW_BURST' if num>=4 else 'normal-sample'
    print(minute,bssid,'deauth_frames',num,status)
print('Reminder: capture context and client disconnect evidence are required before claiming an attack.')
