#!/usr/bin/env python3
"""Read synthetic radiotap PCAP and count deauthentication frames. Never transmits."""
import struct,argparse,collections
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_deauth.pcap'));a=p.parse_args()
b=Path(a.file).read_bytes()
if len(b)<24:raise SystemExit('short capture')
magic=b[:4];endian='<' if magic==bytes.fromhex('d4c3b2a1') else '>' if magic==bytes.fromhex('a1b2c3d4') else None
if endian is None:raise SystemExit('invalid PCAP magic')
linktype=struct.unpack(endian+'I',b[20:24])[0]
if linktype!=127:raise SystemExit('only radiotap training captures supported')
pos=24;counts=collections.Counter()
while pos+16<=len(b):
    ts_sec,ts_usec,caplen,origlen=struct.unpack(endian+'IIII',b[pos:pos+16]);pos+=16
    if caplen>65535 or pos+caplen>len(b):raise SystemExit('bad packet length')
    pkt=b[pos:pos+caplen];pos+=caplen
    if len(pkt)<12:continue
    rtlen=struct.unpack('<H',pkt[2:4])[0]
    if rtlen+2>len(pkt):continue
    fc=struct.unpack('<H',pkt[rtlen:rtlen+2])[0];type_=(fc>>2)&3;subtype=(fc>>4)&15
    if type_==0 and subtype==12:counts['deauthentication']+=1
    elif type_==0 and subtype==10:counts['disassociation']+=1
    else:counts['other']+=1
print('Synthetic 802.11 counts:',dict(counts))
print('Frame count alone cannot prove spoofing; inspect BSSID, reason codes, timing, PMF and radio context.')
