#!/usr/bin/env python3
"""Write an OFFLINE 802.11 training pcap. The file is never transmitted on Wi-Fi."""
import struct
from pathlib import Path
out=Path(__file__).parents[1]/'fixtures/synthetic_deauth.pcap'
# PCAP little-endian; linktype 127 = IEEE802_11_RADIOTAP
hdr=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,127)
rt=bytes.fromhex('0000080000000000')
# 802.11 deauthentication management frame, synthetic test MACs, reason 7
frame=bytes.fromhex('c00000000200000000010200000000020200000000030000000700')
with out.open('wb') as f:
    f.write(hdr)
    for i in range(6):
        f.write(struct.pack('<IIII',1700000000+i//3,i*1000,len(rt)+len(frame),len(rt)+len(frame)))
        f.write(rt+frame)
print('WROTE',out,'frames',6,'OFFLINE ONLY')
