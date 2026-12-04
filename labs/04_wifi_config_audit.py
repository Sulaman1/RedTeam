#!/usr/bin/env python3
"""Offline review of router configuration exported by the owner. No Wi-Fi packets transmitted."""
import argparse,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/wifi_routers.json'));a=p.parse_args()
for ap in json.loads(Path(a.file).read_text())['access_points']:
    findings=[];mode=ap.get('security','').upper(); cipher=ap.get('cipher','').upper()
    if mode in ('OPEN','WEP','WPA-PSK'):findings.append('replace legacy/open authentication')
    if 'TKIP' in cipher:findings.append('disable TKIP')
    if ap.get('wps_enabled'):findings.append('disable WPS where possible')
    if ap.get('pmf')=='disabled':findings.append('enable protected management frames')
    if 'WPA3' in mode and ap.get('pmf')!='required':findings.append('verify PMF policy / transition behavior')
    if 'ENTERPRISE' in mode and not ap.get('certificate_validation',False):findings.append('verify client EAP server-certificate validation')
    if not findings:findings.append('no listed policy issues; verify router firmware and client compatibility')
    print(ap['ssid']+': '+('; '.join(findings)))
