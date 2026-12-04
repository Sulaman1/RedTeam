from pathlib import Path
import json,csv,textwrap
P=Path('/mnt/data/Advanced_Adversary_Lab_Book');L=P/'labs';F=P/'fixtures'
def w(n,code): (L/n).write_text(textwrap.dedent(code).lstrip(),encoding='utf-8')
w('10_http_readonly.py',r'''
#!/usr/bin/env python3
"""Exactly one HTTPS HEAD to an authorized hostname at an approved pinned IP.
No redirects, credentials, requests to arbitrary targets, or certificate bypass.
"""
import argparse,sys,socket,ssl,http.client
from pathlib import Path
from importlib.machinery import SourceFileLoader
scope=SourceFileLoader('scope',str(Path(__file__).with_name('01_scope_guard.py'))).load_module()
class PinnedTLS(http.client.HTTPSConnection):
    def __init__(self,hostname,pinned_ip):
        super().__init__(hostname,443,timeout=5,context=ssl.create_default_context())
        self.pinned_ip=pinned_ip
    def connect(self):
        raw=socket.create_connection((self.pinned_ip,443),timeout=self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception: raw.close();raise
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('host');a.add_argument('--scope',required=True);args=a.parse_args()
    try:
        ips=scope.validate_target(args.scope,args.host,'headers')
        if len(ips)!=1: raise ValueError('single pinned IP required for this exercise')
        c=PinnedTLS(args.host,ips[0]);c.request('HEAD','/',headers={'User-Agent':'Owned-Host-ReadOnly-Audit/2.0'})
        r=c.getresponse();print('HTTPS status:',r.status,r.reason)
        for k,v in r.getheaders():
            if k.lower() in {'strict-transport-security','content-security-policy','x-content-type-options','server'}:
                print(k+':',v)
        c.close()
    except Exception as exc: sys.exit('DENIED OR FAILED: '+str(exc))
''')
w('13_input_scope_demo.py',r'''
#!/usr/bin/env python3
"""Visible application-scoped input exercise. Never hooks global keys or writes text."""
print('INPUT SCOPE DEMO - type only the word DEMO, no passwords or private data.')
value=input('Type DEMO: ')
if value!='DEMO': print('Unexpected word; no text saved.');raise SystemExit(1)
print('APP_INPUT_EVENT: length=4 category=letters origin=foreground_console')
print('No raw keystrokes were stored and no other programs were observed.')
''')
w('14_proxy_evidence.py',r'''
#!/usr/bin/env python3
"""Compare synthetic trusted-proxy records; does not perform network interception."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_proxy.json'));a=p.parse_args()
rows=json.loads(Path(a.file).read_text())['events']
for row in rows:
    observations=[]
    if row['scheme']=='http': observations.append('PLAINTEXT_APPLICATION_PROTOCOL')
    if row['trusted_proxy'] and row['tls_terminates_at_proxy']: observations.append('AUTHORIZED_TLS_TERMINATION')
    if row['certificate_validation']=='disabled': observations.append('CERTIFICATE_VALIDATION_OFF')
    print(row['id'],','.join(observations) or 'no listed issue')
print('Evidence of a proxy does not, by itself, establish malicious MITM.')
''')
w('15_tls_policy_audit.py',r'''
#!/usr/bin/env python3
"""Offline TLS configuration comparison. No cipher downgrades are attempted."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/tls_policies.json'));a=p.parse_args()
for row in json.loads(Path(a.file).read_text())['servers']:
    issues=[]
    for v in row['versions']:
        if v in ('SSLv3','TLS1.0','TLS1.1'): issues.append('obsolete_protocol_'+v)
    if not row.get('hostname_validation',False):issues.append('no_hostname_validation')
    if not row.get('trusted_chain',False):issues.append('untrusted_chain')
    print(row['name']+': '+(', '.join(issues) if issues else 'listed_checks_pass'))
''')
w('16_static_artifact_review.py',r'''
#!/usr/bin/env python3
"""Read file bytes and metadata without executing. Useful with harmless sample JSON."""
import argparse,hashlib,math,collections
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_specimen.json'));a=p.parse_args()
f=Path(a.file)
if not f.is_file() or f.stat().st_size>2_000_000:raise SystemExit('missing file or size >2MB')
b=f.read_bytes();freq=collections.Counter(b);n=len(b)
entropy=-sum((v/n)*math.log2(v/n) for v in freq.values()) if n else 0.0
print('File name:',f.name,'Size:',n,'SHA256:',hashlib.sha256(b).hexdigest())
print('Shannon entropy:',round(entropy,3),'bits/byte')
print('Entropy and file hashes cannot alone establish maliciousness.')
''')
w('17_access_graph_audit.py',r'''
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
''')
w('18_session_policy_review.py',r'''
#!/usr/bin/env python3
"""Check test cookie attributes; no session values are parsed or captured."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/session_policy.json'));a=p.parse_args()
for row in json.loads(Path(a.file).read_text())['cookies']:
    missing=[k for k in ('Secure','HttpOnly') if not row.get(k,False)]
    if row.get('SameSite') not in ('Strict','Lax'):missing.append('SameSite_requires_review')
    if row.get('max_age_minutes',99999)>240:missing.append('review_long_lifetime')
    print(row['name']+': '+(', '.join(missing) if missing else 'listed_checks_pass'))
''')
w('19_incident_timeline.py',r'''
#!/usr/bin/env python3
"""Create a timestamp-ordered incident timeline from synthetic event metadata."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/case_timeline.json'));a=p.parse_args()
d=json.loads(Path(a.file).read_text());assert d.get('synthetic') is True
for e in sorted(d['events'],key=lambda x:x['timestamp']):
    print(e['timestamp'],e['host'],e['source'],e['event'],'case_id='+e['case'])
print('Timeline correlation is not proof of a causal intrusion chain.')
''')
w('20_parse_80211_pcap.py',r'''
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
''')
w('21_evidence_manifest.py',r'''
#!/usr/bin/env python3
"""Hash a selected local evidence folder; does not recurse into other locations."""
import argparse,hashlib,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('directory',nargs='?',default=str(Path(__file__).parents[1]/'fixtures'));a=p.parse_args()
root=Path(a.directory).resolve()
if not root.is_dir():raise SystemExit('not a directory')
entries=[]
for f in sorted(root.iterdir()):
    if f.is_file() and f.stat().st_size<5_000_000:
        entries.append({'name':f.name,'bytes':f.stat().st_size,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
print(json.dumps({'directory':root.name,'files':entries},indent=2))
''')
w('22_triage_tests.py',r'''
#!/usr/bin/env python3
"""Standalone non-network regression checks across all offline analyzers."""
import subprocess,sys
from pathlib import Path
here=Path(__file__).parent
names=['04_wifi_config_audit.py','05_deauth_capture_analysis.py','06_credential_event_review.py',
       '07_endpoint_event_review.py','08_email_header_review.py','09_file_static_triage.py',
       '11_make_offline_deauth_pcap.py','14_proxy_evidence.py','15_tls_policy_audit.py',
       '16_static_artifact_review.py','17_access_graph_audit.py','18_session_policy_review.py',
       '19_incident_timeline.py','20_parse_80211_pcap.py','21_evidence_manifest.py']
for name in names:
    run=subprocess.run([sys.executable,str(here/name)],capture_output=True,text=True,timeout=10)
    assert run.returncode==0,(name,run.stdout,run.stderr)
    print('PASS',name)
print('PASS',len(names),'offline analyzers')
''')
F.joinpath('synthetic_proxy.json').write_text(json.dumps({'events':[
{'id':'A','scheme':'http','trusted_proxy':True,'tls_terminates_at_proxy':False,'certificate_validation':'enabled'},
{'id':'B','scheme':'https','trusted_proxy':True,'tls_terminates_at_proxy':True,'certificate_validation':'enabled'},
{'id':'C','scheme':'https','trusted_proxy':False,'tls_terminates_at_proxy':False,'certificate_validation':'disabled'}]},indent=2))
F.joinpath('tls_policies.json').write_text(json.dumps({'servers':[
{'name':'legacy-lab','versions':['TLS1.0','TLS1.2'],'hostname_validation':True,'trusted_chain':True},
{'name':'modern-lab','versions':['TLS1.2','TLS1.3'],'hostname_validation':True,'trusted_chain':True},
{'name':'broken-test','versions':['TLS1.3'],'hostname_validation':False,'trusted_chain':False}]},indent=2))
F.joinpath('fictional_ad.json').write_text(json.dumps({'synthetic':True,'group_membership':{'alice':['Employees'],'bob':['Domain Admins'],'svc_build':['Service Accounts']},'delegations':[{'principal':'svc_build','permission':'GenericAll','scope':'all users'}]},indent=2))
F.joinpath('session_policy.json').write_text(json.dumps({'cookies':[
{'name':'lab-session','Secure':False,'HttpOnly':False,'SameSite':'None','max_age_minutes':1440},
{'name':'secure-session','Secure':True,'HttpOnly':True,'SameSite':'Lax','max_age_minutes':30}]},indent=2))
F.joinpath('case_timeline.json').write_text(json.dumps({'synthetic':True,'events':[
{'timestamp':'2026-11-01T08:00:00Z','host':'lab-workstation','source':'auth','event':'test login failures','case':'IR-001'},
{'timestamp':'2026-11-01T08:01:00Z','host':'lab-workstation','source':'endpoint','event':'untrusted process started','case':'IR-001'},
{'timestamp':'2026-11-01T08:02:00Z','host':'lab-workstation','source':'network','event':'unexpected outbound attempt','case':'IR-001'}]},indent=2))
print('Wrote extra safe labs')
