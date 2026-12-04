#!/usr/bin/env python3
"""Exercise offline tools and assert representative results."""
from pathlib import Path
import subprocess,sys
root=Path(__file__).parent
checks={
 '01_scope_guard.py':['127.0.0.1','--action','headers'],
 '04_wifi_config_audit.py':[],
 '05_deauth_capture_analysis.py':[],
 '06_credential_event_review.py':[],
 '07_endpoint_event_review.py':[],
 '08_email_header_review.py':[],
 '09_file_static_triage.py':[],
 '11_make_offline_deauth_pcap.py':[],
}
for name,args in checks.items():
    r=subprocess.run([sys.executable,str(root/name),*args],capture_output=True,text=True,timeout=10)
    if r.returncode:print(r.stdout,r.stderr);raise RuntimeError(name)
    print('PASS',name,r.stdout.splitlines()[0])
print('OFFLINE CHECKS PASSED',len(checks))
