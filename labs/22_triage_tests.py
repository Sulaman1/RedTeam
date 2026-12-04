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
