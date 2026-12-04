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
