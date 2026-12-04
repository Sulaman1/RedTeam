from pathlib import Path
from html import escape
p=Path('/mnt/data/Advanced_Adversary_Lab_Book/figures')
figs={
 'architecture':('SAFE TWO-ZONE RESEARCH ENVIRONMENT',['Kali analyst','Isolated lab VMs','Synthetic logs / PCAPs','Owned router / VPS']),
 'chain':('ATTACK PATTERN AND VERIFICATION',['Threat precondition','Possible behavior','Independent evidence','Remediation + retest']),
 'wifi':('WIRELESS AUTHENTICATION TRUST',['AP advertises mode','Client selects cipher','SAE / PSK / EAP','PMF and policy checks']),
 'frames':('WIRELESS INCIDENT CORRELATION',['802.11 frame','AP controller log','Client disconnect','RF / PMF context']),
 'callback':('OUTBOUND CONTROL-CHANNEL TRIAGE',['Local application','Outbound socket','Destination policy','Process + network logs']),
 'endpoint':('ENDPOINT MALWARE TRIAGE',['File origin / hash','Process ancestry','Startup / task events','Endpoint verdict']),
 'identity':('ACCOUNT ABUSE EVIDENCE',['Auth / MFA logs','Session configuration','Token permissions','Role / policy result']),
 'external':('PINNED OWNED-HOST TEST',['Written authority','Exact host + pinned IP','Low-rate read-only test','Hash + report']),
 'correlation':('CROSS-LAYER INVESTIGATION',['Wi-Fi / AP event','Identity events','Endpoint events','Timeline + alternatives']),
}
for slug,(label,steps) in figs.items():
    x=['<svg xmlns="http://www.w3.org/2000/svg" width="850" height="169" viewBox="0 0 850 169">',
       '<rect width="850" height="169" rx="12" fill="#f0f6fb"/>',
       f'<text x="24" y="30" font-family="Lato,Arial" font-size="17" font-weight="700" fill="#183e64">{escape(label)}</text>']
    for i,s in enumerate(steps):
        xpos=24+i*208
        x.append(f'<rect x="{xpos}" y="54" width="184" height="74" rx="11" fill="#173c62"/>')
        words=s.split(); lines=[]; line=''
        for wd in words:
            if len(line+' '+wd)>18 and line:lines.append(line);line=wd
            else:line=(line+' '+wd).strip()
        lines.append(line)
        first=88-(len(lines)-1)*9
        for j,txt in enumerate(lines): x.append(f'<text x="{xpos+92}" y="{first+j*18}" text-anchor="middle" font-family="Lato,Arial" font-size="13" font-weight="700" fill="#f5f9fe">{escape(txt)}</text>')
        if i<3:x.append(f'<path d="M {xpos+185} 90 L {xpos+202} 90" stroke="#3186bd" stroke-width="4"/><path d="M {xpos+201} 85 l 6 5 -6 5" fill="none" stroke="#3186bd" stroke-width="3"/>')
    x.append('<text x="24" y="153" font-family="Lato,Arial" font-size="10" fill="#476784">Owned or explicitly authorized targets only; high-risk mechanics use offline evidence.</text></svg>')
    (p/(slug+'.svg')).write_text('\n'.join(x))
print('FIGURES',len(figs))
