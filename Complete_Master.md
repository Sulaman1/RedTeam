---
title: Advanced Adversary Techniques - Real-System & Isolated Lab Playbook
subtitle: Seventy realistic attack patterns, authorized live checks, controlled simulations, and detailed command references
author: Red Team Engineering Companion Library
date: 4 December 2026
lang: en
---

# Advanced Adversary Techniques: The Practical Lab Book

**A technical, step-by-step reference for Kali Linux, Windows, owned wireless networks and explicitly approved external computers.** This is a standalone companion to the previous Red Team Engineering and OSI Attack Atlas textbooks. Its scope is deliberately specific: reverse-shell architecture; outbound control channels; WEP/WPA/WPA2/WPA3 security; 802.11 deauthentication evidence; man-in-the-middle risks; stealth malware and Trojans; keylogging; credential access; external infrastructure; and incident correlation.

**This edition:** 70 threat scenarios, 22 guided practical labs, 22+ included Python scripts, nine compact diagrams, 14 cheat-sheet sections, a multi-layer assessment, and a practical answer key. All Python lab programs require only the standard library for their offline core. Wireshark/tshark, Nmap, Aircrack-ng, PowerShell, Sysmon and SSH are used where the OS/hardware supports them.

> **Limits of the practical exercises:** This book does not distribute executable stealth malware, covert keystroke collectors, password-stealing tools, weaponized reverse-shell payloads, wireless deauthentication transmitters, or procedures to compromise arbitrary remote hosts. These behaviors are investigated with safe code primitives, synthetic logs, offline PCAPs, forensic tests and controlled owned-host checks. An attack's mechanism, preconditions, likely observations and preventive controls are still covered. Do not deploy intentionally vulnerable training systems to the open Internet.

![Safe two-zone lab architecture](figures/architecture.svg)

## How to study the book

Work in this order: (1) foundations and source verification; (2) Wi-Fi protocol and management-frame analysis; (3) remote connection architecture; (4) endpoint and malware triage; (5) input and credential security; (6) owned external-host assessment; (7) correlated incidents. Every scenario has a **precondition**, **possible attack behavior**, **authorized reproduction or inspection**, **confirming or limiting evidence**, and **fix/retest**. The detailed exercises, which are cross-referenced by filename, follow the scenario catalogue. The printable cheat sheets can be carried separately.

## The real-world distinction: capability versus authority

In security engineering, an Internet-exposed system is not automatically a permitted target. A machine you own or operate can be tested only within its actual scope; a hosted provider's infrastructure and other tenants remain outside it. An assigned training VM is a valid target only under the platform's specific rules. Wireless channels are shared with nearby devices: ownership of your router does not authorize interrupting neighbors or observing their private traffic.

**A complete evidence standard:** write down the test purpose, authority, system identity, UTC time, baseline behavior, exact bounded action, captured evidence, alternative explanations, impact, remediation, retest and cleanup. Never put passwords, full session tokens, private keys, or sensitive user content into shared reports. The guide follows the planning and technical-assessment principles of NIST SP 800-115 and uses MITRE ATT&CK behavior categories for comparison.

# Module 1 - Kali Linux foundation, scope and safe architecture

## 1.1 Install and verify the analyst toolchain

On an up-to-date Kali Linux machine, install the following where packages are available. Replace package names only after checking `apt search`; distribution variants differ.

```bash
sudo apt update
sudo apt install -y python3 python3-venv git curl jq \
  dnsutils openssh-client nmap wireshark tshark tcpdump \
  iw network-manager aircrack-ng file binutils \
  gcc gdb yara

python3 --version
nmap --version
command -v tshark && command -v iw
```

Do not run every lab as root. Use normal user permissions for Python offline analyzers. Only packet observation or system inventory tasks that genuinely require elevation should use it. Do not install a suspicious sample, disable antivirus, change production Wi-Fi policy, or run a packet transmitter simply to see what happens.

## 1.2 Two lab networks, not one

**Zone A (isolated experiments):** Kali host, disposable Ubuntu and Windows guests, synthetic packet captures and fake accounts. For intentionally vulnerable components, use VirtualBox *Internal Network* or a comparably isolated virtual switch with no bridged uplink. Record snapshots and avoid shared folders containing real secrets.

**Zone B (authorized systems):** your router under administrative control, an owned Windows/Linux machine, and an Internet-facing VPS you administer. Tests here are read-only or minimally invasive: inventory, approved low-rate service checks, TLS validation, firewall review, log collection and configuration audit. Never publish the intentionally vulnerable Zone A guest to Zone B.

## 1.3 The authorization file is an engineering control

The included `labs/01_scope_guard.py` checks a hostname against an explicit action list and its current resolved IPs against approved pinned IPs. The default fixture permits only `127.0.0.1`. Running it against a random public IP will reject the request. Example:

```bash
python3 labs/01_scope_guard.py 127.0.0.1 --action headers
python3 labs/01_scope_guard.py 203.0.113.99 --action ports
```

The second test is expected to fail: `203.0.113.0/24` is documentation address space, not an available training target. A scope file is an additional guard, not a replacement for actual permission. For any remote domain, edit a **private copy** of `fixtures/scope_remote_TEMPLATE.json` with the currently approved exact name, real IP, ports, purpose and operator record. Validate changes in the provider control panel and stop if DNS no longer matches.

## 1.4 Read the security boundaries, not just the tools

A port being open is not a vulnerability. A TLS certificate being valid does not guarantee that the web application enforces authorization. An ARP change is not automatically poisoning. A high-entropy file is not automatically malware. A callback is not automatically a reverse shell. An authentication failure cluster is not proof of credential theft. The goal is to distinguish **conditions**, **behavior**, **evidence** and **attribution**. Treat a scenario as confirmed only when its unique preconditions and observable result are supported.

![Precondition, action, evidence and retest](figures/chain.svg)

# Module 2 - Wi-Fi security across WEP, WPA, WPA2 and WPA3

## 2.1 Four different security concepts

Wi-Fi security uses multiple mechanisms, and they should not be conflated. **Authentication** identifies whether a client is allowed to associate. **Key establishment** derives keys used for the connection. **Data confidentiality/integrity** protects traffic between station and AP. **Management-frame protection** protects selected control frames, where supported. Enterprise WLANs add authentication infrastructure, certificates, identity policy and sometimes client certificates.

| Protocol or feature | What matters in an assessment | Common mistake |
|---|---|---|
| Open / legacy WEP | No modern acceptable WLAN protection | Treating an obsolete cipher as acceptable because a password exists |
| WPA / TKIP | Legacy compatibility and weak policy | Retaining it for one old client on the main SSID |
| WPA2-Personal / AES-CCMP | Unique passphrase, CCMP, WPS off, firmware | Assuming a strong passphrase compensates for guest-LAN exposure |
| WPA2-Enterprise / 802.1X | EAP method, certificate validation, RADIUS trust | Clients accept the wrong authentication server |
| WPA3-Personal / SAE | SAE, client negotiation, PMF requirements | Assuming mixed transition mode means every client used WPA3 |
| WPA3-Enterprise | Managed trust chain and strong security policy | Unmanaged legacy 802.1X client profile |
| PMF / 802.11w | Protection of applicable management frames | Assuming PMF prevents every kind of RF disruption |
| WPS / Easy Connect | Onboarding policy and configuration | Leaving unnecessary WPS PIN enrollment enabled |

**PMF limitations:** protected management frames can make certain forged management-frame disruptions substantially harder, but they do not eliminate RF interference, AP firmware bugs, faulty roaming, or high-level account compromise. WPA3 supports stronger modern configurations, but enterprise policy, certificate trust and user-device setup remain important.

![Wireless trust decisions](figures/wifi.svg)

## 2.2 Inspect your own Wi-Fi configuration from Kali

```bash
# Find interface names and connection state
ip -br link
nmcli device status

# Read nearby SSID security advertisements; do not connect to unknown networks
nmcli -f IN-USE,SSID,SECURITY,CHAN,SIGNAL device wifi list

# Inspect driver and hardware capabilities
iw dev
sudo iw list | less

# Learn which aircrack-ng tools are present without transmitting frames
aircrack-ng --help | head -30
airmon-ng
```

The SSID and radio advertisements do not reveal a router's complete security policy. To confirm WPS, PMF enforcement and Enterprise certificate configuration, use the owner administration page and client profile. Never print or paste the Wi-Fi passphrase into a report or command history. `labs/04_wifi_config_audit.py` works with an invented router export and teaches the same review logic without handling real credentials.

## 2.3 WPA2 and WPA3 assessment workflow

1. Identify the **owned** AP model, firmware and SSID(s). Take a read-only screenshot of the security mode and cipher setting.
2. Check whether it advertises mixed WPA2/WPA3 transition mode and identify clients that negotiate each mode from the administrator's own logs. This is not equivalent to collecting wireless handshakes.
3. Record WPS, PMF capable/required state, guest isolation and client isolation. Note whether the appliance exposes a security-event log.
4. For Enterprise Wi-Fi, inspect MDM-managed EAP profile: trusted CA, expected authentication server name, certificate validation, and client authentication method.
5. Confirm that a test client can still connect after **approved changes** to stronger settings. Roll back only according to the owner's maintenance plan.
6. Run the fictional configuration audit and explain which checks it cannot prove, such as a client's actual negotiation or RF interference.

```bash
python3 labs/04_wifi_config_audit.py fixtures/wifi_routers.json
```

**Expected:** the fictional `LAB-LEGACY` AP receives findings for old WPA/TKIP, disabled PMF and WPS; `LAB-MODERN` is reported as passing the listed policy checks; the fictional enterprise AP flags certificate validation. These are configuration findings, not successful intrusions.

# Module 3 - Wi-Fi deauthentication, MITM and network-layer confusion

## 3.1 A management-frame incident is not the same as proven malicious injection

802.11 management messages include authentication, association, disassociation and deauthentication. Some have legitimate control-plane purposes. When an incident occurs, examine the BSSID, transmitter/receiver addresses, reason codes, channel, client state, frame protection and the AP/controller log. A forged source address, an AP upgrade, unstable signal or authentication failure can complicate interpretation. The book uses **offline captures only** for deauth exercises; it includes no command that transmits disruptive frames.

![Four-source Wi-Fi incident correlation](figures/frames.svg)

```bash
# First generate synthetic packets; this writes a PCAP file and transmits nothing
python3 labs/11_make_offline_deauth_pcap.py

# Count the saved management frames without activating a radio
tshark -r fixtures/synthetic_deauth.pcap \
  -Y 'wlan.fc.type_subtype == 0x0c' \
  -T fields -e frame.time -e wlan.sa -e wlan.da \
  -e wlan.fixed.reason_code

# Cross-check with our minimal Python parser
python3 labs/20_parse_80211_pcap.py
```

The synthetic frame source and BSSID values are not real devices. A six-frame example demonstrates the display filter, not a reliable attack-detection threshold. Investigate actual incidents with an approved capture and corroborating AP/client evidence; do not claim that every reason code or disconnect represents an attacker.

## 3.2 MITM: the trust boundary determines risk

**Man in the middle** is not one command. It is a family of conditions in which a party gains a position between communicating endpoints and can potentially observe, relay or alter traffic. Common paths include malicious DHCP responses, poisoned address resolution, untrusted proxies, compromised gateways, fake APs, or TLS validation errors. Real network troubleshooting must distinguish these possibilities from legitimate interception appliances, DNS split-horizon policies, gateway failover and approved proxies.

A safe way to study the idea is with an **explicit proxy configured by the owner**, using only a fictional HTTP service and marker strings. The included `14_proxy_evidence.py` compares three fictional cases, including a deliberately disabled certificate-validation flag. It never inserts a proxy into other users' connections.

```bash
python3 labs/14_proxy_evidence.py
python3 labs/15_tls_policy_audit.py
```

**Fix selection:** If HTTP is used for secrets, require HTTPS. If TLS validation is disabled, repair certificate trust rather than instructing users to ignore warnings. If DHCP or ARP records are suspicious, check switch/router telemetry before making an attribution. If the concern is a rogue wireless identity, managed profiles and strict server-certificate validation often matter more than SSID visibility.

# Module 4 - Reverse shells, outbound connections and secure remote access

## 4.1 What makes a reverse shell different from a normal callback?

A reverse shell would combine (a) an outbound connection initiated from the endpoint, (b) a remote command channel, and (c) a local command interpreter connected to that channel. This explains why defenders correlate process execution with egress, endpoint policy and session records. The exercises intentionally omit item (b) and item (c): the included callback sends a fixed health message; it does not execute instructions or persist. This is enough to learn socket flow, firewall decisions, process-to-connection observability and the source of common false positives.

![Outbound channel and evidence](figures/callback.svg)

## 4.2 Two-terminal network primitive exercise

Terminal A:

```bash
python3 labs/02_reverse_receiver.py
```

Terminal B:

```bash
python3 labs/03_reverse_sender.py
ss -ntp '( sport = :7443 or dport = :7443 )'
```

**Expected:** the sender prints its fixed `LAB_HEALTHCHECK` object; the receiver prints the same JSON message. No secret input, process spawning or hidden activity occurs. The connection may close before a subsequent `ss` call; in that case use a local packet capture or repeat with logging if needed. Use `tcpdump -i lo port 7443` only on your own loopback interface.

## 4.3 Legitimate remote administration: SSH with owner controls

For a real VPS that you own, prefer an authenticated administrative channel rather than a bare reverse shell. Verify provider authorization, the exact public IP and firewall rules; use individual SSH keys, do not disable host-key checks, and do not expose forwarded listeners to `0.0.0.0` without a separately reviewed need.

```bash
# Review local SSH configuration (owned computer)
ssh -G your-owned-vps.example.net | grep -E \
  '^(hostname|port|user|stricthostkeychecking|identityfile) '

# Example local-only forwarding, when both endpoints and services are yours
ssh -N -L 127.0.0.1:8081:127.0.0.1:8080 \
  approveduser@your-owned-vps.example.net
```

This tunnel forwards a local listener to an approved service on the owned remote host. It is not a covert shell and does not grant access you did not already possess. Example names are placeholders; do not run against them. On Windows/Linux endpoints, correlate the SSH process, listening/established sockets and sign-in logs.

## 4.4 Endpoint observation without creating malware

Windows PowerShell read-only inventory:

```powershell
Get-CimInstance Win32_Process |
  Select-Object ProcessId,ParentProcessId,Name,ExecutablePath

Get-NetTCPConnection -State Established |
  Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess

Get-CimInstance Win32_StartupCommand |
  Select-Object Name,Command,Location
```

Sysmon, when installed and correctly configured, can provide process-creation and network-connect events; coverage depends on configuration. A connection event should be correlated with process identity and authorized software inventory, not treated as a standalone malware conviction.

# Module 5 - Malware, Trojans, stealth behavior and persistence research

## 5.1 Treat malicious behavior as a chain of evidence

An advanced investigation may contain file origin, download metadata, executable format, signing and hashing details, process ancestry, new services or tasks, registry changes, DNS requests, outbound connections and attempts to interfere with telemetry. A Trojan is typically a malicious program presented as something useful or legitimate. Stealth techniques can include name masquerading, living-off-the-land binaries, anti-analysis concepts and gaps in endpoint logging. Their defensive study requires **multiple data sources**. It does not require distributing a Trojan or building antivirus evasion code.

![Evidence-driven endpoint triage](figures/endpoint.svg)

## 5.2 First 10 minutes of suspicious-file triage

On a disposable computer and a non-executable specimen or a trusted file, perform these non-executing checks:

```bash
file fixtures/synthetic_specimen.json
sha256sum fixtures/synthetic_specimen.json
python3 labs/16_static_artifact_review.py
python3 labs/09_file_static_triage.py
```

On Windows, use a copy and read-only PowerShell tools:

```powershell
Get-FileHash -Algorithm SHA256 'C:\Lab\sample.txt'
Get-AuthenticodeSignature 'C:\Lab\known-signed-program.exe'
Get-ScheduledTask | Select-Object TaskName,TaskPath,State
Get-Service | Select-Object Name,Status,StartType
```

**Do not execute unknown samples in the analyst's normal desktop session**. If real malware analysis is necessary, use specialized sandbox infrastructure and organizational approval, with appropriate isolation, forensic snapshots and sample-handling policy. The scripts here never unpack, inject, install, hide or execute a malware specimen.

## 5.3 Understand detection gaps without bypassing controls

Security logs may miss short-lived processes, connection details, protected memory operations, trusted interpreter misuse, or activities outside a sensor's configured event policy. Gaps are not a reason to provide evasion implementations. Use **controlled event injection into fictional logs** to ask which alerts fire and which do not. Document the specific sensor configuration and evidence it retains. Windows Sysmon Event ID 1 can cover process creation and ID 3 network connects when configured to record them; this is configuration-dependent. Review the official Microsoft documentation before assuming these fields exist.

```bash
python3 labs/07_endpoint_event_review.py
python3 labs/19_incident_timeline.py
```

## 5.4 Persistence analysis: investigate, don't silently implant

A persistence investigation inventories Windows startup entries, Run keys, services, scheduled tasks and Linux `systemd` units, cron jobs and authorized SSH keys. For a realistic benign demonstration, examine a user service you created explicitly in a disposable VM and remove it afterward. Do not deploy hidden autoruns. Read-only starting commands:

```bash
systemctl --user list-unit-files --type=service
systemctl list-unit-files --type=service | head -40
crontab -l 2>/dev/null || true
```

Any positive finding should be corroborated with the owning account, install record, parent process and actual file contents. Disabling or deleting unknown startup components before evidence collection can remove useful data and disrupt legitimate services.

# Module 6 - Keylogging, credentials, sessions and account abuse

## 6.1 Why input capture is particularly sensitive

Covert keyloggers can expose passwords, messages and private content by intercepting input outside the user's intended application. For research, it is enough to learn that a program can handle **its own focused input**, while separately studying the operating system's input permissions and analyzing simulated global-hook telemetry. The provided `13_input_scope_demo.py` asks for one public marker and prints only its length and class. It neither monitors other apps nor stores typed text.

```bash
python3 labs/13_input_scope_demo.py
# Enter exactly DEMO when prompted.
```

![Credential and input trust decisions](figures/identity.svg)

## 6.2 Credential theft is more than passwords

Threats include phishing for passwords, cached secrets, OAuth consent abuse, excessive service-account privileges, exposed API tokens, session token replay, failure to rotate session identifiers, MFA gaps and browser extension permissions. Every category requires a different prevention and evidence strategy. A failed login cluster is not the same as successful account takeover; a cookie with a missing attribute is not always an exploitable bug without understanding the app's domain and HTTP context.

```bash
python3 labs/06_credential_event_review.py
python3 labs/08_email_header_review.py
python3 labs/18_session_policy_review.py
python3 labs/17_access_graph_audit.py
```

For a real system that you administer, use read-only sign-in, consent and session configuration logs with dummy accounts. Never collect passwords or authentication tokens from third parties to prove a detection rule. Record token identifiers only if they are safely redacted and approved for reporting.

## 6.3 Session security test plan for owned apps

Create fictional users Alice and Bob. Confirm server-side authorization for each requested record, session identifier rotation after login and privilege change, revocation after logout, CSRF protection where needed, and `Secure`, `HttpOnly`, and suitable `SameSite` cookie settings. Use browser developer tools without copying real tokens into notes. Treat differences between `SameSite=Lax` and `Strict` as a product decision requiring cross-site workflow testing.

# Module 7 - Authorized external hosts and real networks

## 7.1 A real external target starts with its own control plane

For a VPS you own, check the cloud control panel's public IP, security group, inbound/outbound rules and assigned hostname. Check the service locally over an authenticated management session. Record the authorized IP and owner in the scope file **before** running a network tool. An IP address from a tutorial is never a target. Permission to examine your VPS does not authorize exploring neighboring IPs, scanning the provider's address range, or probing other tenants.

![Exact-host scope, testing and evidence](figures/external.svg)

## 7.2 Bounded commands that work with owned systems

```bash
# Replace with your own exact host; verify DNS matches your written scope.
export OWNED_HOST='your-owned-vps.example.net'
export SCOPE="$PWD/fixtures/my_private_scope.json"

python3 labs/01_scope_guard.py "$OWNED_HOST" \
  --action ports --scope "$SCOPE"

# Run only after the scope guard confirms the actual current IP.
nmap -sT -Pn -sV --version-light \
  -p 22,443 --max-rate 2 --max-retries 1 "$OWNED_HOST"

# A single trusted-certificate HTTPS HEAD, using pinned IP.
python3 labs/10_http_readonly.py "$OWNED_HOST" --scope "$SCOPE"
```

The code binds the TCP socket to the approved IP and still validates the requested TLS hostname. It refuses unlisted hostnames, unexpected resolutions and missing authorization actions. You can also review `ss -lntp`, `ufw status verbose` or the cloud firewall panel **from within your own server** to compare external reachability with the intended configuration. No default credentials or brute-force loops are part of the exercise.

## 7.3 External Wi-Fi assessments have a different boundary

The Internet does not provide raw access to your router's 802.11 management frames. Wi-Fi deauthentication, association and PMF negotiation occur on the local radio link. Remote router administration may show the AP's security configuration, but it does not authorize broadcasting frames toward a distant device, and it cannot replace a local controlled wireless adapter and on-site permission. Distinguish remote **configuration auditing** from local **radio-layer testing**.

## 7.4 Document negative results too

A refused connection may reflect a firewall, NAT, service downtime or routing issue. A valid TLS certificate demonstrates one aspect of authenticity, not application authorization. An Nmap service guess may be wrong. A HEAD response can be intentionally minimal. Notes should show exact source, target, date, status, timeout, and the relevant server-side log before drawing conclusions.

# Module 8 - Threat detection, incident reconstruction and retesting

## 8.1 Fuse independent sources

Wireless incidents, authentication anomalies, endpoint alerts and outbound sockets can occur independently. Build a normalized timeline, keep evidence source links, identify asset ownership, and formulate competing explanations. For example: a user disconnects from Wi-Fi at 08:00, a test account receives four failed logins at 08:01, and an endpoint process reaches the Internet at 08:02. The sequence is worth investigation but does **not** by itself prove an attacker traversed all those stages.

![Cross-layer investigation](figures/correlation.svg)

```bash
python3 labs/19_incident_timeline.py
python3 labs/21_evidence_manifest.py
```

**Incident response workflow:** preserve evidence, triage impact, isolate a confirmed malicious system using an authorized response process, investigate scope and root cause, remediate underlying exposure, restore trusted operations, and write an after-action report. In a training environment, use dummy users, test accounts and synthetic file content, not production credentials or private documents.

## 8.2 What to include in every complete finding

**Finding name:** narrow enough to retest. **Affected asset:** exact hostname or device. **Precondition:** what an adversary would need. **Observation:** command, timestamp, output and independent evidence. **Result:** confirmed/partially supported/unconfirmed. **Impact:** grounded, not hypothetical maximum impact without conditions. **Mitigation:** configuration or code change with owner. **Retest:** same allowed procedure after fix. **Limitations:** no live radio testing, missing telemetry, absent certificate chain, or unavailable test client, as appropriate.

## 8.3 Staged end-to-end test progression

1. Complete all offline exercises and make sure their expected output matches. 2. Review your own Kali Linux process/network logs during the fixed callback lab. 3. Assess an owned AP's WPA2/WPA3, WPS and PMF settings. 4. Inspect an owned Windows computer's process/task/service inventory. 5. Perform narrow, signed-off read-only external host checks on your VPS. 6. Correlate all evidence into an incident-style narrative with alternative explanations and a remediation/retest plan. This progression is practical because the evidence is real where safe and synthetic where the attack behavior would be harmful.

# Reading map and workbook index

**Eight learning modules** establish attack mechanisms and the trust model. **Part I** is the 70-scenario reference arranged by attack family. **Part II** gives 22 practical exercises with commands, expected results and safe boundaries. **Part III** is a printed tool reference. **Part IV** assesses reasoning, not the number of attacks performed. The source archive includes all programs and synthetic fixtures.

| Section | Key value |
|---|---|
| Module 1 - Kali setup, scope and isolation | See the PDF bookmarks for direct navigation |
| Module 2 - WEP / WPA / WPA2 / WPA3 / 802.1X / PMF | See the PDF bookmarks for direct navigation |
| Module 3 - Deauthentication, MITM and traffic redirection | See the PDF bookmarks for direct navigation |
| Module 4 - Reverse connections and remote administration | See the PDF bookmarks for direct navigation |
| Module 5 - Trojans, malware behavior and persistence | See the PDF bookmarks for direct navigation |
| Module 6 - Keylogging, credentials and sessions | See the PDF bookmarks for direct navigation |
| Module 7 - Approved external systems and owned VPS | See the PDF bookmarks for direct navigation |
| Module 8 - Incident response and correlation | See the PDF bookmarks for direct navigation |
| Part I - 70 attack / risk scenarios (7 families) | See the PDF bookmarks for direct navigation |
| Part II - 22 guided labs | See the PDF bookmarks for direct navigation |
| Part III - 14 command cheat-sheet sections | See the PDF bookmarks for direct navigation |
| Part IV - final examination; Part V - references | See the PDF bookmarks for direct navigation |
| Appendix - selected full Python listings | See the PDF bookmarks for direct navigation |


## Quick scenario counts

| Family | Cases | Concentration |
|---|---:|---|
| R | 8 | Reverse callbacks, SSH, service exposure and egress |
| W | 12 | WEP, WPA, WPA2, WPA3, 802.1X, WPS, PMF |
| N | 10 | Deauthentication, disassociation, MITM and redirection |
| M | 10 | Trojan behavior, process identity, startup and detection |
| K | 12 | Keylogging indicators, phishing, tokens, MFA, sessions |
| E | 10 | Authorized VPS, DNS, TLS, firewall and cloud scope |
| D | 8 | Multi-signal detection and incident investigation |
| **Total** | **70** | **Owned systems and controlled evidence only** |

## The very first exercise

On Kali, extract the lab ZIP, enter its main directory, and run `python3 labs/22_triage_tests.py`. Fifteen offline analyzers execute, and no public target is contacted. Then begin with Lab 01, followed by Lab 03 and Lab 06. If you do not have a compatible Wi-Fi adapter or an owned VPS, all the offline exercises remain usable.

# Part I - Seventy real-world adversary scenarios

Each entry is a **realistic attack pattern or security failure mode**, not a claim that a particular attack has occurred. The procedure is an authorized, non-destructive verification approach: it can be run on fictional data or on a specifically approved owned system where indicated. High-risk behaviors such as Wi-Fi disruption, covert keylogging and credential theft are examined through evidence rather than deployed.

## Family R - Reverse Connections & Remote Access

Boundaries between legitimate administration, remote access misuse and outbound command channels. The exercises do not create deployable remote shells; they demonstrate the traffic and evidence needed to detect abnormal remote control.

**8 scenarios**; each has a linked executable lab or evidence exercise.

### R01 - Outbound callback from an unexpected process

**Where it arises.** A workstation is allowed to make outbound TCP connections.

**How the threat works.** After code execution, an intruder might have a compromised process call back to an external controller. The callback is a networking indicator, not proof of a shell.

**Permitted step-by-step validation.** Run the fixed one-message callback to localhost; inspect its PID, socket, application log and firewall events.

**What counts as evidence.** A named process connects to the known loopback listener at a reproducible time.

**Defense and retest.** Restrict outbound destinations by role; retain process-to-connection telemetry.

**Companion exercise:** `labs/02_reverse_receiver.py + 03_reverse_sender.py`. When a check references multiple scripts, review each file in the source archive first.

### R02 - Unmonitored egress from server subnet

**Where it arises.** Servers can reach most Internet destinations without business justification.

**How the threat works.** A malicious tool could use ordinary HTTPS egress to blend with legitimate traffic; HTTPS alone says nothing about authorization.

**Permitted step-by-step validation.** Inventory approved destinations on the owned server and compare them with firewall and proxy logs; do not contact unknown destinations.

**What counts as evidence.** Destination, executable identity, DNS resolution, port, policy match, and request owner are documented.

**Defense and retest.** Use a default-deny egress policy for sensitive workloads and explicitly approve necessary destinations.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### R03 - Reverse SSH forwarding policy drift

**Where it arises.** An administrator enables remote forwarding without a review of who can request it.

**How the threat works.** A legitimate feature can expose a listener if forwarding privileges and listening interfaces are too broad.

**Permitted step-by-step validation.** Read sshd configuration and active listeners on your own VPS; demonstrate only local forwarding to a loopback-only training service.

**What counts as evidence.** A forwarding option, listener interface and user authorization can be tied together.

**Defense and retest.** Limit AllowTcpForwarding/GatewayPorts as appropriate, prefer audited bastions and MFA.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### R04 - Remote administration agent impersonation

**Where it arises.** An unexpected executable claims to be an inventory or support agent.

**How the threat works.** An adversary might choose a trusted-looking name, but the binary's signature, origin, parent and destination may disagree.

**Permitted step-by-step validation.** Collect its path, SHA-256, file signature, parent process and outbound destinations without executing it.

**What counts as evidence.** Mismatch between publisher, service inventory, path, and process tree warrants review.

**Defense and retest.** Application allowlisting, signed packages, vetted inventory, EDR process ancestry.

**Companion exercise:** `labs/16_static_artifact_review.py`. When a check references multiple scripts, review each file in the source archive first.

### R05 - Internet-exposed debug listener

**Where it arises.** A service binds to all interfaces when localhost-only access was intended.

**How the threat works.** The external attack surface includes development endpoints even if the developer only used them on the same host.

**Permitted step-by-step validation.** On an owned VPS, compare `ss -lntp` and firewall rules with an approved, narrow scan of the pinned public IP.

**What counts as evidence.** A documented external port is listening when the expected binding was 127.0.0.1.

**Defense and retest.** Bind internal tools to loopback, close firewall access, retest from approved vantage.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### R06 - Callback destination encoded in configuration

**Where it arises.** A third-party agent package includes an unexplained host or URL.

**How the threat works.** This is a triage condition: benign telemetry and malicious remote-control software can both use endpoints.

**Permitted step-by-step validation.** Review configuration, binary strings and vendor documentation on a copy; compare to an approved allowlist.

**What counts as evidence.** Specific destination strings and owner/vendor evidence, with uncertainty noted.

**Defense and retest.** Software inventory, network allowlists, package provenance, incident escalation.

**Companion exercise:** `labs/16_static_artifact_review.py`. When a check references multiple scripts, review each file in the source archive first.

### R07 - Connection retry burst during outage

**Where it arises.** A background process attempts many connections after its controller becomes unreachable.

**How the threat works.** Aggressive retries may look like beaconing, but update agents and applications can behave similarly.

**Permitted step-by-step validation.** Plot synthetic connection events, then compare timing with service-health and change records.

**What counts as evidence.** Retry interval, jitter, owning process, and destination resolution are recorded.

**Defense and retest.** Rate limits, monitoring, graceful backoff and approved remote-management channels.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### R08 - Unaudited direct RDP or SSH

**Where it arises.** A public endpoint exposes an administration port without required controls.

**How the threat works.** Password attacks and stolen-session use become more plausible where sensitive management is Internet-reachable.

**Permitted step-by-step validation.** For your VPS, compare firewall policy, authorized access path, SSH key configuration and server logs.

**What counts as evidence.** Service exposure, public source restrictions, MFA or keys, and failed login logs.

**Defense and retest.** Require VPN/bastion, keys and restricted management ingress; disable unused services.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

## Family W - Wireless WEP, WPA, WPA2, WPA3 and 802.1X

Wireless attacks are constrained by radio proximity, client and AP configuration, encryption, PMF policy and sometimes RADIUS certificate trust. The owner router and offline examples let us assess these distinctions without attacking a shared radio medium.

**12 scenarios**; each has a linked executable lab or evidence exercise.

### W01 - Open wireless network carrying sensitive application traffic

**Where it arises.** An owned guest SSID has no link-layer encryption.

**How the threat works.** Nearby radio observers can inspect unencrypted local-layer traffic and metadata; application TLS may still protect payloads.

**Permitted step-by-step validation.** Review the router security screen and a configuration export; never capture another user's traffic.

**What counts as evidence.** The AP advertises Open security, with known client risk classification.

**Defense and retest.** Prefer WPA3 where compatible; segment guests; require HTTPS and VPN where needed.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W02 - Legacy WEP configuration

**Where it arises.** An old AP supports WEP despite known design weaknesses.

**How the threat works.** WEP relies on obsolete mechanisms and should not be treated as a modern protection for any business WLAN.

**Permitted step-by-step validation.** Read-only inventory of old routers and AP configurations; mark WEP networks for immediate replacement.

**What counts as evidence.** Screenshot or configuration report showing WEP selected.

**Defense and retest.** Disable WEP, migrate hardware and clients, use WPA2-AES or WPA3.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W03 - WPA/TKIP compatibility mode

**Where it arises.** A router retains WPA or TKIP for aging clients.

**How the threat works.** Legacy modes broaden exposure and make security assumptions about modern Wi-Fi invalid.

**Permitted step-by-step validation.** Compare SSID cipher suites, client inventory and firmware capabilities before change.

**What counts as evidence.** Router security mode plus a list of clients that still need legacy mode.

**Defense and retest.** Remove TKIP/WPA, upgrade clients; test reconnect after change.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W04 - Weak WPA2-Personal shared passphrase

**Where it arises.** A common household password protects many devices.

**How the threat works.** If a passphrase is guessed or disclosed, all devices using it may need credential rotation; this is separate from radio frame replay.

**Permitted step-by-step validation.** Review password length and uniqueness with the owner; use fictional input in the provided policy checker, not captured handshakes.

**What counts as evidence.** Policy compliance and a documented rotation plan without revealing the passphrase.

**Defense and retest.** Use a long unique random passphrase and separate guest SSIDs.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W05 - WPA2 AES/CCMP correctly configured

**Where it arises.** A modern AP uses WPA2-Personal with CCMP and no WPS.

**How the threat works.** A network can be acceptably configured without being invulnerable; application-layer risks remain.

**Permitted step-by-step validation.** Verify authentication mode, cipher, WPS, management-frame protection and firmware version.

**What counts as evidence.** Configuration snapshot showing CCMP and intended access controls.

**Defense and retest.** Maintain firmware, strong passphrase, segmentation and monitoring.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W06 - WPA3 SAE downgrade exposure in transition mode

**Where it arises.** An AP advertises mixed WPA2/WPA3 for compatibility.

**How the threat works.** Some clients may select older authentication in mixed environments, so marketing the whole SSID as WPA3 can be misleading.

**Permitted step-by-step validation.** List negotiated client modes through owner AP logs; review whether transition mode is necessary.

**What counts as evidence.** Client-by-client negotiated mode and compatibility findings.

**Defense and retest.** Prefer WPA3-only when clients support it, require suitable PMF policy.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W07 - Protected Management Frames not enforced

**Where it arises.** An AP leaves PMF optional or disabled where the target mode should require it.

**How the threat works.** Unprotected management frames may be spoofed in applicable configurations; PMF changes exposure but not every radio failure mode.

**Permitted step-by-step validation.** Check AP and client PMF capability/requirement and inspect a synthetic disconnect capture.

**What counts as evidence.** Observed PMF setting and whether clients negotiated protection.

**Defense and retest.** Enable or require PMF where supported; upgrade incompatible clients.

**Companion exercise:** `labs/05_deauth_capture_analysis.py`. When a check references multiple scripts, review each file in the source archive first.

### W08 - WPS PIN enrollment enabled

**Where it arises.** A router exposes WPS enrollment for convenience.

**How the threat works.** WPS can undermine the value of a strong Wi-Fi passphrase on some implementations or configurations.

**Permitted step-by-step validation.** Inspect owner router WPS settings and physical enrollment options; do not guess PINs.

**What counts as evidence.** Record WPS PIN/push-button enablement and firmware version.

**Defense and retest.** Disable WPS where unnecessary; prefer administratively approved onboarding.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W09 - WPA2-Enterprise EAP certificate validation missing

**Where it arises.** A managed client accepts a RADIUS server without validating its certificate properly.

**How the threat works.** A misleading AP or authentication service could induce disclosure of authentication material under some EAP configurations.

**Permitted step-by-step validation.** Audit client EAP profile with the administrator, including trusted roots and expected server names.

**What counts as evidence.** Exported profile with server validation state and exact identity settings.

**Defense and retest.** Pin trusted roots/server names; adopt EAP-TLS where feasible.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W10 - WPA3-Enterprise policy mismatch

**Where it arises.** An enterprise network advertises modern authentication but client trust policy varies.

**How the threat works.** The weakest client enrollment may undermine a nominally strong authentication design.

**Permitted step-by-step validation.** Compare a device-management baseline against test client profiles and RADIUS settings.

**What counts as evidence.** Configuration differences and controlled test authentication outcomes.

**Defense and retest.** Enforce centrally managed profiles, certificate validation and monitoring.

**Companion exercise:** `labs/04_wifi_config_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### W11 - Guest network shares private LAN

**Where it arises.** Guest wireless clients can reach a sensitive internal subnet.

**How the threat works.** Even when Wi-Fi encryption is strong, insufficient network segmentation enables unwanted reachability.

**Permitted step-by-step validation.** Using your own guest device, test reachability only to one designated test service; compare AP isolation and VLAN policy.

**What counts as evidence.** A permitted test flow unexpectedly reaches a private lab service.

**Defense and retest.** Enable client/guest isolation and firewall segmentation, then retest.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### W12 - Rogue SSID resembles approved wireless network

**Where it arises.** A nearby SSID uses a familiar name but an unknown BSSID.

**How the threat works.** SSID naming alone is not identity; users may connect to an unapproved access point.

**Permitted step-by-step validation.** Compare AP inventory, authorized BSSIDs and certificate-backed enterprise profiles; use passive read-only observations.

**What counts as evidence.** Unknown transmitter identifier, channel, time, and whether it is an approved asset.

**Defense and retest.** Managed SSID profiles, user awareness, WIDS/WIPS monitoring and certificate validation.

**Companion exercise:** `labs/05_deauth_capture_analysis.py`. When a check references multiple scripts, review each file in the source archive first.

## Family N - Wireless Management Frames, MITM and Traffic Redirection

A convincing network hypothesis requires corroborating evidence. This group distinguishes packet observations from actual user impact and legitimate proxy, DHCP, DNS and gateway changes.

**10 scenarios**; each has a linked executable lab or evidence exercise.

### N01 - Deauthentication burst against a client

**Where it arises.** Many disconnect frames appear near a user connectivity incident.

**How the threat works.** Deauth or disassoc frames can occur normally, from equipment faults, or through malicious injection.

**Permitted step-by-step validation.** Inspect a synthetic radiotap PCAP and correlate with AP logs and client disconnect timestamps.

**What counts as evidence.** Frames, BSSID, reason code and per-minute counts; causation remains unproven without context.

**Defense and retest.** PMF, WIDS alerts, RF troubleshooting and AP firmware maintenance.

**Companion exercise:** `labs/20_parse_80211_pcap.py`. When a check references multiple scripts, review each file in the source archive first.

### N02 - Spoofed disassociation identity

**Where it arises.** A frame claims to originate from the AP but may not have originated there.

**How the threat works.** Management-frame source addresses are not sufficient to prove authenticity when protection is absent.

**Permitted step-by-step validation.** Study frame fields in offline Wireshark captures and compare to known AP inventory and PMF status.

**What counts as evidence.** Frame identity, protected flag, association state, timing and signal context.

**Defense and retest.** Require PMF where feasible and detect improbable source/channel changes.

**Companion exercise:** `labs/20_parse_80211_pcap.py`. When a check references multiple scripts, review each file in the source archive first.

### N03 - Rogue DHCP server on a local network

**Where it arises.** A workstation receives a gateway or DNS server from an unexpected DHCP responder.

**How the threat works.** A rogue DHCP responder can redirect traffic or deny reliable connectivity.

**Permitted step-by-step validation.** Compare approved DHCP server IDs against a provided lease/log extract; do not launch a rogue DHCP service.

**What counts as evidence.** DHCP offer metadata and unauthorized server identifier.

**Defense and retest.** DHCP snooping on switches, port security and approved service inventory.

**Companion exercise:** `labs/14_proxy_evidence.py`. When a check references multiple scripts, review each file in the source archive first.

### N04 - ARP cache conflict

**Where it arises.** Two different MAC addresses are seen for the same local gateway IP.

**How the threat works.** An attacker could attempt to poison neighbor resolution, but HA gateway moves can look similar.

**Permitted step-by-step validation.** Compare two synthetic ARP tables and inspect change tickets before labeling a MITM event.

**What counts as evidence.** Repeated IP-to-MAC changes without an authorized failover.

**Defense and retest.** Dynamic ARP inspection, static controls where supported, monitoring.

**Companion exercise:** `labs/14_proxy_evidence.py`. When a check references multiple scripts, review each file in the source archive first.

### N05 - DNS answer inconsistency

**Where it arises.** Two resolvers return different answers for a critical internal name.

**How the threat works.** Malicious tampering is one possibility; split-horizon DNS or stale caches are others.

**Permitted step-by-step validation.** Record authorized resolver addresses and compare saved response logs to the configuration baseline.

**What counts as evidence.** Response, resolver, TTL and authoritative explanation.

**Defense and retest.** Secure DNS configuration, controlled resolvers, DNS logging and validation.

**Companion exercise:** `labs/14_proxy_evidence.py`. When a check references multiple scripts, review each file in the source archive first.

### N06 - Plaintext HTTP intercepted by explicit proxy

**Where it arises.** A user accesses a test HTTP site through a known training proxy.

**How the threat works.** A proxy can inspect plaintext requests; an unapproved intermediary may capture sensitive content.

**Permitted step-by-step validation.** Use only your own proxy/client and compare the supplied synthetic proxy records with no credentials present.

**What counts as evidence.** HTTP scheme, intermediary identity, request path and consent.

**Defense and retest.** Require HTTPS, HSTS, secure cookies and properly validated TLS.

**Companion exercise:** `labs/14_proxy_evidence.py`. When a check references multiple scripts, review each file in the source archive first.

### N07 - Certificate validation disabled

**Where it arises.** A client ignores certificate errors for convenience.

**How the threat works.** Transport encryption without authenticating the server does not provide reliable endpoint identity.

**Permitted step-by-step validation.** Review a synthetic client configuration; inspect `curl` defaults but do not disable validation.

**What counts as evidence.** Configuration flag and failed certificate trust test in the owner environment.

**Defense and retest.** Restore hostname/chain validation and use appropriate enterprise PKI.

**Companion exercise:** `labs/15_tls_policy_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### N08 - TLS interception certificate trust expansion

**Where it arises.** A managed appliance terminates TLS and distributes its root certificate.

**How the threat works.** Enterprise inspection can be legitimate, but the added trust anchor has security implications.

**Permitted step-by-step validation.** Review the trusted-root inventory, scope, change approval and what endpoint data is logged.

**What counts as evidence.** Root CA fingerprint, owner, expiry and the intended inspection population.

**Defense and retest.** Protect inspection keys, minimize scope, document exceptions, monitor trust changes.

**Companion exercise:** `labs/14_proxy_evidence.py`. When a check references multiple scripts, review each file in the source archive first.

### N09 - Evil-twin-style captive portal impersonation

**Where it arises.** A user sees a familiar SSID name and a page requesting credentials.

**How the threat works.** A fraudulent portal could mislead users into giving passwords, particularly without certificate-backed profile enforcement.

**Permitted step-by-step validation.** Review screenshots and authorized portal designs using dummy data; do not set up credential capture pages.

**What counts as evidence.** Impersonation markers, URL ownership and certificate trust facts.

**Defense and retest.** Managed wireless profiles, EAP-TLS and clear staff reporting procedures.

**Companion exercise:** `labs/08_email_header_review.py`. When a check references multiple scripts, review each file in the source archive first.

### N10 - Unusual Bluetooth or RF interference coincides with Wi-Fi failures

**Where it arises.** Wireless sessions repeatedly drop but management-frame evidence is incomplete.

**How the threat works.** Radio interference and congestion can resemble attacks without any malicious frames.

**Permitted step-by-step validation.** Compare AP channel utilization, spectrum logs and benign packet metadata in the owned deployment.

**What counts as evidence.** Signal/interference history and a time-aligned network incident record.

**Defense and retest.** Improve channel design, troubleshoot hardware and retain telemetry.

**Companion exercise:** `labs/05_deauth_capture_analysis.py`. When a check references multiple scripts, review each file in the source archive first.

## Family M - Malware, Trojans, Evasion Indicators and Persistence

These are investigations of behavior, not software designed to evade defenses. Real investigation starts with file provenance, process ancestry and authorized change records, then verifies telemetry.

**10 scenarios**; each has a linked executable lab or evidence exercise.

### M01 - Trojan masquerades as an update

**Where it arises.** A file claims to be a patch from a trusted vendor.

**How the threat works.** An installer may execute legitimate-looking code while performing unexpected actions.

**Permitted step-by-step validation.** Inspect a synthetic package manifest and actual trusted vendor checksum records; do not execute an unknown installer.

**What counts as evidence.** Publisher, hash, downloaded origin and observed process ancestry.

**Defense and retest.** Vendor-verified updates, signed distributions, application control.

**Companion exercise:** `labs/09_file_static_triage.py`. When a check references multiple scripts, review each file in the source archive first.

### M02 - Unsigned binary runs from temporary directory

**Where it arises.** A user-space executable starts from a location not expected for installed software.

**How the threat works.** The path alone is not decisive, but it is useful when paired with unsigned code and network activity.

**Permitted step-by-step validation.** Review synthetic endpoint events, hash the specimen and compare expected file locations.

**What counts as evidence.** File path, signer, parent, user, creation and launch time.

**Defense and retest.** Application allowlisting, controlled software deployment and EDR auditing.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M03 - Process name imitates system component

**Where it arises.** An untrusted process uses a name similar to a legitimate OS process.

**How the threat works.** Name masquerading tries to exploit operator assumptions rather than an inherent privilege.

**Permitted step-by-step validation.** Compare the executable path, publisher and process tree on your own host.

**What counts as evidence.** Executable identity diverges from trusted inventory and location.

**Defense and retest.** Verify signatures; monitor anomalous execution locations.

**Companion exercise:** `labs/16_static_artifact_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M04 - Suspicious service auto-start

**Where it arises.** An unknown service appears after a software change.

**How the threat works.** Services provide legitimate persistence, and malicious software can abuse that feature.

**Permitted step-by-step validation.** Read-only inventory of startup services on Windows/Linux test VM and compare to approved baseline.

**What counts as evidence.** Service name, binary path, installer, owner and timestamps.

**Defense and retest.** Least-privilege service installation, inventory and change control.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M05 - Scheduled task unexpectedly launched

**Where it arises.** A scheduled job executes without a known business owner.

**How the threat works.** Tasks can provide persistence across login and reboot but are common in normal administration.

**Permitted step-by-step validation.** Inspect scheduled task definitions and recent execution events; do not create covert tasks.

**What counts as evidence.** Task author, executable path, trigger and run history.

**Defense and retest.** Require owner approval, protect task registration and alert on changes.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M06 - Script interpreter downloads code

**Where it arises.** A scripting host retrieves a remote file and subsequently starts a process.

**How the threat works.** This chain can be malicious or part of authorized deployment, so provenance and execution context matter.

**Permitted step-by-step validation.** Use synthetic process/network events to reconstruct the sequence; never run an unknown remote script.

**What counts as evidence.** Parent/child process chain, destination and signed change record.

**Defense and retest.** Approved package managers, restrictions on script execution and logging.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### M07 - Process injection indicator in endpoint telemetry

**Where it arises.** A process appears to interact with another process's memory unexpectedly.

**How the threat works.** Some injection patterns correlate with malware, security products or debuggers.

**Permitted step-by-step validation.** Review simulated Sysmon-style events and process access, verifying whether an approved debugger was active.

**What counts as evidence.** Source and target process identities, access type, signer and related alerts.

**Defense and retest.** EDR analytics, privilege separation and allowlisting; investigate alternatives.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M08 - Executable packed or high entropy

**Where it arises.** A binary contains regions that appear compressed or encrypted.

**How the threat works.** Packing is used in legitimate software and malware; entropy is a triage aid rather than a verdict.

**Permitted step-by-step validation.** Calculate entropy and SHA-256 on inert lab files; inspect headers and compare signatures.

**What counts as evidence.** Reproducible hash, size, section data and other corroborating indicators.

**Defense and retest.** Use layered static/dynamic analysis and trusted software sources.

**Companion exercise:** `labs/16_static_artifact_review.py`. When a check references multiple scripts, review each file in the source archive first.

### M09 - Malware sample communicates with unknown domain

**Where it arises.** An endpoint event lists an outbound connection associated with an untrusted process.

**How the threat works.** Remote infrastructure can indicate command-and-control, theft or normal telemetry.

**Permitted step-by-step validation.** Correlate synthetic DNS, process and connection logs; do not fetch the destination.

**What counts as evidence.** Process-bound destination, first-seen time and blocked/allowed verdict.

**Defense and retest.** DNS policy, egress filtering and incident investigation.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### M10 - Ransomware-like mass-file activity

**Where it arises.** A process touches many user files over a short interval.

**How the threat works.** Burst file changes may indicate ransomware, backup software, indexing or legitimate migration.

**Permitted step-by-step validation.** Inspect synthetic file-event counts, process ownership and backup status; never run destructive payloads.

**What counts as evidence.** File operations, rate, affected path scope and process identity.

**Defense and retest.** Versioned backups, least privilege, file protection and detection rules.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

## Family K - Keylogging, Credential Access and Session Attacks

Protecting identity requires more than password policy. Observe input permission decisions, phishing clues, authentication events, session settings, browser extensions and token scopes without collecting actual credentials.

**12 scenarios**; each has a linked executable lab or evidence exercise.

### K01 - Global keystroke collection indicator

**Where it arises.** An unexpected process has input-capture privileges or hook-related events.

**How the threat works.** Covert keyloggers can observe sensitive input, but development and accessibility software may use similar APIs.

**Permitted step-by-step validation.** Review synthetic input-hook metadata and legitimate software list; no global keyboard recording.

**What counts as evidence.** Process signer, installed software owner, input event type and timeline.

**Defense and retest.** Restrict endpoint apps, monitor suspicious input access and protect credentials.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K02 - Foreground application handles form input

**Where it arises.** A training app receives text typed into its own prompt.

**How the threat works.** Normal programs need input handling; that does not equal covert keylogging.

**Permitted step-by-step validation.** Run the visible console exercise and type the fixed DEMO marker. Observe only length/classification output.

**What counts as evidence.** The application's own input event without storing or intercepting other programs.

**Defense and retest.** Minimize sensitive field logging and protect application input flows.

**Companion exercise:** `labs/13_input_scope_demo.py`. When a check references multiple scripts, review each file in the source archive first.

### K03 - Browser extension requests broad permissions

**Where it arises.** An extension can read or modify page content across many sites.

**How the threat works.** Malicious or compromised extensions may access page data or sensitive forms.

**Permitted step-by-step validation.** Inventory extension IDs, publishers, permissions and installation policies on a test browser.

**What counts as evidence.** An extension's declared permissions exceed business requirements.

**Defense and retest.** Managed extension allowlists and browser updates.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K04 - Credential phishing notification

**Where it arises.** A user receives a message that imitates IT support and requests immediate login.

**How the threat works.** Social engineering tries to redirect users to an untrusted authentication surface.

**Permitted step-by-step validation.** Analyze a fictional email and its headers; do not distribute credential collection links.

**What counts as evidence.** From/Reply-To alignment, authentication results, URL ownership and user report.

**Defense and retest.** SPF/DKIM/DMARC, strong MFA, user reporting and phishing-resistant authentication.

**Companion exercise:** `labs/08_email_header_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K05 - Weak password hashing in application database

**Where it arises.** An application stores passwords using reversible or unsuitable schemes.

**How the threat works.** A leak of the data store can increase credential compromise risk.

**Permitted step-by-step validation.** Review a toy authentication schema and compare approved password-hashing settings without using genuine passwords.

**What counts as evidence.** Algorithm, salt, work factor and upgrade policy for dummy accounts.

**Defense and retest.** Argon2id/scrypt/bcrypt appropriately configured, rate limits and secret minimization.

**Companion exercise:** `labs/18_session_policy_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K06 - Password spraying indicators

**Where it arises.** Many accounts receive limited failed logins from a common source.

**How the threat works.** Distributed or low-frequency abuse may be missed if only per-account thresholds are monitored.

**Permitted step-by-step validation.** Correlate synthetic auth events by account, source and window; never guess live passwords.

**What counts as evidence.** Failure distribution, lockouts, MFA challenges and timing.

**Defense and retest.** Risk-based access policy, MFA, detection, rate limits.

**Companion exercise:** `labs/06_credential_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K07 - Session cookie missing protection flags

**Where it arises.** A test web app emits a session cookie without expected attributes.

**How the threat works.** Missing `Secure`, `HttpOnly` or suitable `SameSite` controls may increase exposure depending on architecture.

**Permitted step-by-step validation.** Run the cookie-policy audit on fictional configurations; review own app response headers.

**What counts as evidence.** Cookie attribute values and path/domain scope, not cookie secrets.

**Defense and retest.** Use secure session settings, token rotation and server-side authorization.

**Companion exercise:** `labs/18_session_policy_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K08 - Session fixation through missing identifier rotation

**Where it arises.** A test app keeps the same session identifier across login.

**How the threat works.** If a session ID can be set before authentication, failure to rotate may be exploitable under particular conditions.

**Permitted step-by-step validation.** Use two dummy users in a staging app and observe only session ID changes, never copy real tokens.

**What counts as evidence.** Session identifier rotates on authentication and privilege change.

**Defense and retest.** Regenerate sessions after authentication, revoke on logout, verify server-side state.

**Companion exercise:** `labs/18_session_policy_review.py`. When a check references multiple scripts, review each file in the source archive first.

### K09 - Access token with overbroad permissions

**Where it arises.** A test token grants actions beyond an application's operational role.

**How the threat works.** A stolen or accidentally disclosed token becomes more harmful as scopes increase.

**Permitted step-by-step validation.** Inspect fictional token metadata and map permissions to required tasks; never display production tokens.

**What counts as evidence.** Scope, audience, expiry and owner authorization.

**Defense and retest.** Least-privilege scopes, short lifetimes, key rotation and storage controls.

**Companion exercise:** `labs/17_access_graph_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### K10 - OAuth consent grants unexpected access

**Where it arises.** A user authorizes an application asking for broad mailbox or drive access.

**How the threat works.** Third-party applications can obtain durable delegated access without learning a user's password.

**Permitted step-by-step validation.** Review owner-approved application grants and audit logs; do not request user consent through a deceptive app.

**What counts as evidence.** App ID, publisher, scopes, approval and expiry.

**Defense and retest.** Verified publishers, consent policy, periodic reviews and alerts.

**Companion exercise:** `labs/17_access_graph_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### K11 - Service-account secret found in a config file

**Where it arises.** A diagnostic copy contains a plaintext password or API token.

**How the threat works.** Credentials embedded in files may leak through backups, source repositories or log collection.

**Permitted step-by-step validation.** Scan only a synthetic fixture with deliberate fake token markers; redact output and document locations.

**What counts as evidence.** Secret type and storage location, not the full value.

**Defense and retest.** Vault-based secrets, rotation, access controls and secret scanning.

**Companion exercise:** `labs/09_file_static_triage.py`. When a check references multiple scripts, review each file in the source archive first.

### K12 - Unexpected success without MFA

**Where it arises.** Authentication succeeds for a privileged test account without the expected second factor.

**How the threat works.** Legacy protocols, trusted networks or policy exceptions may bypass intended MFA requirements.

**Permitted step-by-step validation.** Use synthetic login events and inspect condition-based access policies on an approved tenant.

**What counts as evidence.** Successful event, protocol, device state and MFA-policy decision.

**Defense and retest.** Close legacy exceptions, require phishing-resistant MFA and monitor changes.

**Companion exercise:** `labs/06_credential_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

## Family E - Owned External Systems, VPS and Remote Services

Externally reachable assets can be assessed only under explicit scope. This group uses exact hostnames, pinned IPs, low-rate read-only requests and configuration review rather than unbounded scanning or intrusion.

**10 scenarios**; each has a linked executable lab or evidence exercise.

### E01 - Old public DNS record points to stale infrastructure

**Where it arises.** A historical subdomain still resolves to an IP no longer managed.

**How the threat works.** Exposure may include forgotten services or dangling references, but DNS alone is not proof of control.

**Permitted step-by-step validation.** Inspect owned DNS zone records and hosting inventory; validate target ownership before any requests.

**What counts as evidence.** Record, change history, assigned resource and responsible team.

**Defense and retest.** Remove stale records, monitor DNS changes and verify cloud ownership.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### E02 - Unexpected externally reachable service

**Where it arises.** A server exposes a port not documented in its architecture.

**How the threat works.** Unnecessary service exposure increases remote attack opportunities.

**Permitted step-by-step validation.** Use an approved exact-IP low-rate Nmap port check and compare to server `ss` and firewall output.

**What counts as evidence.** Confirmed listening service and exact configured ingress policy.

**Defense and retest.** Close unused ports, bind to internal addresses and retest.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### E03 - SSH password authentication enabled on owned VPS

**Where it arises.** An administrative SSH daemon accepts password logins though keys are required.

**How the threat works.** Internet authentication exposure increases where password-based access is not intended.

**Permitted step-by-step validation.** Read `sshd -T`, authorized user inventory and recent auth failures on your server.

**What counts as evidence.** Effective sshd setting, user scope and ingress controls.

**Defense and retest.** Use public-key authentication, keys with appropriate handling and restricted ingress.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### E04 - TLS certificate hostname mismatch

**Where it arises.** The HTTPS certificate does not match the service's approved hostname.

**How the threat works.** Some clients may warn or fail; disabling validation to make it work is unsafe.

**Permitted step-by-step validation.** Use a single scope-pinned HTTPS HEAD request with normal trust validation.

**What counts as evidence.** A certificate-validation error tied to the approved IP/hostname.

**Defense and retest.** Install correct certificate/chain and retest without bypass flags.

**Companion exercise:** `labs/10_http_readonly.py`. When a check references multiple scripts, review each file in the source archive first.

### E05 - Missing HTTP security headers

**Where it arises.** A web service lacks recommended response headers.

**How the threat works.** Impact depends on application functionality; a missing header is not automatically exploitable.

**Permitted step-by-step validation.** Read the bounded HTTPS HEAD response from your owned host and inspect selected header names.

**What counts as evidence.** Server response with URL, date and policy context.

**Defense and retest.** Configure relevant HSTS/CSP/content-type safeguards and validate functionality.

**Companion exercise:** `labs/10_http_readonly.py`. When a check references multiple scripts, review each file in the source archive first.

### E06 - Forgotten management page

**Where it arises.** An admin route remains reachable from public networks.

**How the threat works.** Even without a known vulnerability, unnecessary exposure creates authentication pressure.

**Permitted step-by-step validation.** Use an approved test route from your inventory and verify login requirements; avoid brute force.

**What counts as evidence.** Route reachability and required authentication/authorization outcome.

**Defense and retest.** Restrict management endpoints through VPN, bastion or ACL.

**Companion exercise:** `labs/01_scope_guard.py`. When a check references multiple scripts, review each file in the source archive first.

### E07 - Cloud service credential scope drift

**Where it arises.** A workload token can access resources outside the intended project.

**How the threat works.** Overprivileged roles enlarge the impact of accidental disclosure.

**Permitted step-by-step validation.** Inspect role assignments and the owner-approved IAM baseline in read-only mode.

**What counts as evidence.** Identity-to-permission difference from expected role.

**Defense and retest.** Least-privilege roles, workload identity and audit alerts.

**Companion exercise:** `labs/17_access_graph_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### E08 - Container mounts host path without need

**Where it arises.** A container includes sensitive host directories or extra capabilities.

**How the threat works.** Broad mounts and privileges undermine isolation between app and host.

**Permitted step-by-step validation.** Inspect `docker inspect` configuration on an owned test host; do not run untrusted images.

**What counts as evidence.** Volume mounts, capability list and host networking flags.

**Defense and retest.** Drop unnecessary capabilities, use read-only roots and minimal mounts.

**Companion exercise:** `labs/17_access_graph_audit.py`. When a check references multiple scripts, review each file in the source archive first.

### E09 - VPS security updates are overdue

**Where it arises.** A public service has unpatched packages or an old runtime.

**How the threat works.** Known vulnerabilities may be relevant, but no exploit is necessary to establish a patch gap.

**Permitted step-by-step validation.** Use read-only package inventory and the vendor's applicable advisory database.

**What counts as evidence.** Exact version and patch applicability, verified against official release channel.

**Defense and retest.** Patch in maintenance window, restart where required, retest.

**Companion exercise:** `labs/21_evidence_manifest.py`. When a check references multiple scripts, review each file in the source archive first.

### E10 - Incident report cannot identify tested assets

**Where it arises.** A remote assessment produces screenshots but no hashes, timestamps or authorization record.

**How the threat works.** Poor evidence integrity makes findings difficult to reproduce or audit.

**Permitted step-by-step validation.** Generate a SHA-256 manifest over synthetic evidence, then write a structured finding.

**What counts as evidence.** Hash list, time, owner, method, result, mitigation and retest.

**Defense and retest.** Use a chain-of-custody template with time synchronization and protected storage.

**Companion exercise:** `labs/21_evidence_manifest.py`. When a check references multiple scripts, review each file in the source archive first.

## Family D - Incident Correlation, Detection and Remediation

The strongest investigator avoids overclaiming. Each cross-layer scenario states which hypothesis is supported, which alternatives remain, and what data would be needed for confidence.

**8 scenarios**; each has a linked executable lab or evidence exercise.

### D01 - Authentication failures followed by unknown process

**Where it arises.** Separate logs show login failures, a new process and unusual network activity.

**How the threat works.** Correlating events is stronger than treating each alert independently, but a timeline still needs causality checks.

**Permitted step-by-step validation.** Generate the fictional multi-source timeline and identify evidence gaps.

**What counts as evidence.** Time-normalized event sequence, host identity and source references.

**Defense and retest.** Centralized logging, event retention and investigation playbooks.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### D02 - Security alert with benign administrator explanation

**Where it arises.** An unsigned debugging tool appears during an approved repair window.

**How the threat works.** Without change context, a security analyst may misclassify legitimate administration as malware.

**Permitted step-by-step validation.** Match synthetic alert time with change request and known developer/test tool inventory.

**What counts as evidence.** Written authorization, process source and bounded execution interval.

**Defense and retest.** Change tracking, approved debug tool lists and transparent alerts.

**Companion exercise:** `labs/07_endpoint_event_review.py`. When a check references multiple scripts, review each file in the source archive first.

### D03 - Delayed detection of rogue Wi-Fi access point

**Where it arises.** A suspicious SSID is reported only after several staff connect.

**How the threat works.** A mature detection program should distinguish unapproved devices from naming collisions.

**Permitted step-by-step validation.** Compare approved BSSIDs, WLAN controller logs and user reports; do not force clients off the network.

**What counts as evidence.** First seen, RF location estimate, controller owner, signal and SSID details.

**Defense and retest.** WIDS coverage, managed connection profiles and reporting channels.

**Companion exercise:** `labs/05_deauth_capture_analysis.py`. When a check references multiple scripts, review each file in the source archive first.

### D04 - Management frame alert without user impact

**Where it arises.** A deauth burst is present but devices stay connected.

**How the threat works.** A frame alert can be meaningful without causing an outage; impact requires independent evidence.

**Permitted step-by-step validation.** Open offline PCAP and check per-client timeline and PMF state against synthetic AP log.

**What counts as evidence.** Alert precision, affected station IDs and actual disconnect timing.

**Defense and retest.** Tune threshold and add client/AP correlation.

**Companion exercise:** `labs/20_parse_80211_pcap.py`. When a check references multiple scripts, review each file in the source archive first.

### D05 - Endpoint telemetry lost during a high-risk event

**Where it arises.** A test host has unexpected gaps in its security event stream.

**How the threat works.** Loss of visibility can be a configuration problem, fault or deliberate tampering.

**Permitted step-by-step validation.** Compare monitoring-health timeline with synthetic application and firewall events.

**What counts as evidence.** Sensor heartbeat gap, service errors and timestamps.

**Defense and retest.** Health checks, redundant collection, protected central logging.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

### D06 - Cookie security change breaks staging login

**Where it arises.** After tightening a cookie's settings, an app no longer authenticates correctly.

**How the threat works.** Security controls must be deployed with architecture-aware testing, not blindly copied.

**Permitted step-by-step validation.** Use staging with dummy accounts and compare cookie audit and browser developer-tool behavior before/after.

**What counts as evidence.** Login flow outcome and secure attribute values in each configuration.

**Defense and retest.** Correct cookie scope and SameSite behavior, document retest cases.

**Companion exercise:** `labs/18_session_policy_review.py`. When a check references multiple scripts, review each file in the source archive first.

### D07 - False positive from packed legitimate application

**Where it arises.** A software installer has high entropy and starts several child processes.

**How the threat works.** Single-factor detections can generate noisy alerts in legitimate deployments.

**Permitted step-by-step validation.** Compare hash, publisher and known deployment ticket to synthetic alert record.

**What counts as evidence.** Multiple independent facts that support or refute an incident.

**Defense and retest.** Multi-signal correlation, allowlist with governance, ongoing tuning.

**Companion exercise:** `labs/16_static_artifact_review.py`. When a check references multiple scripts, review each file in the source archive first.

### D08 - Cross-layer incident: Wi-Fi to identity and endpoint

**Where it arises.** A wireless drop report coincides with account failures and an unknown endpoint process.

**How the threat works.** A plausible attack chain still must be demonstrated with multiple independent records.

**Permitted step-by-step validation.** Use fictional capture, authentication and endpoint fixtures; build a timeline and rank alternate explanations.

**What counts as evidence.** Evidence-supported chain, missing data and limits of inference.

**Defense and retest.** PMF, managed identity, endpoint logging, segmentation and rehearsed incident handling.

**Companion exercise:** `labs/19_incident_timeline.py`. When a check references multiple scripts, review each file in the source archive first.

# Part II - Twenty-two step-by-step guided laboratories

Each exercise has a safe environment, exact actions, what output means, and a reportable outcome. Unless explicitly described as **owned-system**, the work is strictly offline or loopback-only. Run all commands from the extracted `Advanced_Adversary_Lab_Book` directory. Paths in this book assume a Linux shell; Windows PowerShell examples are labeled separately.

## Lab 01 - Fail-closed target authorization

**Level:** beginner. **Tools:** Python 3, `01_scope_guard.py`. **Environment:** Kali terminal only; no network packets needed when the target is loopback. **Goal:** ensure an unknown target or unauthorized action is blocked before a testing tool is invoked.

```bash
python3 labs/01_scope_guard.py 127.0.0.1 --action headers
python3 labs/01_scope_guard.py 192.0.2.55 --action ports
python3 labs/01_scope_guard.py 127.0.0.1 --action destructive-test
```

**Expected:** the approved loopback `headers` action prints `ALLOW` with the resolved address. Both other cases terminate with `DENY`; a nonzero program exit is an expected safety success, not a broken lab. The script checks exact hostnames/actions and IP pinning. Its allowlist is supplied by the user and is not proof of legal authorization.

**Result to record:** the authorized target list, which actions were denied, why a changed DNS answer matters, and which human authority approved the scope. **Extension:** make a private copy of the scope file listing another loopback hostname you control, validate it, and keep the prior file for comparison.

## Lab 02 - Kali and VM network readiness

**Level:** beginner. **Environment:** Kali host and two disposable VMs, preferably internal/host-only virtual network. **Goal:** confirm that a deliberately vulnerable machine has no accidental bridged interface.

```bash
ip -br addr
ip route
ss -lntp
nmcli device status
python3 --version
nmap --version
```

Inspect the VM hypervisor settings separately. A host-only/internal attachment keeps an intentionally vulnerable guest separate from your home and office LAN; some hypervisors have different labels or additional NAT interfaces. Verify the guest's routing table and DNS configuration rather than trusting the GUI label alone.

**Expected:** you can identify the Kali interface, VM interfaces, gateway (if present) and test listener ports; you can explain why a vulnerability exposed on 0.0.0.0 is unsafe if the guest is bridged. **Evidence:** one screenshot of network settings plus `ip route` output with personal details redacted.

## Lab 03 - Outbound callback primitive without a shell

**Level:** beginner/intermediate. **Tools:** Python sockets, `ss`, optional tcpdump. **Environment:** one Kali machine, loopback only. **Goal:** distinguish an outbound connection from a command-execution channel.

Terminal A:

```bash
python3 labs/02_reverse_receiver.py
```

Terminal B:

```bash
python3 labs/03_reverse_sender.py
```

**Expected:** the receiver accepts exactly one connection and prints a fixed `LAB_HEALTHCHECK` JSON message; sender prints `SENT`. No process is started remotely, no file is sent, and no commands can be issued. For additional observation, start `sudo tcpdump -i lo -nn tcp port 7443` before the sender, then stop it with Ctrl+C.

**Explanation:** a reverse shell would require an interpreter and a remotely supplied command stream; this program deliberately has neither. **Evidence:** connection direction, destination, PID if visible, count of bytes, and safe data classification. **Extension:** inspect the receiver program and identify the exact lines that prevent multiple-command processing.

## Lab 04 - Owned remote SSH access and local-only port forwarding

**Level:** intermediate. **Environment:** your own properly patched VPS and a local test service on that VPS. **Prerequisite:** SSH keys, explicit approval, recorded public IP, and firewall policy. **Goal:** experience authenticated remote administration without using a covert backdoor.

```bash
ssh -G your-owned-vps.example.net | grep -E '^(hostname|port|user|identityfile|stricthostkeychecking) '
# Replace the placeholder with your verified owned VPS and account:
ssh -N -L 127.0.0.1:8081:127.0.0.1:8080 approveduser@your-owned-vps.example.net
```

**Expected:** a listener on your Kali loopback port 8081 connects through authenticated SSH to your own remote loopback service on 8080. A refused service can mean no application is listening on the remote side; it is not evidence of a successful intrusion. **Evidence:** approved SSH configuration, port binding, login logs and termination after Ctrl+C. **Cleanup:** close forwarding and verify the listener disappears.

## Lab 05 - Inventory owned wireless adapters and security modes

**Level:** beginner. **Environment:** Kali Wi-Fi interface and a router you administer; no monitor-mode packet injection. **Goal:** document supported interface capabilities and the currently advertised WLAN security mode.

```bash
nmcli device status
nmcli -f IN-USE,SSID,SECURITY,CHAN,SIGNAL device wifi list
iw dev
sudo iw list | less
airmon-ng
```

**Expected:** you can identify a Wi-Fi interface (if installed), its current connection, driver capabilities and which AP advertisements claim WPA2/WPA3. USB adapters, firmware and radio permissions vary. A VM without USB pass-through may have no wireless device and cannot complete the hardware portion. **Evidence:** interface name and owned SSID mode; redact neighboring SSIDs before sharing screenshots. **Do not:** transmit deauthentication frames or interact with other APs.

## Lab 06 - Audit fictional WPA/WPA2/WPA3 router policies

**Level:** beginner/intermediate. **Tools:** Python JSON parser. **Environment:** offline fixture. **Goal:** identify obsolete WEP/TKIP, unnecessary WPS, missing PMF and incomplete 802.1X certificate validation.

```bash
cat fixtures/wifi_routers.json
python3 labs/04_wifi_config_audit.py fixtures/wifi_routers.json
```

**Expected:** `LAB-LEGACY` is flagged for legacy modes and configuration risks, `LAB-MODERN` passes the listed checks, and the enterprise fixture flags a certificate-validation issue. **Interpretation:** this is policy evaluation of a fictional export, not proof of practical exploitability. **Extension:** add a new fictional SSID with WPA3 transition mode and compare the finding to your owner's actual router UI, without exporting the actual password.

## Lab 07 - Enterprise EAP / RADIUS certificate trust review

**Level:** intermediate/advanced. **Environment:** enterprise Wi-Fi configuration managed by you or a disposable local 802.1X test network. **Goal:** determine whether the client validates the correct RADIUS server identity rather than accepting any certificate.

1. Open the approved wireless profile in the client/MDM console and record EAP method and server-validation settings.
2. Verify the trusted root CA and expected authentication-server names against the administrator baseline; do **not** alter an active production profile without a maintenance window.
3. Identify whether EAP-TLS uses a managed client certificate or whether the deployment uses another EAP method.
4. Document the server-validation result and compare it with the fictional `LAB-ENTERPRISE` configuration in Lab 06.

**Expected:** you can articulate the trust chain and identify a policy deviation. A connection prompt alone is not evidence of a rogue AP. **Evidence:** profile settings, CA fingerprints, exact expected server names, and redacted client log excerpts.

## Lab 08 - Generate a synthetic deauthentication PCAP

**Level:** intermediate. **Tools:** Python, tshark/Wireshark. **Environment:** offline file; no Wi-Fi interface. **Goal:** observe the encoding of an 802.11 management subtype and reason code.

```bash
python3 labs/11_make_offline_deauth_pcap.py
python3 labs/20_parse_80211_pcap.py
wireshark fixtures/synthetic_deauth.pcap
```

In Wireshark use the display filter `wlan.fc.type_subtype == 0x0c` for deauthentication frames. Examine frame control, transmitter and receiver fields and reason-code interpretation. **Expected:** the generated file contains six synthetic deauthentication management frames. **Important:** a capture of six such frames does not establish RF spoofing or criminal interference; it only provides material for analysis. **Evidence:** filter string, PCAP SHA-256, frame count and one annotated packet screenshot.

## Lab 09 - Detect a fictional disconnect burst and check PMF context

**Level:** intermediate. **Tools:** CSV event analyzer, owner AP logs. **Environment:** offline default; optional read-only review of your AP event logs. **Goal:** avoid attributing every disconnect to a wireless attack.

```bash
python3 labs/05_deauth_capture_analysis.py fixtures/wireless_events.csv
sha256sum fixtures/synthetic_deauth.pcap
```

**Expected:** the synthetic first BSSID receives a burst flag while another has fewer events. The threshold is didactic, not a calibrated production rule. **Investigation:** compare AP reboot, roaming, client disconnect, channel changes and PMF negotiated state. **Evidence:** controller events within the same minute, station IDs (redacted), RF conditions and known maintenance activity. **Fix:** use PMF and monitoring, but also fix hardware faults where the evidence points to them.

## Lab 10 - MITM trust comparison without intercepting traffic

**Level:** intermediate. **Environment:** offline. **Goal:** distinguish plaintext risk, authorized TLS termination, and disabled certificate verification.

```bash
python3 labs/14_proxy_evidence.py fixtures/synthetic_proxy.json
python3 labs/15_tls_policy_audit.py fixtures/tls_policies.json
```

**Expected:** a plaintext HTTP case, a documented trusted proxy, and a client configured to skip certificate validation appear as distinct situations. The last case is a security issue; the presence of an approved proxy is not automatically an attack. **Evidence:** scheme, proxy owner, certificate trust state and permitted traffic class. **Remediation:** HTTPS, correct trust anchors, HSTS where suitable and transparent enterprise inspection governance.

## Lab 11 - Trace ARP/DHCP/DNS anomalies from fixture to hypothesis

**Level:** intermediate. **Environment:** synthetic network events. **Goal:** formulate and test alternative explanations for redirection concerns without spoofing traffic.

Read the catalogue entries N03, N04 and N05, then use the `synthetic_proxy.json` and written network baseline to describe three cases: unauthorized DHCP server; two MACs for one gateway; unexpected DNS answer. For each, prepare a two-column table of **malicious possibility** and **benign possibility** (HA gateway failover, split-horizon DNS, intended lab proxy). Specify which router/switch logs and change records would discriminate between them.

**Expected:** a cautious analysis that does not accuse an attacker based solely on one MAC or DNS answer. **Evidence:** source system, timestamp, IP/MAC history and known failovers. **Remediation:** DHCP snooping, dynamic ARP inspection and approved resolvers where supported.

## Lab 12 - Static file triage without executing a specimen

**Level:** intermediate. **Tools:** `file`, `sha256sum`, Python. **Environment:** synthetic JSON file only. **Goal:** practice reproducible suspicious-file evidence collection.

```bash
file fixtures/synthetic_specimen.json
sha256sum fixtures/synthetic_specimen.json
python3 labs/09_file_static_triage.py
python3 labs/16_static_artifact_review.py
```

**Expected:** file format, SHA-256, size and approximate entropy; the program reports only prewritten fictional behavior markers. **Interpretation:** a high entropy measurement can indicate compression or encryption in legitimate software too; hashes identify bytes, not their intent. **Next step:** document signer, package source and any verified process history, without installing or opening a real unknown executable.

## Lab 13 - Process ancestry, autoruns and outbound behavior

**Level:** intermediate. **Tools:** Python triage; PowerShell on Windows VM. **Goal:** combine several indicators before concluding that a Trojan is present.

```bash
python3 labs/07_endpoint_event_review.py fixtures/endpoint_events.json
python3 labs/19_incident_timeline.py fixtures/case_timeline.json
```

On your own Windows VM:

```powershell
Get-CimInstance Win32_StartupCommand | Select Name,Command,Location
Get-ScheduledTask | Select TaskName,TaskPath,State
Get-NetTCPConnection -State Established | Select RemoteAddress,RemotePort,OwningProcess
```

**Expected:** the fictional agent accumulates several review indicators; known applications may also use autoruns and outbound connections. **Evidence:** executable path, signer, process tree, installed software baseline and network destination. **Do not:** create a hidden autorun or bypass endpoint protection to force an alert.

## Lab 14 - Review Windows endpoint detection logs

**Level:** intermediate/advanced. **Environment:** owned Windows VM with Microsoft Defender and optionally Sysmon configured by an administrator. **Goal:** understand sensor coverage and missing telemetry.

```powershell
Get-MpComputerStatus | Select AMServiceEnabled,RealTimeProtectionEnabled
Get-WinEvent -ListLog '*Sysmon*' | Select LogName,RecordCount
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 10 |
  Select TimeCreated,Id,ProviderName,LevelDisplayName
```

**Expected:** Defender status and recent security events where the providers/logs exist. `Get-WinEvent` can report missing log or access errors depending on edition, policy and installation; note these as coverage limitations, not anomalies. **Evidence:** sensor version, retention setting, source event IDs and user privileges. Cross-check against Microsoft's current Sysmon event catalog.

## Lab 15 - Application-scoped input versus covert keylogging

**Level:** beginner. **Environment:** terminal. **Goal:** learn the precise boundary between input intentionally entered into a foreground application and unauthorized global input capture.

```bash
python3 labs/13_input_scope_demo.py
```

Type only `DEMO` at the prompt. **Expected:** a single visible event reporting input length and category; no raw text is saved and no other application is monitored. **Discuss:** how a screen reader or accessibility component receives privileged input, why OS consent and permissions matter, and which endpoint events might warrant investigation. **Evidence:** program source and output, not a log of sensitive typing. **No hidden listener, keyboard hook, or credential interception is implemented.**

## Lab 16 - Credential-abuse log review

**Level:** intermediate. **Tools:** Python JSON analyzer. **Environment:** fictional authentication events. **Goal:** distinguish failed-login bursts, absent MFA and confirmed account takeover.

```bash
python3 labs/06_credential_event_review.py fixtures/auth_events.json
```

**Expected:** an account with repeated denied attempts and a test success lacking MFA are flagged. **Interpretation:** failure counts can result from stale software passwords or user mistakes, and a success without MFA may be authorized by a policy exception. **Evidence:** source IP in your own records, client identity, MFA decision, protocol and account activity. **Remediation:** strong MFA, eliminate obsolete exceptions and implement risk-appropriate rate limits.

## Lab 17 - Phishing message investigation without a credential-harvesting page

**Level:** beginner/intermediate. **Environment:** synthetic RFC 822 mail file. **Goal:** understand sender identity, Reply-To and SPF/DKIM/DMARC indications.

```bash
python3 labs/08_email_header_review.py
cat fixtures/synthetic_email.eml
```

**Expected:** an invented message with a failing authentication summary and a different Reply-To address. These are review signals, not complete proof of malicious intent. **Evidence:** headers, URL ownership, email gateway verdict and help-desk confirmation. **Never** send a fake credential form to unwitting recipients. For awareness testing, use an approved simulation with no password collection.

## Lab 18 - Session-cookie and token configuration review

**Level:** intermediate. **Tools:** Python. **Environment:** offline test cookie policy. **Goal:** interpret `Secure`, `HttpOnly`, `SameSite` and lifetime in a realistic application context.

```bash
python3 labs/18_session_policy_review.py fixtures/session_policy.json
```

**Expected:** the fictional `lab-session` is flagged for multiple missing protections and an excessive lifetime; `secure-session` passes the listed checks. **Evidence:** redacted response header, application login/logout behavior, session rotation and renewal design. **Fix/retest:** change one attribute at a time in a staging app with dummy accounts and verify intended cross-site flows still work.

## Lab 19 - Overprivileged identities in a fictional Active Directory graph

**Level:** advanced. **Tools:** Python. **Environment:** no live AD connection. **Goal:** understand privilege relationships that could amplify credential theft.

```bash
python3 labs/17_access_graph_audit.py fixtures/fictional_ad.json
```

**Expected:** one privileged account and one broad delegation are marked for review. **Interpretation:** a role is risky only in context of actual business requirements and compensating controls. **If you administer a disposable Windows domain**, use read-only `Get-ADUser`, `Get-ADGroupMember` and `Get-ADGroup` commands with your own authorized credentials; domain modules and permissions may be unavailable. **Evidence:** exact principal, intended baseline and delegation scope.

## Lab 20 - Approved low-rate assessment of your external VPS

**Level:** advanced. **Environment:** patched VPS you own, known provider, private scope file with current pinned IP, own SSH account. **Goal:** find unintended exposure without targeting unrelated machines.

```bash
export OWNED_HOST='your-owned-vps.example.net'
export LAB_SCOPE="$PWD/fixtures/my_private_scope.json"

python3 labs/01_scope_guard.py "$OWNED_HOST" \
  --action ports --scope "$LAB_SCOPE"

# Only if the above prints ALLOW:
nmap -sT -sV -Pn -p 22,443 \
  --version-light --max-rate 2 --max-retries 1 "$OWNED_HOST"

python3 labs/10_http_readonly.py "$OWNED_HOST" --scope "$LAB_SCOPE"
```

**Expected:** only the explicitly approved public server is contacted; the HTTPS request validates the true hostname against the certificate while dialing the pinned IP. Templates are placeholders and fail closed until edited. The scan's service labels are guesses. Compare findings with your VPS `ss` output, firewall panel and known services, then correct unnecessary exposure.

## Lab 21 - Evidence manifest and chronological reconstruction

**Level:** advanced. **Tools:** Python event sorter and file hashes. **Environment:** offline fixtures. **Goal:** produce a traceable incident write-up.

```bash
python3 labs/19_incident_timeline.py fixtures/case_timeline.json
python3 labs/21_evidence_manifest.py fixtures > evidence_manifest.json
sha256sum evidence_manifest.json
```

**Expected:** an ordered sequence from fictional authentication, endpoint and network logs, then a JSON inventory of local fixture SHA-256 hashes. **Evidence limitations:** the manifest doesn't prove who originally created a file or that a log was complete; chain of custody must also identify who handled the material and where it was stored. **Final output:** one-page finding with at least two alternative explanations and a specific retest.

## Lab 22 - Multi-stage capstone assessment

**Level:** advanced. **Environment:** all supplied synthetic fixtures plus a read-only assessment of your own AP or VPS if available. **Scenario:** Help desk reports repeated Wi-Fi disconnections, a test account has several login denials, and a lab workstation records an unexpected process and outbound attempt.

**Task sequence:** (1) reproduce the fictional management-frame count; (2) compare PMF and AP configuration data; (3) analyze authentication events; (4) review endpoint process and network indicators; (5) create one UTC-normalized timeline; (6) note three possible benign causes; (7) propose mitigations for wireless, identity and endpoint controls; (8) retest only the approved controls. **Deliverables:** `CAPSTONE_REPORT_TEMPLATE.md`, a fixture hash manifest, findings with confidence levels, and a cleanup checklist. The highest score requires resisting unsupported claims of a single attack chain when data are insufficient.

**Suggested evaluation:** 20 points for clean scope, 20 for technically correct outputs, 20 for evidence and alternatives, 20 for actionable fixes/retests and 20 for report clarity. A serious beginner-to-advanced transition is shown by evidence quality, not by executing harmful actions.

# Part III - Fourteen practical cheat sheets

These references assume a controlled Kali Linux environment, an owned router or VPS, and precise authorization. `<OWNED_HOST>`, `<INTERFACE>` and similar strings are placeholders that **must be replaced only with values you own and have approved**. Wireless observation is restricted to your own network. No transmit-side wireless attack commands, covert payloads or credential-harvesting steps are supplied.

## Cheat Sheet 01 - Scope and evidence

| Purpose | Safe command or action |
|---|---|
| Confirm target is authorized | `python3 labs/01_scope_guard.py 127.0.0.1 --action headers` |
| Confirm local hostname | `hostnamectl` |
| Record UTC time | `date -u +'%Y-%m-%dT%H:%M:%SZ'` |
| Record CLI and version | `command -v nmap && nmap --version` |
| Hash one artifact | `sha256sum fixtures/synthetic_specimen.json` |
| Hash an evidence directory | `python3 labs/21_evidence_manifest.py fixtures` |
| Preserve command logs | Write approved commands and redacted outputs into a report; never include private tokens |

**Stop if:** the target ownership, authorization period, pinned IP, or permitted test method cannot be verified.

## Cheat Sheet 02 - Kali network inventory

```bash
ip -br address
ip route
ss -lntp
nmcli device status
resolvectl status 2>/dev/null || cat /etc/resolv.conf
```

`ss -lntp` shows local listeners; it does not prove Internet exposure. `ip route` reveals default routing; a guest VM with an unexpected bridged adapter must be isolated before vulnerability experiments.

## Cheat Sheet 03 - Read-only Wi-Fi mode and adapter inspection

```bash
nmcli -f IN-USE,SSID,SECURITY,CHAN,SIGNAL device wifi list
iw dev
sudo iw list | less
airmon-ng
aircrack-ng --help | head -30
```

**Router-admin fields:** WEP/WPA/TKIP disabled; WPA2 AES-CCMP or WPA3-SAE configured; WPS state; PMF state; guest/VLAN isolation; firmware; enterprise EAP validation. AP advertising alone cannot confirm the actual PMF negotiation or trusted RADIUS certificate policy.

## Cheat Sheet 04 - WEP, WPA, WPA2, WPA3 and Enterprise

| Mode | What to verify | Owner-level recommendation |
|---|---|---|
| WEP | Legacy selection | Replace immediately |
| WPA/TKIP | Legacy suite and clients | Disable and upgrade clients |
| WPA2-Personal | AES-CCMP and unique long PSK | Rotate carefully; disable WPS |
| WPA3-SAE | SAE, transition behavior and PMF | Prefer WPA3-only when practical |
| WPA2-Enterprise | EAP, RADIUS CA and server names | Validate identity and certificates |
| WPA3-Enterprise | Managed profiles and stricter policy | Enforce central trust configuration |
| WPS | PIN/PBC onboarding policy | Turn off where unnecessary |
| PMF | Capable vs required state | Require when supported by mode/client |

Offline command: `python3 labs/04_wifi_config_audit.py`.

## Cheat Sheet 05 - Deauthentication and disassociation analysis

```bash
python3 labs/11_make_offline_deauth_pcap.py
python3 labs/20_parse_80211_pcap.py
tshark -r fixtures/synthetic_deauth.pcap \
  -Y 'wlan.fc.type_subtype == 0x0c' \
  -T fields -e frame.time -e wlan.sa -e wlan.da -e wlan.fixed.reason_code
```

Useful display filters: `wlan.fc.type_subtype == 0x0c` (deauth); `wlan.fc.type_subtype == 0x0a` (disassoc); `wlan.bssid` for a specific documented AP. Deauth counts alone never prove an attacker; correlate client state, PMF, RF and controller logs.

## Cheat Sheet 06 - MITM and TLS evidence

```bash
python3 labs/14_proxy_evidence.py
python3 labs/15_tls_policy_audit.py
curl -I https://<OWNED_HOST>/   # replace with owned host, trust validation ON
openssl s_client -connect <OWNED_HOST>:443 -servername <OWNED_HOST> -verify_return_error
```

`curl -k` disables certificate validation and should not be used to hide trust errors. A corporate TLS proxy may be authorized; determine who manages its root CA, keys and inspection policy. Verify exact hostname and certificate chain.

## Cheat Sheet 07 - Callback versus reverse shell

```bash
# Terminal A
python3 labs/02_reverse_receiver.py

# Terminal B
python3 labs/03_reverse_sender.py

# Observe a local connection in a third terminal
sudo tcpdump -i lo -nn tcp port 7443
```

**Callback:** one fixed message, no remote command handler. **Reverse shell:** remote interpreter connected to a command channel; not deployed in these labs. **Remote administration:** SSH/RDP through owner-approved authenticated access. Detect through process identity, egress policy, session records and sign-in telemetry.

## Cheat Sheet 08 - Owned remote VPS

```bash
export OWNED_HOST='<OWNED_HOST>'
export LAB_SCOPE="$PWD/fixtures/my_private_scope.json"
python3 labs/01_scope_guard.py "$OWNED_HOST" --action ports --scope "$LAB_SCOPE"
# Execute only if ALLOW:
nmap -sT -sV -Pn -p 22,443 --version-light --max-rate 2 --max-retries 1 "$OWNED_HOST"
python3 labs/10_http_readonly.py "$OWNED_HOST" --scope "$LAB_SCOPE"
```

On the VPS itself: `ss -lntp`, `sudo ufw status verbose` (if installed), `sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin|allowtcpforwarding'`. Compare with provider firewall. Never substitute an unrelated public host.

## Cheat Sheet 09 - Linux process, service and persistence inventory

```bash
ps aux --sort=-%cpu | head -25
ss -ntp
systemctl --user list-unit-files --type=service
systemctl list-unit-files --type=service | head -40
crontab -l 2>/dev/null || true
journalctl --user --since '1 hour ago' --no-pager | tail -40
```

Do not run unknown binaries for testing. Preserve suspicious file hashes, paths, owners, process ancestry and source of installation. Do not remove services before taking a relevant incident snapshot.

## Cheat Sheet 10 - Windows endpoint and Defender inventory

```powershell
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath
Get-NetTCPConnection -State Established | Select RemoteAddress,RemotePort,OwningProcess
Get-CimInstance Win32_StartupCommand | Select Name,Command,Location
Get-ScheduledTask | Select TaskName,TaskPath,State
Get-MpComputerStatus | Select AMServiceEnabled,RealTimeProtectionEnabled
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 10
```

Where installed, Sysmon process creation (ID 1) and network connection (ID 3) can enrich investigations. Verify collection policy and sensor health. `Get-WinEvent` may require appropriate privileges.

## Cheat Sheet 11 - Trojan and suspicious file triage

```bash
file fixtures/synthetic_specimen.json
sha256sum fixtures/synthetic_specimen.json
python3 labs/16_static_artifact_review.py
python3 labs/09_file_static_triage.py
python3 labs/07_endpoint_event_review.py
```

Interpret evidence using provenance, signatures, hashes, parent/child tree, permissions, network behavior, autoruns and trusted change records. High entropy or an unsigned file alone is not a malware verdict.

## Cheat Sheet 12 - Input capture, phishing and credential abuse

```bash
python3 labs/13_input_scope_demo.py
python3 labs/08_email_header_review.py
python3 labs/06_credential_event_review.py
python3 labs/18_session_policy_review.py
python3 labs/17_access_graph_audit.py
```

Detection categories: unexpected input-hook telemetry, extension permissions, spoofed email identity, abnormal denied-login distribution, missing MFA, wide token scopes, session flags and broad AD delegation. Analyze metadata and synthetic events, not real passwords, private messages or session-token strings.

## Cheat Sheet 13 - Offline incident timeline and reporting

```bash
python3 labs/19_incident_timeline.py
python3 labs/21_evidence_manifest.py fixtures > evidence_manifest.json
sha256sum evidence_manifest.json
```

Report fields: case ID, authorized scope, UTC date, hypothesis, command/action, evidence IDs, alternate explanation, confidence, actual impact, mitigation and exact retest. Distinguish confirmed, partial and unsupported findings.

## Cheat Sheet 14 - Lab troubleshooting

| Problem | Check first | Interpretation |
|---|---|---|
| `python3` unavailable | `command -v python3` | Install Python 3 using apt |
| No Wi-Fi interface in VM | USB pass-through and physical adapter | A virtual Ethernet adapter cannot test 802.11 radio features |
| `tshark` not installed | `command -v tshark` | Install `tshark`; offline Python parser still works |
| Callback times out | Run receiver before sender | Listener accepts one loopback connection |
| Remote scope `DENY` | Current DNS, exact IP and action policy | Do not bypass the guard; fix authorization record |
| TLS handshake fails | Server hostname/chain/time | Do not ignore trust warnings |
| Windows Sysmon events absent | Product not installed or event selection not configured | Coverage gap, not confirmed evasion |
| Router lacks PMF options | Firmware capability and Wi-Fi mode | Upgrade or replace as supported |
| Synthetic incident looks inconclusive | Missing AP/client/endpoint log | Say unconfirmed; preserve the unknowns |

# Part IV - Final technical assessment and answer guide

## The scenario

An administrator responsible for a fictional organization named **Northstar Research** sees three reports: (1) a laptop repeatedly disconnects from an office SSID; (2) an employee account has repeated failed logins followed by one successful legacy-client login; and (3) an unsigned process on a workstation makes a new outbound connection. You have the supplied synthetic capture, authentication fixture, endpoint events and router configurations. There is no evidence yet that one intruder caused all three observations.

**Deliverables:** a scope and evidence table, SHA-256 manifest, executed lab transcript, 1-2 page incident timeline, three hypotheses with confidence, prioritized remediation, a retest plan and cleanup proof. The objective is valid reasoning, not drama or assumed worst-case compromise.

## Thirty-five examination questions

1. What is the difference between an authorized security test and a scan of an arbitrary public IP?
2. Why is a virtual switch labeled *internal network* generally preferable for intentionally vulnerable guests?
3. Why must a target's current DNS answers be checked against approved pinned IPs?
4. Why does a successful TCP connection alone not establish a reverse shell?
5. Which two missing components make the fixed Python callback harmless as a remote-command mechanism?
6. What additional evidence identifies the local process that originated an outbound connection?
7. Does a valid HTTPS certificate prove that a web application enforces object authorization?
8. What evidence distinguishes a legitimate SSH tunnel from an unexpected remote-control channel?
9. Why should obsolete WEP and WPA/TKIP configurations be removed?
10. What is the difference between WPA2-Personal PSK and WPA3-Personal SAE at the authentication/key-establishment level?
11. Why may an SSID advertising WPA2/WPA3 mixed mode still allow some clients to use WPA2?
12. What does PMF protect, and which disruptions does it not solve?
13. Why is an advertised wireless security mode insufficient to confirm 802.1X certificate validation?
14. Which server name and CA checks should a managed Enterprise Wi-Fi profile perform?
15. What does the 802.11 management subtype 0x0c signify?
16. Why cannot six deauthentication frames in a PCAP prove malicious interference?
17. What additional evidence is useful for distinguishing ARP poisoning from gateway failover?
18. What extra risks arise if an application disables TLS certificate validation?
19. Why is an authorized enterprise TLS proxy not automatically a malicious MITM?
20. Why is high file entropy alone insufficient to classify malware?
21. Which metadata help validate whether an executable masquerades as a system process?
22. What distinction exists between startup persistence and ordinary OS service management?
23. Why might a legitimate software updater create endpoint alerts similar to malicious processes?
24. Why is a global keyboard hook a different privacy boundary from application-scoped input?
25. What are the risks of storing full session tokens or actual passwords in a test report?
26. What is the value of `Secure` and `HttpOnly` cookie attributes?
27. Why should a session identifier rotate after authentication?
28. What does a failure cluster across many accounts suggest that a single account threshold might miss?
29. How can OAuth delegated permissions be reviewed without harvesting tokens?
30. What is an appropriate first step when an owned VPS has an unknown listening port?
31. Why is a `HEAD /` response from an HTTPS service not a complete vulnerability assessment?
32. How can Sysmon process and network events improve an incident timeline?
33. Why must a report include alternative explanations for an apparently linked series of alerts?
34. What is the difference between a hash manifest and a complete chain-of-custody record?
35. What is a valid retest after improving an AP's security mode or PMF settings?

## Model answers and rationale

1. **Authority and scope:** scanning is permitted only for systems and methods explicitly approved by the owner or governing platform.
2. **Isolation:** an internal switch separates vulnerable services from unrelated users and production networks; confirm guest routes and adapters.
3. **Address drift:** DNS may change to point at an unapproved host; pinning prevents accidental out-of-scope network connections.
4. **No interpreter:** many legitimate applications initiate TCP connections; a reverse shell requires a remote-command pathway tied to local execution.
5. **No command receiver, no subprocess:** the sender emits one fixed JSON message and does not execute controller input.
6. **Process/network correlation:** use a PID, process tree, binary signer/path, socket ownership and synchronized log timestamps.
7. **No:** TLS authenticates the endpoint under a certificate trust model; it does not ensure business authorization.
8. **Owner and policy:** documented user, key, destination, jump host, transport policy, listener interface and logs establish legitimacy.
9. **Legacy weakness:** these older modes do not meet modern security expectations, regardless of a password being present.
10. **Different mechanisms:** WPA3-Personal uses SAE rather than WPA2's PSK-derived association approach, with different security properties and policy requirements.
11. **Client choice:** transition mode deliberately supports multiple client capabilities; confirm the negotiated mode from approved client/AP information.
12. **Selected management frames:** PMF protects applicable management frames, not interference, hardware failure or all upper-layer threats.
13. **Layered configuration:** advertised SSID information doesn't show a client's trusted CA or EAP expected server names.
14. **Exact trust:** require the intended CA and expected RADIUS identity; do not accept arbitrary authentication-server certificates.
15. **Deauthentication:** a Wi-Fi management frame subtype associated with ending an authentication relationship.
16. **No attribution:** legitimate operations or faults can produce similar frames; correlate with PMF, AP logs, RF and client impact.
17. **Infrastructure change context:** compare authorized gateway HA activity, switch port data, ARP history and MAC ownership.
18. **Server identity not verified:** a TLS connection without correct validation may permit impostor endpoints to be trusted.
19. **Documented trust:** a sanctioned inspection appliance has approval, known root CA and governed logging; verify these independently.
20. **Many benign causes:** compression, encryption and packed legitimate applications can have high entropy.
21. **Provenance:** signer, filename/path, file hash, parent process, owning account and software inventory.
22. **Intent:** autoruns are normal features; suspiciousness arises from unauthorized creation, context or related behavior.
23. **Shared behavior:** installers may launch scripts, write startup tasks or connect to the Internet as part of legitimate changes.
24. **Input consent:** a foreground application receives its own intentionally entered text, while global capture reaches other apps and sensitive content.
25. **Secondary breach:** copied secrets can enable reuse and expose private user data; collect redacted metadata instead.
26. **Transport and script restrictions:** Secure restricts cookie delivery to secure schemes; HttpOnly limits JavaScript access to the cookie.
27. **Fixation defense:** rotation reduces exposure if a pre-authentication identifier was chosen, learned or reused.
28. **Spraying pattern:** many accounts may receive a low number of guesses from shared sources, evading only per-user detection.
29. **Review metadata:** inspect approved application IDs, publisher, scopes, expiry and sign-in/audit decisions rather than token bytes.
30. **Verify baseline:** check the owned host's listener process, firewall/security group and change record before probing further.
31. **Narrow evidence:** one response says little about routes, identities, application state or authorization behavior.
32. **Cross-source context:** linked process identity and socket events make a stronger timeline, subject to sensor configuration and retention.
33. **Avoid false attribution:** temporal correlation is not always causation; alternative scenarios expose missing evidence.
34. **Different assurances:** a manifest detects later byte changes; custody also records source, handlers, transfer, time and secure storage.
35. **Controlled reconnect:** verify approved test clients negotiate the intended mode and remain functional, then review PMF/controller logs.

## Grading rubric

- 90-100%: ready to design an approved multi-layer assessment and explain its limits.
- 75-89%: capable practical investigator; revisit weak areas and repeat the corresponding labs.
- 60-74%: repeat the affected module and explain results in writing before moving on.
- Below 60%: return to network fundamentals, OS permissions and trust-boundary concepts.

Do not score success by the number of attack tools launched. Score it by reproducibility, accurate causal reasoning, minimal risk and clear remediation.

# Part V - References and next study

The following primary references were checked for this edition in December 2026; implementations and standards evolve, so recheck vendor guidance before changing production configurations.

1. **NIST SP 800-115 - Technical Guide to Information Security Testing and Assessment.** https://csrc.nist.gov/pubs/sp/800/115/final
2. **MITRE ATT&CK - Credential Access.** https://attack.mitre.org/tactics/TA0006/
3. **MITRE ATT&CK - Input Capture: Keylogging (T1056.001).** https://attack.mitre.org/techniques/T1056/001/
4. **Microsoft Learn - Sysmon events.** https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
5. **Microsoft Learn - Sysmon overview.** https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
6. **Microsoft Learn - Defender Antivirus troubleshooting and events.** https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
7. **Aircrack-ng - Official documentation.** https://www.aircrack-ng.org/documentation.html
8. **Wi-Fi Alliance - WPA3 and Wi-Fi Enhanced Open deployment guidance.** https://www.wi-fi.org/
9. **OWASP Web Security Testing Guide.** https://owasp.org/www-project-web-security-testing-guide/
10. **OpenSSH documentation.** https://www.openssh.com/manual.html
11. **Wireshark User's Guide.** https://www.wireshark.org/docs/wsug_html_chunked/
12. **pwn.college program security.** https://pwn.college/program-security/

**Further practice:** use the 120-chapter Red Team Engineering textbook for foundations and advanced systems concepts, and the previous OSI Attack Atlas for additional protocol-level case studies. Treat this book as the focused hands-on field manual for the specific reverse connection, Wi-Fi, malware, input security, credential and external-host topics.

# Appendix - Complete selected source listings

These are exact source excerpts from the packaged laboratory programs. The ZIP is the executable source of truth and also contains all other scripts, fictional datasets, generated PCAP, diagrams and check scripts. Before copying a long listing, prefer executing the supplied file directly.

## Listing A.1 - `01_scope_guard.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 35 source lines.

**Source segment 1/2:**

```python
#!/usr/bin/env python3
"""Fail-closed scope guard. Exact hosts only; no CIDR ranges or wildcards."""
import argparse, json, socket, ipaddress
from pathlib import Path

def validate_target(scope_path, host, action):
    spec=json.loads(Path(scope_path).read_text())
    targets=spec.get('targets', {})
    if host not in targets:
        raise ValueError(f'DENY: {host!r} not on exact-host authorization list')
    entry=targets[host]
    if action not in entry.get('actions',[]):
        raise ValueError(f'DENY: action {action!r} not authorized')
    expected=set(entry.get('expected_ips', []))
    if not expected:
        raise ValueError('DENY: expected_ips must not be empty')
    try:
        resolved={str(ipaddress.ip_address(host))}
    except ValueError:
        resolved={item[4][0] for item in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)}
    if not resolved or not resolved.issubset(expected):
        raise ValueError(f'DENY: resolved {sorted(resolved)} differs from pinned allowlist {sorted(expected)}')
    return sorted(resolved)

```

**Source segment 2/2:**

```python
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host'); p.add_argument('--action',default='headers')
    p.add_argument('--scope',default=str(Path(__file__).parents[1]/'fixtures/scope_local.json'))
    a=p.parse_args()
    try:
        ips=validate_target(a.scope,a.host,a.action)
    except Exception as ex:
        p.exit(2,str(ex)+'\n')
    print('ALLOW',a.host,'action',a.action,'resolved',','.join(ips))
if __name__=='__main__':main()
```

## Listing A.2 - `02_reverse_receiver.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 16 source lines.

**Source segment 1/1:**

```python
#!/usr/bin/env python3
"""Benign reverse-callback receiver, loopback only. NO shell or command execution."""
import argparse,socket,json
p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=7443);a=p.parse_args()
with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    server.bind(('127.0.0.1',a.port));server.listen(1);server.settimeout(12)
    print(f'LISTEN 127.0.0.1:{a.port}',flush=True)
    try: conn,peer=server.accept()
    except socket.timeout:raise SystemExit('No callback in 12 seconds')
    with conn:
        conn.settimeout(3)
        raw=conn.recv(1024)
        msg=json.loads(raw)
        if msg.get('type')!='LAB_HEALTHCHECK':raise ValueError('unexpected message')
        print('RECEIVED',json.dumps(msg,sort_keys=True))
```

## Listing A.3 - `03_reverse_sender.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 7 source lines.

**Source segment 1/1:**

```python
#!/usr/bin/env python3
"""Benign one-message outbound callback: sends no secrets, accepts no commands."""
import socket,json,datetime
payload={'type':'LAB_HEALTHCHECK','status':'healthy','node':'synthetic-lab','time':'static-training'}
with socket.create_connection(('127.0.0.1',7443),timeout=3) as conn:
    conn.sendall(json.dumps(payload).encode())
print('SENT',payload)
```

## Listing A.4 - `04_wifi_config_audit.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 15 source lines.

**Source segment 1/1:**

```python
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
```

## Listing A.5 - `05_deauth_capture_analysis.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 11 source lines.

**Source segment 1/1:**

```python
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
```

## Listing A.6 - `07_endpoint_event_review.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 13 source lines.

**Source segment 1/1:**

```python
#!/usr/bin/env python3
"""Synthetic event triage for suspicious startup and network behavior; no malware execution."""
import argparse,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/endpoint_events.json'));a=p.parse_args()
rows=json.loads(Path(a.file).read_text())['events'];seen={}
for e in rows:
    ident=e['process']
    seen.setdefault(ident,set()).add(e['event'])
for proc,kinds in sorted(seen.items()):
    flags={'autorun_modified','outbound_connect','unsigned_binary','input_hook'}&kinds
    if len(flags)>=2: print('REVIEW',proc,'indicators=',','.join(sorted(flags)))
print('Indicators are not proof of malware: corroborate with signed binaries, users, and host timelines.')
```

## Listing A.7 - `10_http_readonly.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 28 source lines.

**Source segment 1/2:**

```python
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
```

**Source segment 2/2:**

```python
            if k.lower() in {'strict-transport-security','content-security-policy','x-content-type-options','server'}:
                print(k+':',v)
        c.close()
    except Exception as exc: sys.exit('DENIED OR FAILED: '+str(exc))
```

## Listing A.8 - `13_input_scope_demo.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 7 source lines.

**Source segment 1/1:**

```python
#!/usr/bin/env python3
"""Visible application-scoped input exercise. Never hooks global keys or writes text."""
print('INPUT SCOPE DEMO - type only the word DEMO, no passwords or private data.')
value=input('Type DEMO: ')
if value!='DEMO': print('Unexpected word; no text saved.');raise SystemExit(1)
print('APP_INPUT_EVENT: length=4 category=letters origin=foreground_console')
print('No raw keystrokes were stored and no other programs were observed.')
```

## Listing A.9 - `18_session_policy_review.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 10 source lines.

**Source segment 1/1:**

```python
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
```

## Listing A.10 - `20_parse_80211_pcap.py`

**Purpose:** See the corresponding guided laboratory; this program uses either fictional evidence, localhost networking or exact-host scope verification. Total 25 source lines.

**Source segment 1/2:**

```python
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
```

**Source segment 2/2:**

```python
print('Frame count alone cannot prove spoofing; inspect BSSID, reason codes, timing, PMF and radio context.')
```
