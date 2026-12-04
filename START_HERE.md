# Advanced Adversary Techniques Lab Book - Start Here

Book: `Advanced_Adversary_Techniques_Real_System_Lab_Book.pdf`  
Source: `Advanced_Adversary_Techniques_Labs_and_Diagrams.zip`

## 1. Unpack and run offline tests

    python3 labs/22_triage_tests.py

Expected: fifteen PASS lines plus one final summary. No external network access or wireless transmission is performed.

## 2. Start the bounded reverse-callback exercise

Terminal A:

    python3 labs/02_reverse_receiver.py

Terminal B:

    python3 labs/03_reverse_sender.py

This is **not** a shell. Only a fixed health-check JSON message is transmitted to 127.0.0.1.

## 3. Investigate wireless security without sending attack frames

    python3 labs/04_wifi_config_audit.py
    python3 labs/11_make_offline_deauth_pcap.py
    python3 labs/20_parse_80211_pcap.py

Optional: `wireshark fixtures/synthetic_deauth.pcap`.

## 4. Review endpoint and identity evidence

    python3 labs/07_endpoint_event_review.py
    python3 labs/06_credential_event_review.py
    python3 labs/17_access_graph_audit.py
    python3 labs/19_incident_timeline.py

## 5. Remote owned host

Create a private file based on `fixtures/scope_remote_TEMPLATE.json` with your **actual authorized** exact target and pinned IP. Documentation IPs are not real scan targets. Review the book's Lab 20. The only external request script makes a single TLS-validated HEAD request to an approved pinned IP.

## Limits

This pack does not contain executable stealth malware, covert global keyboard collectors, payloads that steal credentials, disruptive wireless frame transmitters, reverse shells or arbitrary-host compromise automation. Real systems can still be audited with explicit authority and read-only tool commands from the manual.
