# NetSentinel Project Rules & Security Guardrails

1. **Authorized Scope Only**
   - Packet capture is permitted only on interfaces listed in `authorized_interfaces`.
   - Nmap discovery is permitted only against targets inside `authorized_lab_targets`.
   - Web assessments are permitted only against origins inside `authorized_web_targets`.
   - Automated exploitation is strictly prohibited.

2. **Metadata-Only Collection & Privacy**
   - Never capture, log, or store passwords, cookies, authorization tokens, API keys, or private message payloads.
   - HTTP inspection records only the HTTP method and `Host` header.

3. **Non-Disruptive SOC Operations**
   - NetSentinel is a detection, correlation, and investigation platform; it must never automatically block or drop network connections.

4. **Telemetry Honesty (LIVE vs DEMO)**
   - Real measurements and synthetic demo traffic must remain tagged (`is_synthetic`) and visually distinguishable across dashboards, alerts, incidents, and PDF reports.
   - Unsupervised ML anomaly scores indicate statistical deviation only and must never be presented as confirmed cyberattacks without corroboration.
