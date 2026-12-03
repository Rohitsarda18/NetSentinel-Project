# NetSentinel — AI-Powered Real-Time Cyber Threat Detection & Network Intelligence Platform

NetSentinel is an enterprise-style Network Detection and Response (NDR) and Security Operations Center (SOC) platform built with **Python (Flask, Flask-SocketIO, SQLAlchemy, Scapy, Scikit-learn, ReportLab)** and **React (Tailwind CSS, Recharts, Lucide React, Socket.IO Client)**.

> **Scope & Authorization:** NetSentinel captures packet header metadata only (never passwords, cookies, tokens, or message bodies) on explicitly authorized interfaces, restricts Nmap and web security checks to configured lab allowlists, and never auto-blocks network traffic.

---

## Core Capabilities

- **Real-Time Packet Metadata Monitoring (`Scapy` + `Flask-SocketIO`)**:
  - Interface discovery (`psutil` + `scapy`), authorized interface checks, configurable BPF filters, start/stop controls, and graceful privilege handling.
  - Strict separation of **LIVE**, **DEMO (Synthetic)**, and **OFFLINE** telemetry modes.
- **Network Threat Detection Engine**:
  - Multi-port scan pattern detection, traffic rate anomaly detection, DNS query burst & high-entropy domain detection, and connection flood detection with configurable sliding windows and alert cooldown deduplication.
- **AI / ML Behavioral Anomaly Detection (`Scikit-learn Isolation Forest`)**:
  - Feature extraction over per-source behavioral windows (`packet_frequency`, `connection_frequency`, `unique_dst_ips`, `unique_dst_ports`, protocol ratios, `avg_packet_size`, `dns_request_frequency`).
  - Model persistence (`joblib`), evaluation metrics, false-positive tracking, and explicit epistemic notice that unsupervised anomaly scores indicate statistical deviation rather than confirmed cyberattacks.
- **Dynamic Risk Scoring Engine (`0–100`)**:
  - Combines category base score, event frequency, indicator count, historical recurrence, ML anomaly score, and evidence confidence into `Low (0–29)`, `Medium (30–59)`, `High (60–79)`, and `Critical (80–100)` bands without double-counting correlated events.
- **Incident Response Center**:
  - Auto-correlates alerts by source IP, category, and time window; tracks `Detected → Open → Investigating → Resolved / False Positive` lifecycle, timeline, analyst notes, status history, and audit trail.
- **Network Intelligence & Authorized VAPT**:
  - Local interface & DNS/port/connection telemetry + authorized `Nmap` asset discovery (`AUTHORIZED_LAB_TARGETS`).
  - Passive HTTP/TLS/security-header/cookie/CORS checks (`AUTHORIZED_WEB_TARGETS`), optional OWASP ZAP API alert retrieval, and manual Burp Suite JSON/XML finding import.
- **API Security & PDF Reporting**:
  - JWT + HttpOnly cookie auth, RBAC (`admin`, `analyst`, `viewer`), rate limiting, hardened headers, audit logs, and downloadable `ReportLab` PDF security reports.

---

## Project Structure

```text
netsentinel/
├── backend/
│   ├── app/
│   │   ├── api/                # Flask REST blueprints
│   │   ├── assessment/         # Passive VAPT, OWASP ZAP & Burp Suite import
│   │   ├── config/             # Environment config & structured logging
│   │   ├── detection/          # Threat detection rules & dynamic risk scorer
│   │   ├── incident_response/  # Alert-to-incident correlation engine
│   │   ├── ml_engine/          # Isolation Forest training, prediction & persistence
│   │   ├── models/             # SQLAlchemy ORM models & SQLite WAL setup
│   │   ├── monitoring/         # Scapy live capture & DEMO synthetic stream
│   │   ├── reporting/          # ReportLab PDF report generator
│   │   ├── security/           # JWT, RBAC, rate limiter, validators, audit logs
│   │   └── services/           # Telemetry pipeline, Nmap intel, settings service
│   ├── tests/                  # Pytest unit & API integration tests
│   ├── requirements.txt
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── components/         # Badges, KPI cards, status indicators
│   │   ├── context/            # AuthContext & ThemeContext (Dark/Light)
│   │   ├── hooks/              # Socket.IO real-time hook
│   │   ├── layouts/            # Collapsible SOC sidebar & topbar
│   │   ├── pages/              # All 10 SOC console pages + Login
│   │   └── services/           # Fetch API client
│   └── package.json
├── data/                       # SQLite DB, persisted ML models, PDF reports, samples
├── docs/                       # Architecture documentation
├── scripts/                    # Synthetic traffic generator CLI
├── .env.example
├── PROJECT_RULES.md
└── README.md
```

---

## Installation & Setup

### 1. Environment Configuration & SMTP Setup
```bash
cd netsentinel
cp .env.example .env
# Edit .env to set strong SECRET_KEY / JWT_SECRET_KEY, rotate default passwords,
# and configure SMTP settings for Password Recovery emails.
```

#### Password Recovery SMTP Variables
To enable email-based password reset (`POST /api/auth/forgot-password`), set these variables in `.env`:
- `FRONTEND_URL`: Base URL of the NetSentinel frontend (e.g., `http://localhost:5173`)
- `SMTP_HOST`: SMTP server hostname (e.g., `smtp.gmail.com` or internal relay)
- `SMTP_PORT`: `587` (STARTTLS) or `465` (SSL)
- `SMTP_USERNAME` / `SMTP_PASSWORD`: SMTP credentials (never commit secrets)
- `SMTP_USE_TLS`: `true` (for port 587)
- `SMTP_USE_SSL`: `false` (`true` for port 465)
- `SMTP_FROM_EMAIL` / `SMTP_FROM_NAME`: Sender address and display name
- `PASSWORD_RESET_EXPIRY_MINUTES`: Token validity window (default `15`)

> If `SMTP_HOST` is unset, password recovery clearly reports that SMTP email delivery is not configured instead of simulating fake email delivery.

### 2. Backend Setup
```bash
cd netsentinel/backend
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Frontend Setup
```bash
cd netsentinel/frontend
npm install
```

---

## Running the Application

### Start Backend (Port `5050`)
```bash
cd netsentinel/backend
.venv/bin/python run.py
```
> **Note on LIVE Scapy Capture on macOS/Linux:** Packet sniffing on hardware interfaces (e.g., `en0`) requires root or BPF device permissions (`sudo .venv/bin/python run.py`). Without elevated capture privileges, NetSentinel handles the permission check gracefully and lets you run **DEMO Mode** synthetic telemetry safely.

### Start Frontend Dev Server (Port `5173`)
```bash
cd netsentinel/frontend
npm run dev
```
Open `http://localhost:5173` in your browser.

Default seeded credentials (override via `.env` before first run):
- **Admin:** `admin` / `NetSentinel@2026!`
- **Analyst:** `analyst` / `Analyst@2026!`

---

## Running Tests & Synthetic Traffic Generator

### Backend Test Suite (`pytest`)
```bash
cd netsentinel/backend
PYTHONPATH=. .venv/bin/pytest -v
```

### Frontend Tests & Production Build
```bash
cd netsentinel/frontend
npm test
npm run build
```

### Synthetic Traffic Generator CLI
```bash
cd netsentinel
backend/.venv/bin/python scripts/synthetic_traffic_generator.py --scenario all --count 20
```
