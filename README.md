# WireHook AI — AI-Assisted SOC Workbench

**WireHook AI** is an AI-assisted Security Operations Center (SOC) workbench that unifies **raw `.pcap` / `.pcapng` network packet capture inspection** with **spear-phishing header & malicious URL sandbox analysis**. By pairing deterministic packet/header forensics with live multi-source threat intelligence (VirusTotal, AbuseIPDB, WHOIS, X.509 SSL inspection) and Gemini LLM reasoning, WireHook AI transforms noisy telemetry into correlated, plain-English executive incident briefs and actionable firewall remediation rules.

---

## Table of Contents

1. [Core Capabilities & Architecture](#1-core-capabilities--architecture)
2. [Full Repository & File Structure](#2-full-repository--file-structure)
3. [Prerequisites & API Keys](#3-prerequisites--api-keys)
4. [Local Installation & Setup](#4-local-installation--setup)
5. [Environment Configuration](#5-environment-configuration)
6. [API Reference](#6-api-reference)
7. [SOC Analyst Triage Playbook](#7-soc-analyst-triage-playbook)
8. [Testing & Security Hardening](#8-testing--security-hardening)

---

## 1. Core Capabilities & Architecture

```
┌─────────────────────────┐       ┌───────────────────────────────┐
│   PCAP Capture Engine   │       │   Phishing & URL Sandbox      │
│  • Scapy + PyShark/TSK  │       │  • RFC-822 Header & Hop Trace │
│  • Protocol & Talkers   │       │  • SPF / DKIM / DMARC Audit   │
│  • Port Scan / C2 / DNS │       │  • Safe Redirect Unshortener  │
└────────────┬────────────┘       └───────────────┬───────────────┘
             │                                    │
             ▼                                    ▼
┌─────────────────────────────────────────────────────────────────┐
│             Shared Threat Intel & Enrichment Bridge             │
│  VirusTotal v3  •  AbuseIPDB v2  •  WHOIS Age  •  X.509 SSL     │
│             (1-Hour In-Memory TTL Quota Cache)                  │
└────────────────────────────────┬────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────┐
│          Cross-Artifact Correlator & Gemini LLM Engine          │
│  • Multi-Vector Attack Detection (Email Link -> Network Traffic)│
│  • Plain-English SOC Executive Brief & Risk Scoring (0–100)     │
│  • Copy-Paste iptables & Cisco IOS ACL Containment Rules        │
└─────────────────────────────────────────────────────────────────┘
```

### Core Features Breakdown

#### 1. Hybrid Network Packet Inspection Engine (`.pcap` / `.pcapng`)
* **Dual-Engine Forensics:** Combines **Scapy** (`rdpcap`) for high-speed layer-3/4 header parsing with **PyShark / TShark** for deep TLS handshake Server Name Indication (SNI) extraction.
* **Traffic Telemetry & Top Talkers:** Computes capture duration, start/end UTC timestamps, protocol distribution (`TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, `TLS`), and ranks the top 10 highest-bandwidth `(src_ip, dst_ip)` conversation pairs.
* **Binary Magic-Byte Validation:** Inspects uploaded file headers (`\xd4\xc3\xb2\xa1`, `\xa1\xb2\xc3\xd4`, `\x4d\x3c\xb2\xa1`, `\xa1\xb2\x3c\x4d`, `\x0a\x0d\x0d\x0a`) and enforces a 50 MB ceiling before invoking packet parsers.
* **Public IOC Extraction:** Automatically filters out private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback, and multicast addresses to isolate routable external IPs and DNS/SNI domains.

#### 2. Rule-Based Network Anomaly Detection
* **`NET-SCAN-001` (Port Scan Detection — `HIGH`):** Flags source IPs probing more than 20 distinct destination ports on a target host within a 60-second window.
* **`NET-C2-002` (Periodic C2 Beaconing — `HIGH`):** Detects automated Command-and-Control callbacks by measuring TCP SYN inter-arrival jitter (coefficient of variation $CV < 0.15$ across $\ge 6$ intervals).
* **`NET-DNS-003` (DNS Tunneling Exfiltration — `CRITICAL`):** Calculates Shannon entropy ($H = -\sum p_i \log_2 p_i$) on leftmost DNS query subdomains and flags labels $\ge 20$ characters with $H > 3.8$.
* **`NET-CRED-004` (Cleartext Credential Exposure — `CRITICAL`):** Scans unencrypted TCP payloads on ports `21`, `80`, `110`, `143`, and `8080` for `HTTP Basic Auth`, `FTP USER/PASS`, and plaintext `password=` strings.

#### 3. Spear-Phishing Header & URL Sandbox
* **RFC-822 Header & Spoofing Audit:** Parses `From`, `Return-Path`, `Reply-To`, `Subject`, and `X-Originating-IP` headers, flagging domain mismatches between sender and return/reply addresses.
* **Chronological SMTP Relay Tracer:** Reverses top-down `Received:` headers into chronological hop-by-hop delivery paths (`from_host`, `by_host`, public relay IP, and timestamp).
* **Email Authentication Verification:** Audits `Authentication-Results:` and `Received-SPF:` headers to extract normalized `SPF`, `DKIM`, and `DMARC` pass/fail statuses.
* **Non-Destructive Link Unshortener:** Extracts links from email headers and HTML/text bodies, follows HTTP `301/302/303/307/308` redirect chains step-by-step without executing JavaScript, resolves URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.), and flags high-risk TLDs (`.xyz`, `.top`, `.tk`, `.icu`, `.click`).

#### 4. Shared Threat Intelligence & Quota Caching
* **VirusTotal v3 Integration:** Queries IPv4 addresses, domains, and URLs (base64url ID format) for `harmless`, `malicious`, `suspicious`, and `undetected` vendor counts plus top flagging security engines.
* **AbuseIPDB v2 Integration:** Retrieves IP abuse confidence scores (`0–100%`), ISP details, country codes, and historical abuse report counts while bypassing private IPs.
* **WHOIS Registration Age Inspector:** Computes domain age in days and flags newly registered domains (`< 30 days`) commonly used in throwaway phishing campaigns.
* **Live X.509 SSL/TLS Certificate Inspector:** Connects over port `443` to inspect certificate validity windows, issuer/subject strings, Subject Alternative Names (SANs), and self-signed status.
* **1-Hour In-Memory TTL Cache:** Caches external threat intelligence responses for 3,600 seconds to prevent duplicate outbound calls and preserve free-tier API quotas.

#### 5. Cross-Artifact Correlation & Gemini AI Synthesis
* **PCAP Auto-Enrichment Bridge:** Automatically scores the top 5 public IPs and domains extracted from every uploaded PCAP against VirusTotal, AbuseIPDB, and WHOIS.
* **Multi-Vector Attack Correlator (`CORRELATED_EMAIL_NETWORK_ATTACK`):** Cross-matches external IPs and hostnames from network PCAPs against email relay IPs and unshortened phishing URLs to confirm whether a user clicked a malicious link and initiated outbound network traffic.
* **Gemini LLM SOC Reasoning & Containment Generator:** Produces a 3-paragraph plain-English PCAP incident summary, evaluates email social engineering lures (`0–100` risk score and attack category), and synthesizes a unified Markdown Executive Brief complete with copy-paste `iptables` and Cisco IOS ACL firewall block rules.

---

## 2. Full Repository & File Structure

```text
wirehook-ai/
├── backend/                                      # Python 3.10+ FastAPI Backend Service
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                               # FastAPI app initialization, lifespan key validation, CORS & routers
│   │   ├── api/
│   │   │   ├── __init__.py
│   │   │   └── endpoints/
│   │   │       ├── __init__.py
│   │   │       ├── pcap.py                       # POST /api/pcap/upload (magic-byte & size validation)
│   │   │       ├── phishing.py                   # POST /api/phishing/analyze (header, auth, URL & LLM pipeline)
│   │   │       ├── threat_intel.py               # GET /api/threat/lookup (standalone IP/domain/URL enrichment)
│   │   │       └── analysis.py                   # POST /api/analysis/synthesize (unified brief & firewall rules)
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   ├── config.py                         # Pydantic BaseSettings loader & startup API key validator
│   │   │   └── cache.py                          # 1-hour in-memory async TTL cache decorator
│   │   ├── schemas/
│   │   │   ├── __init__.py
│   │   │   ├── threat_intel.py                   # VirusTotalResult, AbuseIPDBResult, WhoisResult, SSLCertResult, EnrichedIOC
│   │   │   ├── pcap.py                           # TopTalker, AnomalyAlert, PcapAnalysisResponse
│   │   │   └── phishing.py                       # PhishingAnalyzeRequest, RelayHop, URLInspectionResult, PhishingAnalysisResponse
│   │   ├── services/
│   │   │   ├── __init__.py
│   │   │   ├── http_client.py                    # Resilient async HTTPX client wrapper (timeouts, 429/403 handling)
│   │   │   ├── virustotal_service.py             # VirusTotal API v3 IP, domain, and base64url scanner
│   │   │   ├── abuseipdb_service.py              # AbuseIPDB API v2 IP reputation & RFC1918 filter
│   │   │   ├── whois_service.py                  # Async python-whois domain creation date & <30-day age flagger
│   │   │   ├── ssl_inspector.py                  # Live port-443 X.509 SSL certificate & SAN inspector
│   │   │   ├── pcap_parser.py                    # Scapy & PyShark hybrid packet capture parser
│   │   │   ├── anomaly_detector.py               # Port scan, C2 beaconing, DNS tunneling & cleartext detectors
│   │   │   ├── ioc_extractor.py                  # Deduplicated public IPv4 & DNS/SNI domain extractor
│   │   │   ├── header_parser.py                  # RFC-822 header parser, SMTP hop tracer & spoofing detector
│   │   │   ├── email_auth.py                     # SPF, DKIM & DMARC Authentication-Results parser
│   │   │   ├── url_analyzer.py                   # Email link extractor, redirect chain tracer & TLD inspector
│   │   │   ├── phishing_enrichment.py            # Parallel Threat Intel enrichment & baseline risk scorer
│   │   │   ├── enrichment_bridge.py              # Auto-enrichment bridge for top PCAP public IPs & domains
│   │   │   ├── correlator.py                     # Cross-artifact IOC matcher (Email <-> PCAP traffic)
│   │   │   ├── llm_pcap.py                       # Gemini LLM plain-English PCAP incident summarizer
│   │   │   ├── llm_phishing.py                   # Gemini LLM social engineering & phishing tactic evaluator
│   │   │   └── llm_synthesis.py                  # Unified SOC Executive Brief & iptables/Cisco ACL generator
│   │   └── utils/
│   │       ├── __init__.py
│   │       └── security.py                       # URL defanging utility (hxxp / [.]) & upload cleanup helpers
│   ├── tests/
│   │   ├── __init__.py
│   │   ├── test_pcap.py                          # Pytest suite for benign/malicious PCAP parsing & anomalies
│   │   └── test_phishing.py                      # Pytest suite for spoofed headers, auth failures & URL chains
│   ├── uploads/                                  # Ephemeral .pcap/.pcapng staging directory (git-ignored)
│   ├── .env.example                              # Environment variable template
│   ├── .env                                      # Local API keys configuration (git-ignored)
│   └── requirements.txt                          # Python backend dependencies
├── frontend/                                     # React 18 + Vite + Tailwind CSS Light-Mode UI
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   │   ├── pcap/
│   │   │   │   ├── PcapUploader.jsx              # Drag-and-drop .pcap/.pcapng file upload zone
│   │   │   │   ├── ProtocolCharts.jsx            # Recharts interactive protocol distribution & talkers charts
│   │   │   │   ├── AnomalyList.jsx               # Severity-badged network anomaly alerts list
│   │   │   │   └── IocTable.jsx                  # Searchable extracted IP/domain table with clipboard copy
│   │   │   ├── phishing/
│   │   │   │   ├── PhishingForm.jsx              # Raw RFC-822 header, email body & URL sandbox input form
│   │   │   │   ├── AuthStatusBadges.jsx          # Color-coded SPF / DKIM / DMARC pass/fail pills
│   │   │   │   └── RelayTimeline.jsx             # Chronological SMTP relay hop path visualizer
│   │   │   ├── threat/
│   │   │   │   ├── ThreatIntelCard.jsx           # VirusTotal, AbuseIPDB, WHOIS & SSL detail cards
│   │   │   │   └── ScoreGauge.jsx                # Weighted 0–100 multi-factor threat risk gauge
│   │   │   └── ai/
│   │   │       ├── ExecutiveBrief.jsx            # Formatted Markdown SOC Executive Brief viewer
│   │   │       └── RemediationActions.jsx        # Copy-paste iptables / Cisco ACL rules & JSON/PDF export
│   │   ├── services/
│   │   │   └── api.js                            # Centralized Axios client for backend endpoints
│   │   ├── App.jsx                               # Main Light-Mode SOC Workbench shell & workspace state
│   │   ├── index.css                             # Tailwind CSS directives & print stylesheet rules
│   │   └── main.jsx                              # React DOM root mount
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── .gitignore                                    # Excludes .env, venv/, uploads/*.pcap, node_modules/, dist/
├── docker-compose.yml                            # Multi-container orchestration (Backend + Frontend)
└── README.md                                     # Master engineering & SOC operating documentation
```

---

## 3. Prerequisites & API Keys

### System Requirements
* **Python 3.10+** (`python --version`)
* **Node.js 18+ & npm** (`node -v`, `npm -v`)
* **Wireshark / TShark CLI** (Required runtime binary for PyShark TLS SNI inspection)
  * **Windows:** Install Wireshark and add `C:\Program Files\Wireshark` to your System `PATH`.
  * **Linux (Ubuntu/Debian):** `sudo apt-get update && sudo apt-get install -y tshark`
  * **macOS:** `brew install --cask wireshark`
* **Git CLI**

### External API Keys (Free Tier Compatible)
1. **VirusTotal v3 API Key:** Register at [virustotal.com](https://www.virustotal.com) → Profile → *API Key*.
2. **AbuseIPDB v2 API Key:** Register at [abuseipdb.com](https://www.abuseipdb.com) → Account → *API* → *Create Key*.
3. **Google Gemini API Key:** Create a key at [aistudio.google.com](https://aistudio.google.com) → *API Keys*.

---

## 4. Local Installation & Setup

### Step 1: Clone the Repository
```bash
git clone https://github.com/your-org/wirehook-ai.git
cd wirehook-ai
```

### Step 2: Backend Setup (FastAPI)

**Windows (Command Prompt):**
```cmd
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

**Linux / macOS:**
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Start the FastAPI backend server:
```bash
uvicorn app.main:app --reload
```
* **Backend Health Check:** `http://127.0.0.1:8000/health`
* **Interactive Swagger Docs:** `http://127.0.0.1:8000/docs`

### Step 3: Frontend Setup (React + Vite)
Open a second terminal window:
```bash
cd frontend
npm install
npm run dev
```
* **Frontend Dashboard URL:** `http://localhost:5173`

---

## 5. Environment Configuration

Edit `backend/.env` with your API credentials:
```env
VIRUSTOTAL_API_KEY=your_virustotal_v3_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_v2_api_key
LLM_API_KEY=your_google_gemini_api_key
MAX_UPLOAD_SIZE_MB=50
```

> **Graceful Degradation:** WireHook AI validates keys at startup. If any external key is omitted, the service logs a startup warning and falls back to deterministic local heuristics without crashing.

---

## 6. API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service liveness check returning `{"status": "ok"}`. |
| `POST` | `/api/pcap/upload` | Accepts `multipart/form-data` (`.pcap` / `.pcapng`, max 50 MB). Validates magic bytes, extracts protocols/talkers/anomalies, auto-enriches top public IOCs, and generates an AI network summary. |
| `POST` | `/api/phishing/analyze` | Accepts JSON (`raw_headers`, `email_body`, `target_urls`). Audits SPF/DKIM/DMARC, traces SMTP hops, unshortens URLs, enriches IOCs, and scores social engineering risk (`0–100`). |
| `GET` | `/api/threat/lookup` | Queries a single IP, domain, or URL directly against VirusTotal, AbuseIPDB, WHOIS, and SSL inspectors. |
| `POST` | `/api/analysis/synthesize` | Accepts `pcap_analysis` and/or `phishing_analysis` objects. Runs cross-artifact IOC correlation and outputs a Markdown SOC Executive Brief plus `iptables` and Cisco ACL block rules. |

### Example `curl` Verification
```bash
# 1. Verify backend health
curl http://127.0.0.1:8000/health

# 2. Upload a packet capture
curl -X POST http://127.0.0.1:8000/api/pcap/upload -F "file=@sample.pcap"

# 3. Analyze suspicious email headers & body
curl -X POST http://127.0.0.1:8000/api/phishing/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "raw_headers": "From: security@paypal.com\nReturn-Path: <bounce@evil-login.xyz>\nAuthentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail",
    "email_body": "Verify your account at http://evil-login.xyz/auth",
    "target_urls": []
  }'
```

---

## 7. SOC Analyst Triage Playbook

1. **Ingest Phishing Artifact:** Paste raw RFC-822 email headers and message body into the **Phishing Sandbox**. Review `SPF/DKIM/DMARC` badges, domain registration age (`< 30 days` flagged), and unshortened redirect destinations.
2. **Ingest Endpoint/Perimeter PCAP:** Upload the corresponding host or gateway `.pcap` trace into **PCAP Analysis**. Inspect protocol anomalies (`NET-SCAN-001`, `NET-C2-002`, `NET-DNS-003`, `NET-CRED-004`) and auto-enriched external talker scores.
3. **Correlate & Contain:** Trigger **Unified Executive Brief** synthesis (`/api/analysis/synthesize`) to check for `CORRELATED_EMAIL_NETWORK_ATTACK` overlaps, export the JSON/PDF report for incident ticketing, and apply the generated `iptables` or Cisco ACL containment rules at the perimeter.

---

## 8. Testing & Security Hardening

* **Binary Magic-Byte Validation:** Upload endpoints inspect file headers (`\xd4\xc3\xb2\xa1`, `\xa1\xb2\xc3\xd4`, `\x0a\x0d\x0d\x0a`) to reject disguised executables or text files before invoking packet parsers.
* **Non-Destructive Link Sandboxing:** URL redirect tracing uses `follow_redirects=False` step-by-step HTTP resolution without executing client-side JavaScript or downloading payloads.
* **URL Defanging & Ephemeral Upload Cleanup:** Report views defang active links (`http` → `hxxp`, `.` → `[.]`), and background tasks purge uploaded `.pcap` files after analysis.
* **API Quota Protection:** Outbound VirusTotal, AbuseIPDB, WHOIS, and SSL lookups are cached in memory for 3,600 seconds (`backend/app/core/cache.py`).
* **Automated Test Suite:**
  ```bash
  cd backend
  pytest tests/
  ```