# MilliSec — SIEM Detection Rules (Detection as Code)

Centralized, version-controlled detection-rule repository for the **MilliSec Blue Team SOC**.

All detection rules for our SIEM platforms — **Splunk Enterprise** and **IBM QRadar** — are
authored, reviewed and stored *here* in Git, then shipped to the live SIEMs automatically through
their REST APIs. Rules are **never created or edited inside the SIEM UI**; this repository is the
single source of truth. Updating a rule means changing its file here — the pipeline pushes the
change to the SIEM.

---

## Why Detection as Code?

- **Version history** — every change to a rule is tracked (who, what, when, why).
- **Rollback** — a broken rule can be reverted to any previous version instantly.
- **Peer review** — changes go through commits / Pull Requests before reaching production.
- **One workflow, many SIEMs** — the same process deploys to Splunk and QRadar.
- **Resilience** — if a SIEM is rebuilt, all detections are redeployed from Git in minutes.

---

## Architecture

```mermaid
flowchart LR
    A[Analyst edits rule YAML] --> B[(GitHub Repository)]
    B -->|push| C[GitHub Actions]
    C -->|REST API :8089| D[Splunk Enterprise]
    C -->|REST API| E[IBM QRadar]
    D --> F[Telegram alerts]
    E --> G[QRadar Offenses]
```

---

## Repository Structure

```
millisec-detection-rules/
├── .github/workflows/deploy-splunk.yml   # CI/CD: deploy on every change
├── rules/
│   ├── splunk/                           # 15 Splunk detection rules (SPL-001 … SPL-015)
│   └── qradar/                           # 10 QRadar offense rules (planned)
├── scripts/
│   └── deploy_splunk.py                  # creates / updates rules via Splunk REST API
├── requirements.txt
├── .env.example                          # required variables (no real secrets)
└── README.md
```

---

## Splunk Detection Coverage — 15 rules

These rules are **behavioural**: they complement the signature-based OWASP Top 10 rules already
running on the web SIEM (SQLi, XSS, command injection, path traversal, …) by detecting *how* a
client behaves — volume, rhythm, structure, identity and sequence — rather than *what* a single
request contains.

| ID | Detection | Approach | MITRE ATT&CK | Severity | Status |
|----|-----------|----------|--------------|----------|--------|
| SPL-001 | HTTP Method Tampering | Dangerous methods (PUT, DELETE, TRACE, CONNECT, PATCH) | T1595 | Medium | Tested ✅ |
| SPL-002 | Data Exfiltration (Large Outbound Volume) | Sum of response bytes per client (>1 MB / 5 min) | T1030 | High | Tested ✅ |
| SPL-003 | Oversized URI (Exploit Payload) | URI length > 300 characters | T1190 | High | Tested ✅ |
| SPL-004 | Double-Encoded / Obfuscated URI | `%25XX` double encoding, excessive percent-encoding | T1027 | Medium | Tested ✅ |
| SPL-005 | Missing User-Agent (Scripted Client) | No / empty User-Agent, ≥3 requests | T1595 | Medium | Tested ✅ (real attacker) |
| SPL-006 | User-Agent Rotation | ≥5 distinct User-Agents from one IP in 10 min | T1036 | Medium | Tested ✅ (real attacker) |
| SPL-007 | Periodic Beaconing (Jitter-Tolerant) | Median interval + regularity score, tolerant to ~70% jitter | T1071.001 | High | Tested ✅ |
| SPL-008 | Object ID Enumeration (IDOR / BOLA) | ≥20 distinct numeric values of one parameter in 5 min | T1213 | High | Tested ✅ |
| SPL-009 | Protocol Anomaly / Non-HTTP Probing | Malformed request lines, TLS/Redis/MongoDB/SSH probes, HTTP/1.0 | T1046 | Medium | Tested ✅ (real attackers) |
| SPL-010 | Traffic from Previously Unseen Country | 7-day geographic baseline, first-seen country | T1595 | Low | Tested ✅ |
| SPL-011 | Brute Force Followed by Successful Login | ≥5 failures then success, ordered in time | T1110, T1078 | Critical | Validated (deploy-only) |
| SPL-012 | Credential Stuffing (Distributed) | ≥10 IPs, ≥30 failures, ≤5 attempts per IP | T1110.004 | High | Validated (deploy-only) |
| SPL-013 | Payload-Induced Server Errors (Fuzzing) | 5xx concentrated on one client vs. all other traffic | T1190 | High | Validated on live data |
| SPL-014 | Multi-Stage Attack Correlation (Risk-Based) | ≥3 of 11 behavioural signal categories per IP in 1 h | T1595, T1190, T1027 | High / Critical | Tested ✅ |
| SPL-015 | Statistical Traffic Volume Anomaly | Robust z-score (median / MAD) over 7-day baseline | T1498, T1499 | High | Tested ✅ |

*Tested* = attack simulated and detection confirmed in Splunk. *Validated (deploy-only)* = search
verified syntactically; the target endpoint is on the intranet and is exercised in production.

---

## Rule File Format

Each rule is one YAML file in `rules/splunk/`:

| Field | Purpose |
|-------|---------|
| `id`, `name`, `description` | Identity and documentation of the rule |
| `severity`, `mitre` | Priority and ATT&CK technique mapping |
| `schedule` | `cron`, `earliest`, `latest` — when it runs and which window it inspects |
| `alert` | Trigger condition (number of results > 0) |
| `throttle` | *(optional)* suppress repeat alerts per field for a period |
| `notify` | *(optional)* `false` = record in Splunk only, do not send Telegram |
| `search` | The SPL detection logic |
| `false_positives` | Known benign causes and tuning advice |

---

## Design Principles

- **Scheduled, not real-time.** All rules run on cron schedules. On a 2-vCPU SIEM, real-time
  searches permanently occupy search slots; real-time alerts were observed being skipped
  1,440 times a day before this was addressed.
- **Proxy-aware.** Internal / Docker proxy ranges (RFC 1918, loopback) are excluded so that each
  request is counted once, by its real client IP.
- **Robust statistics.** Baselines use median and MAD instead of mean and standard deviation, so
  logging gaps, past attacks and delayed beacons do not distort detections (SPL-007, SPL-015).
- **No blind spots from parsing.** Rules that hunt malformed traffic read the raw request line
  instead of assuming a well-formed `METHOD /path HTTP/x` structure (SPL-009, SPL-014).
- **Alert hygiene.** Overlapping windows use `throttle`; low-severity context signals use
  `notify: false` and feed correlation instead of paging analysts.

---

## Deployment

```bash
pip install -r requirements.txt
cp .env.example .env        # fill in Splunk host and token locally — never commit .env
python scripts/deploy_splunk.py
```

The script creates a rule in Splunk if it does not exist, or updates it to match the file if it
does. In CI, the same script runs automatically through GitHub Actions on every change to
`rules/splunk/`, with credentials provided by **GitHub Secrets**.

---

## Security

- API tokens and credentials are **never** committed. Locally they live in `.env` (git-ignored);
  in CI they are injected from GitHub Secrets.
- The Splunk management port (8089) and HEC port (8088) are restricted by AWS security groups to
  known sources only.

---

## Author

**Elmir** — MilliSec Blue Team · SIEM / Detection Engineering
