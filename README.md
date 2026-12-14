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
    C -->|REST API| D[Splunk Enterprise]
    C -->|REST API| E[IBM QRadar]
    D --> F[Telegram alerts]
    E --> G[QRadar Offenses]
```

---

## Repository Structure

```
millisec-detection-rules/
├── .github/workflows/
│   ├── deploy-splunk.yml                 # CI/CD: deploy Splunk rules on every change
│   └── deploy-qradar.yml                 # CI/CD: deploy QRadar rules on every change
├── rules/
│   ├── splunk/                           # 15 Splunk detection rules (SPL-001 … SPL-015)
│   └── qradar/                           # 10 QRadar offense rules   (QR-001 … QR-010)
├── scripts/
│   ├── deploy_splunk.py                  # creates / updates rules via Splunk REST API
│   └── deploy_qradar.py                  # deploys rules via QRadar REST API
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

## QRadar Detection Coverage — 10 rules

These rules cover the **Windows / Active Directory** side (domain controller: Security log,
Sysmon, PowerShell, System log) and follow a typical attack chain — brute force, discovery,
credential theft, persistence and covering tracks.

| ID | Detection | Approach | MITRE ATT&CK | Severity | Status |
|----|-----------|----------|--------------|----------|--------|
| QR-001 | Windows Brute Force | ≥5 failed logons (4625) for one user in 5 min | T1110.001 | 7 | Tested ✅ |
| QR-002 | Account Created / Added to Security Group | EventID 4720, 4728, 4732, 4756 | T1136.002, T1098 | 7 | Tested ✅ |
| QR-003 | Security Log Cleared | EventID 1102 | T1070.001 | 8 | Tested ✅ |
| QR-004 | New Windows Service Installed | EventID 7045 / 4697 | T1543.003 | 7 | Tested ✅ |
| QR-005 | Encoded / Obfuscated PowerShell | `-enc`, `FromBase64String` in the command line | T1059.001 | 7 | Tested ✅ |
| QR-006 | Credential Dumping Tool Execution | mimikatz, procdump, comsvcs MiniDump, ntdsutil | T1003 | 9 | Tested ✅ |
| QR-007 | Kerberoasting | Service ticket (4769) with RC4 encryption (0x17) | T1558.003 | 7 | Tested ✅ |
| QR-008 | Registry Run Key Persistence | Value written to a Run / RunOnce key (Sysmon 13) | T1547.001 | 6 | Tested ✅ |
| QR-009 | Scheduled Task Created | `schtasks.exe /create` | T1053.005 | 6 | Tested ✅ |
| QR-010 | Discovery Command Burst | ≥5 recon commands (whoami, net, nltest …) by one user in 5 min | T1087, T1016, T1082 | 5 | Tested ✅ |

*Tested* = attack simulated on the domain controller and the rule confirmed in the QRadar offense.
During testing, QR-004 revealed that the System log reports EventID 7045 as `1073748869`
(qualifier bits); the rule was fixed in Git and redeployed automatically by the pipeline.

---

## Rule File Format

Each rule is one YAML file.

**Splunk** — `rules/splunk/*.yml`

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

**QRadar** — `rules/qradar/*.yml`

| Field | Purpose |
|-------|---------|
| `id`, `name`, `description` | Identity and documentation of the rule |
| `severity`, `mitre` | Priority and ATT&CK technique mapping |
| `offense_by` | How offenses are grouped: `username` or `log_source` |
| `filters` | Conditions `[field, operator, value]` — all must match |
| `count` | *(optional)* threshold, e.g. 5 events by the same user in 5 minutes |
| `false_positives` | Known benign causes and tuning advice |

---

## Design Principles

- **Scheduled, not real-time.** All Splunk rules run on cron schedules. On a 2-vCPU SIEM,
  real-time searches permanently occupy search slots; real-time alerts were observed being
  skipped 1,440 times a day before this was addressed.
- **Proxy-aware.** Internal / Docker proxy ranges (RFC 1918, loopback) are excluded so that each
  request is counted once, by its real client IP.
- **Robust statistics.** Baselines use median and MAD instead of mean and standard deviation, so
  logging gaps, past attacks and delayed beacons do not distort detections (SPL-007, SPL-015).
- **No blind spots from parsing.** Rules that hunt malformed traffic read the raw request line
  instead of assuming a well-formed `METHOD /path HTTP/x` structure (SPL-009, SPL-014).
- **Alert hygiene.** Overlapping windows use `throttle`; low-severity context signals use
  `notify: false` and feed correlation instead of paging analysts.
- **Cheap filter first.** Every QRadar rule starts with an Event ID filter, so heavier
  command-line and payload checks run on only a few events.

---

## Deployment

```bash
pip install -r requirements.txt
cp .env.example .env        # fill in hosts and tokens locally — never commit .env
python scripts/deploy_splunk.py
python scripts/deploy_qradar.py
```

- **Splunk** — the script creates a rule if it does not exist, or updates it to match the file
  if it does.
- **QRadar** — the API has no "create rule" endpoint, so the script packs all rules into an
  **extension package** and installs it through the Extension Management API. Re-installing
  updates existing rules instead of creating copies.

In CI, both scripts run automatically through **GitHub Actions** on every change to
`rules/splunk/` or `rules/qradar/`, with credentials provided by **GitHub Secrets**.

---

## Security

- API tokens and credentials are **never** committed. Locally they live in `.env` (git-ignored);
  in CI they are injected from GitHub Secrets.
- Workflows run only on pushes to `main` (never on pull requests) with read-only repository
  permissions.

---

## Author

**Elmir** — MilliSec Blue Team · SIEM / Detection Engineering
