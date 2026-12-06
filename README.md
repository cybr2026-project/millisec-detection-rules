# MilliSec — SIEM Detection Rules (Detection as Code)

Centralized, version-controlled detection-rule repository for the **MilliSec Blue Team SOC**.

Every detection rule for our two SIEM platforms — **Splunk Enterprise** and **IBM QRadar** —
is authored, reviewed and stored *here* in Git, then shipped to the live SIEMs automatically
through their REST APIs. Rules are **never edited inside the SIEM UI**; GitHub is the single
source of truth.

---

## Why Detection as Code?

- **Version history** — every change to a rule is tracked (who, what, when).
- **Rollback** — a broken rule can be reverted to any previous version instantly.
- **Peer review** — changes go through Pull Requests before reaching production.
- **One source, many SIEMs** — the same workflow deploys to both Splunk and QRadar.
- **Resilience** — if a SIEM is rebuilt, all detections are redeployed from Git.

---

## Architecture

```mermaid
flowchart LR
    DEV[Analyst writes / edits rule] --> REPO[(GitHub Repository)]
    REPO -->|REST API| SPL[Splunk Enterprise]
    REPO -->|REST API| QRA[IBM QRadar]
    SPL --> ALERT1[Alerts / Telegram]
    QRA --> ALERT2[Offenses]
```

---

## Repository Structure

```
millisec-detection-rules/
├── README.md
├── rules/
│   ├── splunk/        # 15 Splunk detection rules (one file per rule)
│   └── qradar/        # 10 QRadar offense rules (one file per rule)
├── scripts/
│   ├── deploy_splunk.py   # pushes Splunk rules via REST API
│   └── deploy_qradar.py   # pushes QRadar rules via REST API
└── .github/
    └── workflows/     # CI/CD: auto-deploy on every commit
```

---

## Detection Coverage

### Splunk — 15 rules (web application & endpoint)

| ID | Detection | MITRE ATT&CK | Severity | Status |
|----|-----------|--------------|----------|--------|
| SPL-001 | SQL Injection | T1190 | High | Planned |
| SPL-002 | Cross-Site Scripting (XSS) | T1059.007 | High | Planned |
| SPL-003 | Local / Remote File Inclusion | T1505.003 | High | Planned |
| SPL-004 | OS Command Injection | T1059 | Critical | Planned |
| SPL-005 | Path Traversal | T1083 | Medium | Planned |
| SPL-006 | Login Brute Force (401 spike) | T1110 | High | Planned |
| SPL-007 | Broken Access Control (403 spike) | T1548 | Medium | Planned |
| SPL-008 | Security Scanner User-Agent | T1595 | Medium | Planned |
| SPL-009 | HTTP Flood / DDoS | T1498 | High | Planned |
| SPL-010 | Sensitive File Access (.env/.git) | T1083 | High | Planned |
| SPL-011 | Server-Side Request Forgery (SSRF) | T1190 | High | Planned |
| SPL-012 | Insecure Deserialization Payload | T1190 | High | Planned |
| SPL-013 | Canarytoken / Honeytoken Access | T1546 | Critical | Planned |
| SPL-014 | Suspicious Process (Sysmon EID 8/10) | T1055 | Critical | Planned |
| SPL-015 | Backup Job Failure | T1490 | Medium | Planned |

### QRadar — 10 offense rules (Windows Server & AD)

| ID | Detection | MITRE ATT&CK | Severity | Status |
|----|-----------|--------------|----------|--------|
| QRA-001 | New User Account Created | T1136.001 | Medium | Planned |
| QRA-002 | User Added to Privileged Group | T1098 | High | Planned |
| QRA-003 | Server Logon Brute Force | T1110 | High | Planned |
| QRA-004 | Account Lockout | T1110 | Medium | Planned |
| QRA-005 | Audit Log Cleared (EID 1102) | T1070.001 | Critical | Planned |
| QRA-006 | Suspicious Service Installed | T1543.003 | High | Planned |
| QRA-007 | Scheduled Task Created | T1053.005 | Medium | Planned |
| QRA-008 | Encoded PowerShell Command | T1059.001 | High | Planned |
| QRA-009 | Sensitive Privilege Use | T1548 | High | Planned |
| QRA-010 | LSASS Access (Credential Dump) | T1003.001 | Critical | Planned |

---

## Deployment

```bash
# Splunk
python scripts/deploy_splunk.py

# QRadar
python scripts/deploy_qradar.py
```

Credentials (host, token) are read from environment variables — **never** hard-coded.

---

## Security

- API tokens and credentials are **never** committed. They live in a local `.env`
  file (listed in `.gitignore`).
- See `.env.example` for the required variables.

---

## Author

**Elmir** — MilliSec Blue Team · SIEM / Detection Engineering
