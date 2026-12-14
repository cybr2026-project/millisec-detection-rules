MilliSec — SIEM Detection Rules (Detection as Code)

Centralized, version-controlled detection-rule repository for the MilliSec Blue Team SOC.

All detection rules for our SIEM platforms — Splunk Enterprise and IBM QRadar — are authored, reviewed and stored here in Git, then shipped to the live SIEMs automatically through their REST APIs. Rules are never created or edited inside the SIEM UI; this repository is the single source of truth. Updating a rule means changing its file here — the pipeline pushes the change to the SIEM.

Why Detection as Code?
Version history — every change to a rule is tracked (who, what, when, why).
Rollback — a broken rule can be reverted to any previous version instantly.
Peer review — changes go through commits / Pull Requests before reaching production.
One workflow, many SIEMs — the same process deploys to Splunk and QRadar.
Resilience — if a SIEM is rebuilt, all detections are redeployed from Git in minutes.
Architecture
push
REST API :8089
REST API
Analyst edits rule YAML
GitHub Repository
GitHub Actions
Splunk Enterprise
IBM QRadar
Telegram alerts
QRadar Offenses
Repository Structure
millisec-detection-rules/
├── .github/workflows/
│   ├── deploy-splunk.yml                 # CI/CD: deploy Splunk rules on every change
│   └── deploy-qradar.yml                 # CI/CD: deploy QRadar rules on every change
├── rules/
│   ├── splunk/                           # 15 Splunk detection rules (SPL-001 … SPL-015)
│   └── qradar/                           # 10 QRadar offense rules   (QR-001 … QR-010)
├── scripts/
│   ├── deploy_splunk.py                  # creates / updates rules via Splunk REST API
│   └── deploy_qradar.py                  # builds an extension package, installs it via QRadar REST API
├── soar-playbooks/                       # SOAR playbooks (separate task)
├── requirements.txt
├── .env.example                          # required variables (no real secrets)
└── README.md
Splunk Detection Coverage — 15 rules

These rules are behavioural: they complement the signature-based OWASP Top 10 rules already running on the web SIEM (SQLi, XSS, command injection, path traversal, …) by detecting how a client behaves — volume, rhythm, structure, identity and sequence — rather than what a single request contains.

ID	Detection	Approach	MITRE ATT&CK	Severity	Status
SPL-001	HTTP Method Tampering	Dangerous methods (PUT, DELETE, TRACE, CONNECT, PATCH)	T1595	Medium	Tested ✅
SPL-002	Data Exfiltration (Large Outbound Volume)	Sum of response bytes per client (>1 MB / 5 min)	T1030	High	Tested ✅
SPL-003	Oversized URI (Exploit Payload)	URI length > 300 characters	T1190	High	Tested ✅
SPL-004	Double-Encoded / Obfuscated URI	%25XX double encoding, excessive percent-encoding	T1027	Medium	Tested ✅
SPL-005	Missing User-Agent (Scripted Client)	No / empty User-Agent, ≥3 requests	T1595	Medium	Tested ✅ (real attacker)
SPL-006	User-Agent Rotation	≥5 distinct User-Agents from one IP in 10 min	T1036	Medium	Tested ✅ (real attacker)
SPL-007	Periodic Beaconing (Jitter-Tolerant)	Median interval + regularity score, tolerant to ~70% jitter	T1071.001	High	Tested ✅
SPL-008	Object ID Enumeration (IDOR / BOLA)	≥20 distinct numeric values of one parameter in 5 min	T1213	High	Tested ✅
SPL-009	Protocol Anomaly / Non-HTTP Probing	Malformed request lines, TLS/Redis/MongoDB/SSH probes, HTTP/1.0	T1046	Medium	Tested ✅ (real attackers)
SPL-010	Traffic from Previously Unseen Country	7-day geographic baseline, first-seen country	T1595	Low	Tested ✅
SPL-011	Brute Force Followed by Successful Login	≥5 failures then success, ordered in time	T1110, T1078	Critical	Validated (deploy-only)
SPL-012	Credential Stuffing (Distributed)	≥10 IPs, ≥30 failures, ≤5 attempts per IP	T1110.004	High	Validated (deploy-only)
SPL-013	Payload-Induced Server Errors (Fuzzing)	5xx concentrated on one client vs. all other traffic	T1190	High	Validated on live data
SPL-014	Multi-Stage Attack Correlation (Risk-Based)	≥3 of 11 behavioural signal categories per IP in 1 h	T1595, T1190, T1027	High / Critical	Tested ✅
SPL-015	Statistical Traffic Volume Anomaly	Robust z-score (median / MAD) over 7-day baseline	T1498, T1499	High	Tested ✅

Tested = attack simulated and detection confirmed in Splunk. Validated (deploy-only) = search verified syntactically; the target endpoint is on the intranet and is exercised in production.

QRadar Detection Coverage — 10 rules

The Splunk rules watch the web tier (nginx). The QRadar rules watch the Windows / Active Directory tier (domain controller DC-01: Security log, Sysmon, PowerShell, System log). Together they cover an attack chain from initial access to covering tracks: brute force → discovery → credential theft → persistence → log clearing.

ID	Detection	Logic	MITRE ATT&CK	Severity	Offense by	Status
QR-001	Windows Brute Force	≥5 × EventID 4625, same user, 5 min	T1110.001	7	Username	Tested ✅
QR-002	Account Created or Added to Security Group	EventID 4720 / 4728 / 4732 / 4756	T1136.002, T1098	7	Username	Tested ✅
QR-003	Security Log Cleared	EventID 1102	T1070.001	8	Log Source	Tested ✅
QR-004	New Windows Service Installed	EventID 7045 (incl. qualifier form 1073748869) / 4697	T1543.003, T1569.002	7	Log Source	Fixed, re-test pending
QR-005	Encoded / Obfuscated PowerShell	4688 + powershell.exe + -enc / FromBase64String	T1059.001, T1027	7	Username	Tested ✅
QR-006	Credential Dumping Tool Execution	4688 command line: mimikatz, procdump, comsvcs MiniDump, ntdsutil	T1003.001, T1003.003	9	Username	Tested ✅
QR-007	Kerberoasting (RC4 Service Ticket)	EventID 4769 + encryption type 0x17	T1558.003	7	Username	Tested ✅
QR-008	Registry Run Key Persistence	Sysmon 13 + CurrentVersion\Run	T1547.001	6	Log Source	Tested ✅
QR-009	Scheduled Task Created via Command Line	4688 + schtasks.exe + /create	T1053.005	6	Username	Tested ✅
QR-010	Discovery Command Burst	≥5 recon commands (whoami, net, nltest …), same user, 5 min	T1033, T1087.002, T1016, T1082	5	Username	Tested ✅

Tested = attack simulated on DC-01 and the rule confirmed in the QRadar offense's "Rules Contributing to Offense" list. QR-004 did not fire during testing: AQL analysis showed that the System log reports EventID 7045 with qualifier bits (0x40000000 + 7045 = 1073748869). The rule was fixed in Git and redeployed automatically by the pipeline.

Rule File Format
Splunk — rules/splunk/*.yml
Field	Purpose
id, name, description	Identity and documentation of the rule
severity, mitre	Priority and ATT&CK technique mapping
schedule	cron, earliest, latest — when it runs and which window it inspects
alert	Trigger condition (number of results > 0)
throttle	(optional) suppress repeat alerts per field for a period
notify	(optional) false = record in Splunk only, do not send Telegram
search	The SPL detection logic
false_positives	Known benign causes and tuning advice
QRadar — rules/qradar/*.yml
Field	Purpose
id, name, description	Identity and documentation (written into the rule's Notes in QRadar)
severity, credibility, relevance	Values set on the event when the rule fires
mitre	ATT&CK technique mapping
offense_by	How offenses are grouped: username or log_source
filters	Search-filter conditions [field, operator, value], all must match. Operators: EQ, EQany, CONany; a list of values means any of
count	(optional) threshold: {events: N, same: username, minutes: M}
annotation, enabled, false_positives	Event annotation, on/off switch, tuning notes

Example:

yaml
filters:
  - [Event ID, EQany, "4688"]
  - [Process Name, EQany, ["powershell.exe", "pwsh.exe"]]
  - [Command, CONany, ["-enc", "-EncodedCommand", "FromBase64String"]]
Design Principles
Scheduled, not real-time. All rules run on cron schedules. On a 2-vCPU SIEM, real-time searches permanently occupy search slots; real-time alerts were observed being skipped 1,440 times a day before this was addressed.
Proxy-aware. Internal / Docker proxy ranges (RFC 1918, loopback) are excluded so that each request is counted once, by its real client IP.
Robust statistics. Baselines use median and MAD instead of mean and standard deviation, so logging gaps, past attacks and delayed beacons do not distort detections (SPL-007, SPL-015).
No blind spots from parsing. Rules that hunt malformed traffic read the raw request line instead of assuming a well-formed METHOD /path HTTP/x structure (SPL-009, SPL-014).
Alert hygiene. Overlapping windows use throttle; low-severity context signals use notify: false and feed correlation instead of paging analysts.
QRadar: cheap filter first. Every QRadar rule starts with an Event ID filter, so the more expensive command-line or payload checks only run on a handful of events.
QRadar: fields verified before use. Rules use only custom properties that are populated on DC-01 events and enabled for the rule engine (checked with AQL before writing the rules).
Deployment
bash
pip install -r requirements.txt
cp .env.example .env        # fill in hosts and tokens locally — never commit .env
python scripts/deploy_splunk.py            # or --dry-run
python scripts/deploy_qradar.py            # or --dry-run

Splunk — the script creates a saved search if it does not exist, or updates it to match the file if it does (REST API /servicesNS/nobody/search/saved/searches).

QRadar — QRadar's API has no endpoint for creating a custom rule, so rules are delivered the way IBM ships its own content, as an extension package:

rules/qradar/*.yml → rule XML (CRE format) → extension .zip
  → POST /api/config/extension_management/extensions        (upload)
  → POST /api/config/extension_management/extensions/{id}   (install, overwrite=true)
  → GET  /api/analytics/rules                               (verify: OK / MISSING / DUPLICATE)

Every rule has a fixed UUID derived from its ID, so re-installing updates the existing rule instead of creating a copy. A change made by hand in the QRadar UI is overwritten by the next deployment — Git stays the source of truth.

CI/CD — GitHub Actions runs the matching workflow on every push to main that touches rules/splunk/** or rules/qradar/** (or the deploy script). A self-hosted runner on the Splunk server validates the files (dry run) and then deploys. Credentials come from GitHub Secrets (SPLUNK_HOST, SPLUNK_TOKEN, QRADAR_HOST, QRADAR_TOKEN, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID).

Updating a rule
Edit the rule's YAML file in GitHub and commit.
GitHub Actions deploys the change to the SIEM within about 30 seconds.
Check the workflow run: every rule is reported as OK.
Security
API tokens and credentials are never committed. Locally they live in .env (git-ignored); in CI they are injected from GitHub Secrets.
Workflows run only on pushes to main and on manual start, never on pull requests, and use read-only repository permissions. The self-hosted runner reaches Splunk on 127.0.0.1:8089.
QRadar is accessed with a dedicated authorized-service token (GitHub-Rule-Deploy) that has an expiry date.
Author

Elmir — MilliSec Blue Team · SIEM / Detection Engineering
