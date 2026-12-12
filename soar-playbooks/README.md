# MilliSec SOAR Playbooks (Shuffle)

Response-as-Code for the MilliSec Blue Team project (Task 21 — SOAR automation).
Companion to the detection rules in this repository (Detection-as-Code, Task 9).

## Platform

| Item | Value |
| --- | --- |
| SOAR | Shuffle Core (AGPL-3.0), self-hosted |
| Host | Ubuntu 22.04, 2 vCPU / 4 GB RAM, Docker Compose |
| Runtime | Local environment (`Runtime Location: Shuffle`) — no workflow data leaves our infrastructure |
| Swarm | Disabled (`SHUFFLE_SWARM_CONFIG=off`) — single-node deployment |
| OpenSearch heap | 1 GB (`-Xms1024m -Xmx1024m`) — 50 % rule for a 4 GB host |

## Integrations

| System | Direction | Method |
| --- | --- | --- |
| Splunk Enterprise | alert in / query out | Webhook alert action + REST API (`/services/search/jobs/export`) |
| GLPI | ticket create / search | REST API (`apirest.php`) |
| VirusTotal v3 | enrichment | native Shuffle app |
| AbuseIPDB v2 | enrichment | native Shuffle app |
| Telegram | notification | Bot API |
| SMTP (iRedMail) | user verification mail | Shuffle Email app, host-based relay |
| Firewall (ufw) | containment | local Block API (see `firewall-blocker/`) |

## Playbooks

| ID | Name | Trigger | Purpose |
| --- | --- | --- | --- |
| PB-1 | SQLi Response | Webhook (Splunk `Rule-1 - SQL Injection`) | Enrich attacker IP, block if malicious, open ticket, notify |
| PB-2 | Brute Force Response | Webhook (Splunk `Rule-5 - Unauthorized access attempts`) | Enrich, pull 1 h context from Splunk, block, ticket, notify |
| PB-3 | IOC Enrichment and Auto-Triage | Webhook (any IOC) | Two-branch triage: escalate high risk, auto-close benign with audit trail |
| PB-4 | Suspicious Login Verification | Webhook (Splunk `Impossible Travel`) | Human-in-the-loop: geo context, ticket in `Pending`, verification mail to user |
| PB-5 | SLA Monitoring and Escalation | Schedule (`*/30 * * * *`) | Count open and critical tickets, escalate to SOC when threshold exceeded |

Decision logic shared by PB-1, PB-2 and PB-3:

```
AbuseIPDB abuseConfidenceScore > 50  ->  containment + escalation
AbuseIPDB abuseConfidenceScore <= 50 ->  record only (PB-3 auto-closes the ticket)
```

VirusTotal verdicts are read from `last_analysis_stats.malicious` (engine results),
**not** from `total_votes` (community votes), which proved unreliable during testing.

## Secrets

Every credential in these files is replaced by a placeholder:

| Placeholder | Where to get it |
| --- | --- |
| `<SPLUNK_SERVER_IP>`, `<SPLUNK_USER>`, `<SPLUNK_PASSWORD>`, `<SPLUNK_API_TOKEN>` | Splunk → Settings → Tokens |
| `<GLPI_SERVER_IP>`, `<GLPI_APP_TOKEN>`, `<GLPI_USER_TOKEN>` | GLPI → Setup → General → API |
| `<VIRUSTOTAL_API_KEY>` | virustotal.com → profile → API key |
| `<ABUSEIPDB_API_KEY>` | abuseipdb.com → account → API |
| `<TELEGRAM_BOT_TOKEN>`, `<TELEGRAM_CHAT_ID>` | BotFather / `getUpdates` |
| `<SMTP_HOST>`, `<SMTP_SENDER>`, `<NOTIFY_RECIPIENT>` | mail server |
| `<SOAR_SERVER_IP>`, `<BLOCKER_TOKEN>` | this deployment / `firewall-blocker/blocker.py` |

Never commit real values. Keep them in Shuffle's authentication store or in a local
`credentials.md` that is excluded from version control.

## Importing a playbook

1. Shuffle → Workflows → import (upload icon) → select the JSON.
2. Set **Runtime Location** to the local environment, not `Cloud`.
3. Open `CONFIG.md` and paste the URL of every HTTP node — Shuffle's export strips
   URL parameter values, so they must be restored manually.
4. Replace every placeholder with the real value.
5. Start the Webhook (or Schedule) trigger and copy the generated URL into the
   corresponding Splunk alert action.

## Known limitations

- Shuffle's workflow export does not include HTTP `url` values; node bodies,
  variables and branch conditions are preserved. `CONFIG.md` fills that gap.
- The Shuffle HTTP app in this version sends headers as `Key=Value`, not
  `Key: Value`, and POST bodies are not always delivered; parameters are therefore
  passed in the query string where the API allows it.
- The Shuffle Email app does not support SMTP password authentication; the mail
  server grants relay to the SOAR host IP instead.
- Containment is demonstrated against the SOAR host firewall (ufw). The same logic
  applies to AWS Security Groups once cross-account IAM credentials are issued;
  only the endpoint and authentication change.
