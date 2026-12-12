# Node configuration reference

Shuffle's export strips HTTP `url` values. Restore them from this file after import.
All nodes use `Timeout = 15` unless noted. Headers in Shuffle use `Key=Value`.

Common endpoints:

```
GLPI_SESSION = http://<GLPI_SERVER_IP>/apirest.php/initSession?app_token=<GLPI_APP_TOKEN>&user_token=<GLPI_USER_TOKEN>
GLPI_TICKET  = http://<GLPI_SERVER_IP>/apirest.php/Ticket?app_token=<GLPI_APP_TOKEN>&session_token=$<session_node>.body.session_token
TELEGRAM     = https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/sendMessage?chat_id=<TELEGRAM_CHAT_ID>&text=...
BLOCK_IP     = http://<SOAR_SERVER_IP>:8099/block?token=<BLOCKER_TOKEN>&ip=$exec.result.src_ip
```

---

## PB-1 — SQLi Response

`Webhook -> Virustotal_v3_1 -> AbuseIPDB_v2_1 -> http_1 (session) -> http_2 (ticket) -> http_3 (telegram)`
plus a parallel branch `AbuseIPDB_v2_1 -> http_4 (block)`.

| Node | Action | Configuration |
| --- | --- | --- |
| Virustotal_v3_1 | `Get an IP address report` | `id = $exec.result.src_ip` |
| AbuseIPDB_v2_1 | `Check IP` | `ipAddress = $exec.result.src_ip`, `maxAgeInDays = 90` |
| http_1 | GET | `GLPI_SESSION` |
| http_2 | POST | `GLPI_TICKET` (session from `http_1`), header `Content-Type=application/json`, body below |
| http_3 | GET | `TELEGRAM`, text: `SOAR+ALERT:+$exec.result.attack_type+from+$exec.result.src_ip+|+AbuseIPDB+score:+$abuseipdb_v2_1.body.data.abuseConfidenceScore+|+GLPI+ticket+created` |
| http_4 | GET | `BLOCK_IP` |

Ticket body:

```json
{"input":[{"name":"[SOAR] $exec.result.attack_type - $exec.result.src_ip","content":"Alert: $exec.search_name | Source IP: $exec.result.src_ip | URI: $exec.result.uri_path | Payload: $exec.result.uri_query | HTTP status: $exec.result.status | VT malicious engines: $virustotal_v3_1.body.data.attributes.last_analysis_stats.malicious | AbuseIPDB score: $abuseipdb_v2_1.body.data.abuseConfidenceScore | Tor: $abuseipdb_v2_1.body.data.isTor | Country: $abuseipdb_v2_1.body.data.countryCode","urgency":4,"impact":3,"type":1}]}
```

Conditions: `http_2 -> http_3` and `AbuseIPDB_v2_1 -> http_4`
`$abuseipdb_v2_1.body.data.abuseConfidenceScore` **larger than** `50`.

---

## PB-2 — Brute Force Response

`Webhook -> AbuseIPDB_v2_1 -> http_1 (Splunk context) -> http_2 (session) -> http_3 (ticket) -> http_4 (telegram)`
plus parallel branch `AbuseIPDB_v2_1 -> http_5 (block)`.

| Node | Action | Configuration |
| --- | --- | --- |
| AbuseIPDB_v2_1 | `Check IP` | `ipAddress = $exec.result.src_ip`, `maxAgeInDays = 90` |
| http_1 | POST, timeout 20 | `https://<SPLUNK_USER>:<SPLUNK_PASSWORD>@<SPLUNK_SERVER_IP>:8089/services/search/jobs/export?output_mode=json&search=search%20index%3Ddocker_logs%20earliest%3D-1h%20%22$exec.result.src_ip%22%20%7C%20stats%20count` |
| http_2 | GET | `GLPI_SESSION` |
| http_3 | POST | `GLPI_TICKET` (session from `http_2`), body below |
| http_4 | GET | `TELEGRAM`, text: `BRUTE+FORCE:+$exec.result.count+failed+logins+for+$exec.result.user+from+$exec.result.src_ip+|+AbuseIPDB:+$abuseipdb_v2_1.body.data.abuseConfidenceScore` |
| http_5 | GET | `BLOCK_IP` |

Ticket body:

```json
{"input":[{"name":"[SOAR] Brute Force - $exec.result.src_ip","content":"Alert: $exec.search_name | Source IP: $exec.result.src_ip | Target user: $exec.result.user | Failed attempts: $exec.result.count | Events last 1h (Splunk): $http_1.body.result.count | Endpoint: $exec.result.uri_path | AbuseIPDB score: $abuseipdb_v2_1.body.data.abuseConfidenceScore | Tor: $abuseipdb_v2_1.body.data.isTor | Country: $abuseipdb_v2_1.body.data.countryCode | ISP: $abuseipdb_v2_1.body.data.isp","urgency":5,"impact":4,"type":1}]}
```

Splunk Basic auth is used because the HTTP app does not reliably deliver the
`Authorization` header; a token-based header is preferred in production.

---

## PB-3 — IOC Enrichment and Auto-Triage

`Webhook -> Virustotal_v3_1 -> AbuseIPDB_v2_1 -> http_1 (session)` then two branches:

| Branch | Condition | Nodes |
| --- | --- | --- |
| High risk | score **larger than** `50` | `http_2` (ticket, `status: 1`, urgency 5) -> `http_3` (telegram) |
| Low risk | score **less than** `51` | `http_4` (ticket, `status: 6` = Closed, urgency 2) |

High-risk ticket body:

```json
{"input":[{"name":"[SOAR] HIGH RISK IOC - $exec.result.src_ip","content":"IOC triage result: MALICIOUS | IP: $exec.result.src_ip | Source: $exec.result.source | AbuseIPDB score: $abuseipdb_v2_1.body.data.abuseConfidenceScore | Total reports: $abuseipdb_v2_1.body.data.totalReports | Tor: $abuseipdb_v2_1.body.data.isTor | Country: $abuseipdb_v2_1.body.data.countryCode | ISP: $abuseipdb_v2_1.body.data.isp | VT malicious engines: $virustotal_v3_1.body.data.attributes.last_analysis_stats.malicious | ACTION REQUIRED: analyst review and blocking decision","urgency":5,"impact":4,"type":1,"status":1}]}
```

Auto-closed ticket body:

```json
{"input":[{"name":"[SOAR] Auto-closed - low risk IOC $exec.result.src_ip","content":"IOC triage result: BENIGN - auto-closed by SOAR | IP: $exec.result.src_ip | AbuseIPDB score: $abuseipdb_v2_1.body.data.abuseConfidenceScore | VT malicious engines: $virustotal_v3_1.body.data.attributes.last_analysis_stats.malicious | Country: $abuseipdb_v2_1.body.data.countryCode | No analyst action required. Record kept for audit.","urgency":2,"impact":2,"type":1,"status":6}]}
```

Telegram text: `HIGH+RISK+IOC:+$exec.result.src_ip+|+AbuseIPDB:+$abuseipdb_v2_1.body.data.abuseConfidenceScore+|+Reports:+$abuseipdb_v2_1.body.data.totalReports+|+Ticket+created+-+analyst+review+needed`

---

## PB-4 — Suspicious Login Verification

`Webhook -> AbuseIPDB_v2_1 -> http_1 (session) -> http_2 (ticket) -> email_1 -> http_3 (telegram)`

Ticket body (`status: 4` = Pending, waiting for the user's answer):

```json
{"input":[{"name":"[SOAR] Suspicious login - $exec.result.user","content":"Successful login from unusual location. VERIFICATION SENT TO USER - awaiting response. | User: $exec.result.user | Source IP: $exec.result.src_ip | Country: $abuseipdb_v2_1.body.data.countryCode | ISP: $abuseipdb_v2_1.body.data.isp | Usage type: $abuseipdb_v2_1.body.data.usageType | AbuseIPDB score: $abuseipdb_v2_1.body.data.abuseConfidenceScore | Tor: $abuseipdb_v2_1.body.data.isTor | Login time: $exec.result.login_time | Next step: if user denies, disable account and reset credentials","urgency":3,"impact":3,"type":1,"status":4}]}
```

Email node (`Send email smtp`):

| Field | Value |
| --- | --- |
| Username | `<SMTP_SENDER>` |
| Smtp host | `<SMTP_HOST>` |
| Smtp port | `587` |
| Recipient | `<NOTIFY_RECIPIENT>` (production: the account owner) |
| Subject | `[Security] Unusual login detected on your account` |
| Body type | `html` |

Email body:

```html
Hello,<br><br>
A successful login to your account was detected from an unusual location.<br><br>
<b>User:</b> $exec.result.user<br>
<b>IP address:</b> $exec.result.src_ip<br>
<b>Country:</b> $abuseipdb_v2_1.body.data.countryCode<br>
<b>Internet provider:</b> $abuseipdb_v2_1.body.data.isp<br>
<b>Time:</b> $exec.result.login_time<br><br>
If this was you, no action is needed.<br><br>
<b>If this was NOT you</b>, contact the security team immediately - your account may be compromised.<br><br>
<i>MilliSec Security Operations Center</i>
```

Telegram text: `SUSPICIOUS+LOGIN:+user+$exec.result.user+from+$exec.result.src_ip+($abuseipdb_v2_1.body.data.countryCode)+|+ISP:+$abuseipdb_v2_1.body.data.isp+|+Verification+email+sent+|+Ticket+pending`

---

## PB-5 — SLA Monitoring and Escalation

`Schedule (*/30 * * * *) -> http_1 (session) -> http_2 (open tickets) -> http_3 (critical tickets) -> http_4 (telegram)`

| Node | URL |
| --- | --- |
| http_2 | `http://<GLPI_SERVER_IP>/apirest.php/search/Ticket?app_token=<GLPI_APP_TOKEN>&session_token=$http_1.body.session_token&criteria[0][field]=12&criteria[0][searchtype]=equals&criteria[0][value]=1&forcedisplay[0]=1&forcedisplay[1]=12&forcedisplay[2]=15` |
| http_3 | same as `http_2` plus `&criteria[1][link]=AND&criteria[1][field]=3&criteria[1][searchtype]=morethan&criteria[1][value]=4` |
| http_4 | Telegram, `parse_mode=HTML`, text below |

GLPI search fields: `12` = status (`1` = New), `3` = priority (`>4` = Very High).

Telegram text:

```
<b>SLA+MONITORING+ALERT</b>%0A%0A<b>Open+tickets:</b>+$http_2.body.totalcount%0A<b>Critical+(Very+High):</b>+$http_3.body.totalcount%0A%0A<b>Status:</b>+SLA+threshold+exceeded%0A<b>Action+required:</b>+analyst+triage%0A%0A<a+href="http://<GLPI_SERVER_IP>/front/ticket.php">Open+GLPI+queue</a>%0A%0A<i>Automated+check+by+MilliSec+SOAR</i>
```

Condition on `http_3 -> http_4`: `$http_2.body.totalcount` **larger than** `5`.
