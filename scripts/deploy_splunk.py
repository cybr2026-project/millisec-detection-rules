#!/usr/bin/env python3
"""
MilliSec Detection-as-Code: deploy Splunk rules from Git to Splunk via REST API.

Reads every rules/splunk/*.yml file and makes Splunk match it:
  - rule does not exist in Splunk  -> create it as a scheduled alert
  - rule already exists            -> update it to the version in Git

Configuration (environment variables, or a local .env file):
  SPLUNK_HOST         e.g. https://13.50.228.139:8089
  SPLUNK_TOKEN        Splunk authentication token (Settings > Tokens)
  SPLUNK_APP          app that owns the rules            (default: search)
  SPLUNK_VERIFY_TLS   "true" to verify the TLS cert      (default: false, self-signed)
  TELEGRAM_BOT_TOKEN  bot token for the telegram_alert action
  TELEGRAM_CHAT_ID    chat id for the telegram_alert action

Usage:
  python scripts/deploy_splunk.py            # deploy all rules
  python scripts/deploy_splunk.py --dry-run  # validate files, show what would be sent
"""
import argparse
import glob
import os
import sys
from urllib.parse import quote

import requests
import yaml

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules", "splunk")
REQUIRED_FIELDS = ["id", "name", "description", "severity", "schedule", "alert", "search"]
# Splunk alert.severity: 1=debug 2=info 3=warn 4=error 5=severe 6=fatal
SEVERITY_MAP = {"info": 2, "low": 3, "medium": 4, "high": 5, "critical": 6}


def load_env_file(path=".env"):
    """Load KEY=VALUE lines from a local .env file (CI uses real env vars instead)."""
    if not os.path.exists(path):
        return
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip('"'))


def load_rule(path):
    with open(path, encoding="utf-8") as fh:
        rule = yaml.safe_load(fh)
    missing = [f for f in REQUIRED_FIELDS if f not in rule]
    if missing:
        raise ValueError(f"missing fields: {', '.join(missing)}")
    if rule["severity"] not in SEVERITY_MAP:
        raise ValueError(f"unknown severity '{rule['severity']}'")
    return rule


def build_payload(rule, telegram_token, telegram_chat):
    """Translate one rule file into Splunk saved-search parameters."""
    mitre = ", ".join(str(t) for t in rule.get("mitre", []))
    payload = {
        "search": rule["search"].strip(),
        "description": f"[{rule['id']}] {' '.join(rule['description'].split())} "
                       f"MITRE: {mitre}. Managed by GitHub - do not edit in Splunk.",
        "is_scheduled": "1",
        "cron_schedule": rule["schedule"]["cron"],
        "dispatch.earliest_time": rule["schedule"]["earliest"],
        "dispatch.latest_time": rule["schedule"]["latest"],
        "alert_type": rule["alert"]["type"],
        "alert_comparator": rule["alert"]["comparator"],
        "alert_threshold": str(rule["alert"]["threshold"]),
        "alert.severity": str(SEVERITY_MAP[rule["severity"]]),
        "alert.track": "1",          # show in Activity > Triggered Alerts
        "alert.digest_mode": "1",    # one alert per run, not per result
        "disabled": "0",
    }

    throttle = rule.get("throttle")
    if throttle:
        payload["alert.suppress"] = "1"
        payload["alert.suppress.fields"] = throttle["fields"]
        payload["alert.suppress.period"] = throttle["period"]
    else:
        payload["alert.suppress"] = "0"

    if rule.get("notify", True):
        payload["actions"] = "telegram_alert"
        payload["action.telegram_alert"] = "1"
        payload["action.telegram_alert.param.bot_token"] = telegram_token or ""
        payload["action.telegram_alert.param.chat_id"] = telegram_chat or ""
    else:
        payload["actions"] = ""
        payload["action.telegram_alert"] = "0"
    return payload


def main():
    parser = argparse.ArgumentParser(description="Deploy Splunk detection rules from Git.")
    parser.add_argument("--dry-run", action="store_true", help="validate only, do not call Splunk")
    args = parser.parse_args()

    load_env_file()
    # .strip() removes stray spaces/newlines that easily sneak into pasted secrets
    host = os.environ.get("SPLUNK_HOST", "").strip().rstrip("/")
    token = os.environ.get("SPLUNK_TOKEN", "").strip()
    app = os.environ.get("SPLUNK_APP", "search").strip() or "search"
    verify_tls = os.environ.get("SPLUNK_VERIFY_TLS", "false").strip().lower() == "true"
    tg_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

    if not args.dry_run and (not host or not token):
        sys.exit("ERROR: SPLUNK_HOST and SPLUNK_TOKEN must be set (env vars or .env file).")
    if not args.dry_run and (not tg_token or not tg_chat):
        print("WARNING: TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set - Telegram action will be empty.")
    if not verify_tls:
        requests.packages.urllib3.disable_warnings()

    files = sorted(glob.glob(os.path.join(RULES_DIR, "*.yml")))
    print(f"Found {len(files)} rule file(s) in rules/splunk/\n")

    session = requests.Session()
    session.headers["Authorization"] = f"Bearer {token}"
    session.verify = verify_tls
    base = f"{host}/servicesNS/nobody/{app}/saved/searches"

    created = updated = failed = 0
    for path in files:
        fname = os.path.basename(path)
        try:
            rule = load_rule(path)
            payload = build_payload(rule, tg_token, tg_chat)
        except Exception as exc:  # noqa: BLE001
            print(f"[FAIL]    {fname}: invalid rule file - {exc}")
            failed += 1
            continue

        name = rule["name"]
        if args.dry_run:
            notify = "telegram" if payload["actions"] else "no-notify"
            print(f"[DRY-RUN] {name}  | cron={payload['cron_schedule']} "
                  f"| severity={rule['severity']} | {notify}")
            continue

        try:
            exists = session.get(f"{base}/{quote(name, safe='')}",
                                 params={"output_mode": "json"}, timeout=30)
            if exists.status_code == 200:
                resp = session.post(f"{base}/{quote(name, safe='')}",
                                    data=payload, params={"output_mode": "json"}, timeout=30)
                action = "UPDATED"
            elif exists.status_code == 404:
                resp = session.post(base, data={"name": name, **payload},
                                    params={"output_mode": "json"}, timeout=30)
                action = "CREATED"
            else:
                raise RuntimeError(f"lookup returned HTTP {exists.status_code}: {exists.text[:200]}")

            if resp.status_code in (200, 201):
                print(f"[{action}] {name}")
                created += action == "CREATED"
                updated += action == "UPDATED"
            else:
                raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:300]}")
        except Exception as exc:  # noqa: BLE001
            print(f"[FAIL]    {name}: {exc}")
            failed += 1

    print(f"\nSummary: {created} created, {updated} updated, {failed} failed, "
          f"{len(files)} total" + (" (dry run)" if args.dry_run else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
