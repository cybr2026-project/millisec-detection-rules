#!/usr/bin/env python3
"""
MilliSec Detection-as-Code: deploy QRadar rules from Git to QRadar via REST API.

QRadar has no "create rule" API endpoint, so the rules are delivered the way
IBM ships its own content: as an extension package.

  rules/qradar/*.yml  ->  rule XML (CRE format)  ->  extension .zip
                      ->  POST /config/extension_management/extensions        (upload)
                      ->  POST /config/extension_management/extensions/{id}   (install, overwrite)

Every rule has a fixed UUID derived from its ID (QR-003 -> same UUID forever),
so re-installing the package updates the existing rule instead of adding a copy.

Configuration (environment variables, or a local .env file):
  QRADAR_HOST         e.g. https://13.51.3.55
  QRADAR_TOKEN        authorized service token (Admin > Authorized Services)
  QRADAR_VERIFY_TLS   "true" to verify the TLS cert   (default: false, self-signed)

Usage:
  python scripts/deploy_qradar.py             # build, upload and install all rules
  python scripts/deploy_qradar.py --dry-run   # validate files, build the package locally, send nothing
"""
import argparse
import base64
import glob
import io
import json
import os
import sys
import time
import uuid
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape

import requests
import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RULES_DIR = os.path.join(ROOT, "rules", "qradar")
BUILD_DIR = os.path.join(ROOT, "build")
SEP = "\uE000"   # QRadar separator between field / operator / value in a search filter
VSEP = "\uFFFD"  # QRadar separator between several values ("is any of 7045, 4697")
UUID_NS = uuid.UUID("6f1c2a52-6d1e-4c1a-9a51-6d696c6c6973")  # namespace for stable rule UUIDs

# Offense index ("Index offense based on") -> CRE offense mapping
OFFENSE_TYPES = {
    "log_source": {"id": 6, "name": "BY_DEVICE", "nva": "by-device", "limiter": "DEVICE",
                   "label": "Device", "prop": "logSourceId"},
    "username":   {"id": 3, "name": "BY_USERNAME", "nva": "by-username", "limiter": "BY_USERNAME",
                   "label": "Username", "prop": "userName"},
}
# Event properties allowed in "same <property>" counters
COUNT_FIELDS = {"username": "userName", "source_ip": "sourceIP", "log_source": "logSourceId"}
# Operators allowed in filters -> text shown in the QRadar UI
OPERATORS = {"EQ": "is", "EQany": "is any of", "CONany": "contains any of"}
REQUIRED = ("id", "name", "description", "severity", "mitre", "offense_by", "filters")
CAPS = "EventViewer.RULECREATION|SURVEILLANCE.RULECREATION"


def load_env():
    path = os.path.join(ROOT, ".env")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def load_rules():
    files = sorted(glob.glob(os.path.join(RULES_DIR, "*.yml")))
    rules, errors = [], []
    for f in files:
        try:
            r = yaml.safe_load(open(f, encoding="utf-8"))
        except yaml.YAMLError as e:
            errors.append(f"{os.path.basename(f)}: YAML error: {e}")
            continue
        missing = [k for k in REQUIRED if k not in r]
        if missing:
            errors.append(f"{os.path.basename(f)}: missing {missing}")
            continue
        if r["offense_by"] not in OFFENSE_TYPES:
            errors.append(f"{r['id']}: offense_by must be one of {list(OFFENSE_TYPES)}")
        for flt in r["filters"]:
            if len(flt) != 3 or flt[1] not in OPERATORS or flt[2] in (None, "", []):
                errors.append(f"{r['id']}: bad filter {flt} (use [field, {'|'.join(OPERATORS)}, value or [values]])")
        c = r.get("count")
        if c and (c.get("same") not in COUNT_FIELDS or int(c.get("events", 0)) < 2
                  or int(c.get("minutes", 0)) < 1):
            errors.append(f"{r['id']}: count needs events>=2, minutes>=1, same in {list(COUNT_FIELDS)}")
        r["_file"] = os.path.basename(f)
        rules.append(r)
    ids = [r["id"] for r in rules]
    for d in {i for i in ids if ids.count(i) > 1}:
        errors.append(f"duplicate rule id {d}")
    return rules, errors


def link(param, label):
    """UI text for an editable rule parameter (QRadar stores it as escaped HTML)."""
    return f"<a href='javascript:editParameter(\"{param[0]}\", \"{param[1]}\")' class='dynamic'>{escape(label)}</a>"


def values(v):
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def filter_test(rule):
    sel = SEP.join(SEP.join([f, op, VSEP.join(values(v))]) for f, op, v in rule["filters"])
    shown = ", ".join(f"{'Event ID' if f == 'qidEventId' else f} {OPERATORS[op]} {' or '.join(values(v))}"
                      for f, op, v in rule["filters"])
    text = "when the event matches " + link(("0", "1"), shown)
    return (
        f'<test id="316" name="com.q1labs.semsources.cre.tests.ArielFilterTest" uid="0" '
        f'group="jsp.qradar.rulewizard.condition.page.group.event" groupId="3" requiredCapabilities="{CAPS}">'
        f"<text>{escape(text)}</text>"
        '<parameter id="1"><initialText>this search filter</initialText><selectionLabel>Add Filters below</selectionLabel>'
        '<userOptions format="CustomizeParameter-ArielFitler.jsp" source="arielFilter" multiselect="true"/>'
        f"<userSelection>{escape(sel)}</userSelection><userSelectionTypes/><userSelectionId>0</userSelectionId></parameter>"
        '<parameter id="2"><initialText/><selectionLabel>Select a value</selectionLabel>'
        "<userSelection>events</userSelection><userSelectionId>0</userSelectionId></parameter>"
        "</test>"
    )


def count_test(c):
    n, minutes, field = int(c["events"]), int(c["minutes"]), COUNT_FIELDS[c["same"]]
    label = OFFENSE_TYPES.get(c["same"], {}).get("label", c["same"])
    text = (f"when at least {link(('1', '2'), str(n))} events are seen with the same "
            f"{link(('1', '3'), label)} in {link(('1', '5'), str(minutes))} {link(('1', '6'), 'minutes')}")
    props = ('<userOptions format="list" source="class" '
             'method="com.q1labs.sem.ui.semservices.UISemServices.getEventDatabaseFields" multiselect="true"/>')
    number = ('<userOptions format="user" validation="com.q1labs.core.ui.util.ValidatorUtils.validatePositiveNumber" '
              'errorkey="30001" multiselect="false"/>')
    return (
        f'<test id="300" name="com.q1labs.semsources.cre.tests.functions.MatchCount" uid="1" '
        f'group="jsp.qradar.rulewizard.condition.page.group.functions.counters" groupId="4" requiredCapabilities="{CAPS}">'
        f"<text>{escape(text)}</text>"
        '<parameter id="1"><name>getEventRules</name><initialText>these rules</initialText><selectionLabel>Select the rule(s)</selectionLabel>'
        '<userOptions format="list" source="class" method="com.q1labs.sem.ui.semservices.UISemServices.getEventRules" multiselect="true"/>'
        "<userSelection> </userSelection><userSelectionId>0</userSelectionId></parameter>"
        f'<parameter id="2"><initialText>this many</initialText><selectionLabel>Enter a value</selectionLabel>{number}'
        f"<userSelection>{n}</userSelection><userSelectionTypes/><userSelectionId>0</userSelectionId></parameter>"
        f"<parameter id=\"3\"><initialText>event properties</initialText><selectionLabel>Select a event property and click 'Add'</selectionLabel>{props}"
        f"<userSelection>{field}</userSelection><userSelectionTypes/><userSelectionId>0</userSelectionId></parameter>"
        f"<parameter id=\"4\"><initialText>event properties</initialText><selectionLabel>Select a event property and click 'Add'</selectionLabel>{props}"
        "<userSelection> </userSelection><userSelectionId>0</userSelectionId></parameter>"
        f'<parameter id="5"><initialText>this many</initialText><selectionLabel>Enter a value</selectionLabel>{number}'
        f"<userSelection>{minutes}</userSelection><userSelectionTypes/><userSelectionId>0</userSelectionId></parameter>"
        '<parameter id="6"><initialText>minutes</initialText><selectionLabel>Select a time unit</selectionLabel>'
        '<userOptions format="list" source="xml" multiselect="false"><option id="m">minutes</option>'
        '<option id="h">hour(s)</option><option id="d">day(s)</option></userOptions>'
        "<userSelection>m</userSelection><userSelectionTypes/><userSelectionId>0</userSelectionId></parameter>"
        "</test>"
    )


def rule_xml(r):
    tests = filter_test(r) + (count_test(r["count"]) if r.get("count") else "")
    off = OFFENSE_TYPES[r["offense_by"]]
    notes = f"{r['description'].strip()} MITRE: {', '.join(r['mitre'])}. Managed by GitHub: cybr2026-project/millisec-detection-rules ({r['_file']})"
    annotation = r.get("annotation", f"{r['id']} {r['name'].split(':', 1)[-1].strip()}")
    enabled = "true" if r.get("enabled", True) else "false"
    return (
        f'<rule id="-1" enabled="{enabled}" buildingBlock="false" roleDefinition="false" type="EVENT" scope="LOCAL" owner="admin">'
        f"<name>{escape(r['name'])}</name><notes>{escape(notes)}</notes>"
        f"<testDefinitions>{tests}</testDefinitions>"
        f'<actions offenseMapping="{off["id"]}" forceOffenseCreation="true" includeAttackerEventsInterval="0" flowAnalysisInterval="0">'
        f'<alterMetric metric="setSeverity" operation="setSeverity" value="{int(r["severity"])}"/>'
        f'<alterMetric metric="setCredibility" operation="setCredibility" value="{int(r.get("credibility", 10))}"/>'
        f'<alterMetric metric="setRelevance" operation="setRelevance" value="{int(r.get("relevance", 10))}"/>'
        f"<eventAnnotation><formatString>{escape(annotation)}</formatString></eventAnnotation>"
        "</actions></rule>"
    )


def build_package(rules, qradar_version):
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")
    parts = [f'<?xml version="1.0" encoding="UTF-8"?>\n<content>\n<qradarversion>{qradar_version}</qradarversion>']
    for i, r in enumerate(rules):
        data = base64.b64encode(rule_xml(r).encode("utf-8")).decode()
        parts.append(
            f"<custom_rule><origin>USER</origin><flags>0</flags><mod_date>{now}</mod_date>"
            f"<rule_data>{data}</rule_data><uuid>{uuid.uuid5(UUID_NS, r['id'])}</uuid>"
            f"<rule_type>0</rule_type><id>{900001 + i}</id><create_date>{now}</create_date></custom_rule>")
    for key in sorted({r["offense_by"] for r in rules}):
        o = OFFENSE_TYPES[key]
        parts.append(
            f"<offense_type><database>events</database><legacy>true</legacy><nva_name>{o['nva']}</nva_name>"
            f"<composite>false</composite><custom>false</custom><name>{o['name']}</name>"
            f"<limiter_string>{o['limiter']}</limiter_string><default_label>{o['label']}</default_label>"
            f"<id>{o['id']}</id><property_name>{o['prop']}</property_name></offense_type>")
    parts.append("</content>\n")
    manifest = {"doc": {"extension_manifest": {
        "min_qradar_version": "7.5.0", "authored_by": "cybr2026-project", "authored_by_email": "elmir",
        "package_size": "0", "supported_language_set": ["en-US"],
        "extension_name": "extension.name", "extension_long_description": "extension.long.description",
        "locale": {"en-US": {"extension.name": "MilliSec Detection Rules",
                             "extension.long.description": f"{len(rules)} QRadar rules deployed from GitHub (Detection-as-Code)"}},
        "version": datetime.now().strftime("1.%Y%m%d.%H%M%S")}},
        "_id": "cybr2026-project:MilliSec-Detection-Rules"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"custom_rule-{datetime.now().strftime('%Y%m%d%H%M%S')}.xml", "\n".join(parts))
        z.writestr("manifest.txt", json.dumps(manifest, indent=2))
    return buf.getvalue()


class QRadar:
    def __init__(self, host, token, verify):
        self.host, self.verify = host, verify
        self.h = {"SEC": token, "Accept": "application/json"}

    def call(self, method, path, **kw):
        r = requests.request(method, f"{self.host}/api{path}", headers={**self.h, **kw.pop("headers", {})},
                             verify=self.verify, timeout=120, **kw)
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:600]}")
        return r.json() if r.text else {}

    def wait(self, status_id):
        for _ in range(100):
            st = self.call("GET", f"/config/extension_management/extensions_task_status/{status_id}")
            if st.get("status") in ("COMPLETED", "FAILED", "EXCEPTION", "CANCELLED", "CANCELED", "ERROR"):
                return st
            time.sleep(3)
        raise RuntimeError("install task timed out")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="build the package locally, send nothing")
    args = ap.parse_args()
    load_env()

    rules, errors = load_rules()
    print(f"Loaded {len(rules)} rule file(s) from rules/qradar/")
    for r in rules:
        extra = f", count>={r['count']['events']}/{r['count']['minutes']}m by {r['count']['same']}" if r.get("count") else ""
        print(f"  {r['id']:7} sev={r['severity']:<2} offense_by={r['offense_by']:<10} filters={len(r['filters'])}{extra}  {r['name']}")
    if errors:
        print("\nValidation errors:")
        for e in errors:
            print("  -", e)
        sys.exit(1)

    host = os.environ.get("QRADAR_HOST", "").strip().rstrip("/")
    token = os.environ.get("QRADAR_TOKEN", "").strip()
    verify = os.environ.get("QRADAR_VERIFY_TLS", "false").strip().lower() == "true"

    if args.dry_run:
        pkg = build_package(rules, "dry-run")
        os.makedirs(BUILD_DIR, exist_ok=True)
        out = os.path.join(BUILD_DIR, "millisec-qradar-rules.zip")
        open(out, "wb").write(pkg)
        print(f"\nDRY RUN OK - package built: build/millisec-qradar-rules.zip ({len(pkg)} bytes), nothing sent.")
        return

    if not host or not token:
        sys.exit("QRADAR_HOST and QRADAR_TOKEN must be set (env or .env)")
    if not verify:
        requests.packages.urllib3.disable_warnings()
    q = QRadar(host, token, verify)

    version = q.call("GET", "/system/about").get("build_version", "")
    pkg = build_package(rules, version)
    print(f"\nQRadar {version}: uploading package ({len(pkg)} bytes)...")
    ext = q.call("POST", "/config/extension_management/extensions", data=pkg,
                 headers={"Content-Type": "application/zip"})
    ext_id = ext["id"]
    print(f"  uploaded as extension id {ext_id}")

    task = q.call("POST", f"/config/extension_management/extensions/{ext_id}",
                  params={"action_type": "INSTALL", "overwrite": "true"})
    st = q.wait(task["status_id"])
    print(f"  install status: {st.get('status')}  {st.get('message', '')}")
    if st.get("status") != "COMPLETED":
        print(json.dumps(st, indent=2)[:2000])
        sys.exit(1)

    # verify every rule is present in QRadar
    names = {}
    for x in q.call("GET", "/analytics/rules", params={"fields": "id,name,enabled", "filter": 'origin="USER"'}):
        names.setdefault(x["name"], []).append(x)
    failed = 0
    print("\nResult:")
    for r in rules:
        found = names.get(r["name"], [])
        if len(found) > 1:
            failed += 1
            print(f"  DUPLICATE {r['id']:7} ids={[x['id'] for x in found]}  {r['name']}")
        elif found:
            x = found[0]
            print(f"  OK       {r['id']:7} id={x['id']:<7} enabled={x['enabled']}  {r['name']}")
        else:
            failed += 1
            print(f"  MISSING  {r['id']:7} {r['name']}")
    print(f"\n{len(rules) - failed} deployed, {failed} missing/duplicate")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
