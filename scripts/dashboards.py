#!/usr/bin/env python3
"""Generates config/dashboards/*.ndjson (one file per dashboard). Edit here, then run
    python3 scripts/dashboards.py
and commit both. scripts/setup.sh imports the files object by object, so every object a
dashboard references comes earlier in the same file. Stdlib only.
"""
import json
import os

ALERTS, VULNS, ARCHIVES = "wazuh-alerts-*", "wazuh-states-vulnerabilities-*", "wazuh-archives-*"
MONITOR = "wazuh-monitoring-*"  # agent status snapshot every 15 min (Wazuh dashboard plugin)
REF = "kibanaSavedObjectMeta.searchSourceJSON.index"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "dashboards")
# Created only when missing (normally the Wazuh dashboard plugin creates the first two).
PATTERNS = {ALERTS: {"title": ALERTS, "timeFieldName": "timestamp"},
            VULNS: {"title": VULNS},  # state index, no time field: always the current inventory
            ARCHIVES: {"title": ARCHIVES, "timeFieldName": "timestamp"},
            MONITOR: {"title": MONITOR, "timeFieldName": "timestamp"}}


def src(q):
    return {"searchSourceJSON": json.dumps({"query": {"query": q, "language": "kuery"},
                                            "filter": [], "indexRefName": REF})}


def ref(idx):
    return [{"name": REF, "type": "index-pattern", "id": idx}]


def search(oid, title, q, cols, idx=ALERTS, sort=("timestamp", "desc")):
    return {"type": "search", "id": oid, "references": ref(idx), "attributes": {
        "title": title, "columns": cols, "sort": [list(sort)], "kibanaSavedObjectMeta": src(q)}}


def vis(oid, title, typ, params, aggs, q="", idx=ALERTS):
    return {"type": "visualization", "id": oid, "references": ref(idx), "attributes": {
        "title": title, "uiStateJSON": "{}", "description": "", "kibanaSavedObjectMeta": src(q),
        "visState": json.dumps({"title": title, "type": typ, "params": params, "aggs": aggs})}}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def terms(i, field, size, schema="bucket", order="desc", missing=False):
    return {"id": i, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "size": size, "order": order, "orderBy": "1",
                       "missingBucket": missing, "missingBucketLabel": "-", "otherBucket": False}}


def table(oid, title, fields, q="", idx=ALERTS, sizes=None, metric=COUNT, order="desc",
          missing=False):
    sizes = sizes or [20] + [1] * (len(fields) - 1)
    return vis(oid, title, "table", {"perPage": 10, "showPartialRows": False,
                                     "showMetricsAtAllLevels": False, "showTotal": False},
               [metric] + [terms(str(n + 2), f, s, order=order, missing=missing)
                           for n, (f, s) in enumerate(zip(fields, sizes))],
               q, idx)


def pie(oid, title, field, q="", idx=ALERTS, size=12):
    return vis(oid, title, "pie", {"type": "pie", "addTooltip": True, "addLegend": True,
                                   "legendPosition": "right", "isDonut": True,
                                   "labels": {"show": False, "values": True, "last_level": True,
                                              "truncate": 100}},
               [COUNT, terms("2", field, size, "segment")], q, idx)


def bars(oid, title, q="", idx=ALERTS, split=None):
    """Count over time (auto interval), optionally stacked by a terms field."""
    aggs = [COUNT, {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
                    "params": {"field": "timestamp", "interval": "auto", "min_doc_count": 1,
                               "extended_bounds": {}}}]
    if split:
        aggs.append(terms("3", split, 8, "group"))
    axis = {"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
            "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
            "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
            "title": {"text": "Count"}}
    params = {"type": "histogram", "addTooltip": True, "addLegend": bool(split),
              "legendPosition": "right", "times": [], "addTimeMarker": False,
              "grid": {"categoryLines": False},
              "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom",
                                "show": True, "style": {}, "scale": {"type": "linear"},
                                "labels": {"show": True, "filter": True, "truncate": 100},
                                "title": {}}],
              "valueAxes": [axis],
              "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                                "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
                                "drawLinesBetweenPoints": True, "showCircles": True}]}
    return vis(oid, title, "histogram", params, aggs, q, idx)


def metric(oid, title, label, q, idx=ALERTS):
    """One big number (a count); colored red when it is above zero."""
    params = {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
        "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
        "metricColorMode": "Labels", "colorsRange": [{"from": 0, "to": 1}, {"from": 1, "to": 1e9}],
        "labels": {"show": True}, "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "",
                  "fontSize": 48}}}
    agg = dict(COUNT, params={"customLabel": label})
    return vis(oid, title, "metric", params, [agg], q, idx)


def markdown(oid, title, text):
    return {"type": "visualization", "id": oid, "references": [], "attributes": {
        "title": title, "uiStateJSON": "{}", "description": "",
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})},
        "visState": json.dumps({"title": title, "type": "markdown", "aggs": [], "params": {
            "markdown": text, "openLinksInNewTab": False, "fontSize": 12}})}}


def dashboard(oid, title, rows, objs, patterns, time_from="now-24h", refresh=False):
    """rows: list of rows, each a list of (object, width); heights per object type."""
    panels, refs, y = [], [], 0
    for row in rows:
        x, h = 0, max(15 if o["type"] == "search" else 7 if '"type": "metric"' in
                      o["attributes"].get("visState", "") else 4 if '"type": "markdown"' in
                      o["attributes"].get("visState", "") else 13 for o, _ in row)
        for o, w in row:
            n = str(len(panels))
            panels.append({"panelIndex": n, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": n},
                           "version": "2.19.6", "panelRefName": f"panel_{n}", "embeddableConfig": {}})
            refs.append({"name": f"panel_{n}", "type": o["type"], "id": o["id"]})
            x += w
        y += h
    attrs = {"title": title, "description": "", "panelsJSON": json.dumps(panels),
             "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
             "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                 {"query": {"query": "", "language": "kuery"}, "filter": []})}}
    attrs.update({"timeRestore": True, "timeFrom": time_from, "timeTo": "now",
                  "refreshInterval": {"pause": not refresh, "value": 30000}})
    head = [{"type": "index-pattern", "id": p, "attributes": PATTERNS[p]} for p in patterns]
    return head + objs + [{"type": "dashboard", "id": oid, "references": refs, "attributes": attrs}]


def build():
    out = {}

    # --- SOC Overview: the home screen (defaultRoute). One counter per area, live lists below;
    # the links on top open the detail board for that area.
    boards = [("SOC Triage", "triage-overview"), ("Threat Hunting", "hunt-overview"),
              ("FIM", "fim-overview"), ("Vulnerabilities", "vuln-overview"),
              ("Authentication", "auth-overview"), ("Web", "web-overview"),
              ("Commands", "cmd-overview"), ("MITRE ATT&CK", "mitre-overview"),
              ("SCA", "sca-overview"), ("SIEM Health", "health-overview")]
    nav = markdown("soc-nav", "SOC Details", "**Details:** " + " · ".join(
        f"[{t}](/app/dashboards#/view/{i})" for t, i in boards))
    hunt = ("rule.id:(119914 or 119918 or 119919 or 119922 or 119923 or 119924 or 119953 "
            "or 119966 or 119968)")
    tiles = [
        metric("soc-n-offenses", "SOC Offenses (count)", "Offenses", "rule.groups:offense"),
        metric("soc-n-critical", "SOC Level 12+ (count)", "Level 12+ alerts", "rule.level >= 12"),
        metric("soc-n-hunt", "SOC Hunting (count)", "Lateral / UEBA / webshell", hunt),
        metric("soc-n-fim", "SOC FIM (count)", "Persistence / ransomware FIM",
               "rule.id:(11993* or 11994*) and rule.level >= 7"),
        metric("soc-n-cmd", "SOC Commands (count)", "Suspicious commands",
               "rule.id:(11995* or 11996*) and rule.level >= 7"),  # 119959 lv3 = building block
        metric("soc-n-web", "SOC Web attacks (count)", "Web attacks",
               "rule.groups:web and rule.groups:attack"),
        metric("soc-n-kev", "SOC KEV (count)", "KEV CVE alerts",
               "rule.id:(119970 or 119971 or 119972 or 119993)"),
        metric("soc-n-cve", "SOC Critical CVEs (count)", "Critical CVEs (now)",
               "vulnerability.severity:Critical", VULNS),
        metric("soc-n-auth", "SOC Failed logins (count)", "Failed logins",
               "rule.groups:authentication_failed"),
        metric("soc-n-sca", "SOC SCA failed (count)", "SCA failed checks",
               "rule.groups:sca and data.sca.check.result:failed"),
        metric("soc-n-health", "SOC SIEM health (count)", "SIEM health failures",
               "rule.id:(119916 or 119917 or 119964)"),
        metric("soc-n-down", "SOC Agents down (count)", "Agent down (15 min checks)",
               "not status:active", MONITOR)]
    trend = bars("soc-trend", "SOC Alerts over time (level 7+)", "rule.level >= 7",
                 split="rule.level")
    tac = pie("soc-tactics", "SOC MITRE tactics", "rule.mitre.tactic", "rule.mitre.id:*")
    live = search("soc-live", "SOC Live", "rule.level >= 12 or rule.groups:offense",
                  ["agent.name", "data.srcip", "rule.id", "rule.level", "rule.description"])
    off = search("soc-offenses", "SOC Offenses", "rule.groups:offense",
                 ["data.offense.severity", "data.offense.entity", "data.offense.score",
                  "data.offense.tactics", "data.offense.agents"])
    # by ID: UEBA (119922-24) is in the anomaly group too and has none of these fields
    anom = search("soc-anomalies", "SOC Anomalies (per server)", "rule.id:(119920 or 119921)",
                  ["agent.name", "data.anomaly.detector", "data.anomaly.grade",
                   "data.anomaly.features"])
    st = table("soc-agent-status", "SOC Agent status (15 min checks)", ["name", "status"],
               idx=MONITOR, sizes=[20, 5])
    ag = table("soc-top-agents", "SOC Top agents (level 7+)", ["agent.name"], "rule.level >= 7",
               sizes=[10])
    ip = table("soc-top-ips", "SOC Top source IPs (level 5+, click to filter)",
               ["data.srcip", "rule.description"], "data.srcip:* and rule.level >= 5",
               sizes=[10, 3])
    pr = table("soc-project-rules", "SOC Project rules (1199xx)", ["rule.id", "rule.description"],
               "rule.id:1199*", sizes=[30, 1])
    out["soc"] = dashboard("soc-overview", "SOC Overview",
                           [[(nav, 48)], [(t, 8) for t in tiles[:6]], [(t, 8) for t in tiles[6:]],
                            [(trend, 32), (tac, 16)], [(live, 48)], [(off, 48)], [(anom, 48)],
                            [(st, 12), (ag, 12), (ip, 24)], [(pr, 48)]],
                           [nav, *tiles, trend, tac, live, off, anom, st, ag, ip, pr],
                           [ALERTS, VULNS, ARCHIVES, MONITOR], refresh=True)

    # --- SOC Triage: bell -> what happened -> who/where, on one board. Click an IP or agent in any
    # table to filter the whole board; the last panel then lists everything that entity did.
    n1 = metric("tri-n-offenses", "Triage Offenses", "Offenses", "rule.groups:offense")
    n2 = metric("tri-n-critical", "Triage Level 12+", "Level 12+ alerts",
                "rule.level >= 12 and not rule.groups:offense")
    n3 = metric("tri-n-kev", "Triage KEV", "KEV CVE alerts", "rule.id:(119970 or 119971 or 119972)")
    n4 = metric("tri-n-health", "Triage SIEM health", "SIEM health failures",
                "rule.id:(119916 or 119917 or 119964)")
    t1 = search("tri-offenses", "Triage 1. Offenses (cases)", "rule.groups:offense",
                ["data.offense.severity", "data.offense.entity", "data.offense.score",
                 "data.offense.tactics", "rule.description"])
    t2 = search("tri-what", "Triage 2. What happened (level 10+: who, from where, what)",
                "rule.level >= 10 and not rule.groups:offense",
                ["agent.name", "data.srcip", "rule.level", "rule.description"])
    t3 = table("tri-by-ip", "Triage 3a. Source IPs (click to filter)",
               ["data.srcip", "rule.description"], "data.srcip:* and rule.level >= 5",
               sizes=[15, 5])
    t4 = table("tri-by-agent", "Triage 3b. Servers (click to filter)",
               ["agent.name", "rule.description"], "rule.level >= 7", sizes=[15, 5])
    t5 = search("tri-everything", "Triage 4. Everything (filter by an IP or server first)",
                "rule.level >= 3",
                ["agent.name", "data.srcip", "rule.level", "rule.description", "data.url",
                 "data.audit.exe", "data.audit.execve.a1", "data.audit.execve.a2",
                 "data.webshell.cmdlines", "syscheck.path", "data.dstuser"])
    out["triage"] = dashboard("triage-overview", "SOC Triage",
                              [[(n1, 12), (n2, 12), (n3, 12), (n4, 12)], [(t1, 48)], [(t2, 48)],
                               [(t3, 24), (t4, 24)], [(t5, 48)]],
                              [n1, n2, n3, n4, t1, t2, t3, t4, t5], [ALERTS], refresh=True)

    # --- MITRE ATT&CK: which attack stages are seen, on which agent
    q = "rule.mitre.id:*"
    t1 = pie("mitre-tactics", "MITRE Tactics", "rule.mitre.tactic", q)
    t2 = table("mitre-techniques", "MITRE Techniques", ["rule.mitre.id", "rule.mitre.technique"], q,
               sizes=[30, 1])
    t3 = table("mitre-agent-tactics", "MITRE Tactics per agent", ["agent.name", "rule.mitre.tactic"],
               q, sizes=[10, 15])
    t4 = search("mitre-events", "MITRE Events", q,
                ["agent.name", "rule.mitre.tactic", "rule.mitre.id", "rule.level", "rule.description"])
    out["mitre"] = dashboard("mitre-overview", "MITRE ATT&CK",
                             [[(t1, 16), (t2, 16), (t3, 16)], [(t4, 48)]], [t1, t2, t3, t4], [ALERTS])

    # --- Authentication: brute force, spraying, who logs in from where
    fail, ok = "rule.groups:authentication_failed", "rule.groups:authentication_success"
    a1 = table("auth-failed-srcip", "Auth Failed logins by source IP", ["data.srcip", "agent.name"],
               fail, sizes=[20, 5])
    # sshd puts an existing user in dstuser, a non-existent one (spraying) in srcuser
    a2 = table("auth-failed-user", "Auth Failed logins by user (existing / non-existent)",
               ["data.dstuser", "data.srcuser", "agent.name"], fail, sizes=[20, 20, 5],
               missing=True)
    a3 = table("auth-success", "Auth Successful logins (user, source IP)",
               ["data.dstuser", "data.srcip", "agent.name"], ok, sizes=[20, 10, 5])
    a4 = search("auth-events", "Auth Events", f"{fail} or {ok}",
                ["agent.name", "data.srcip", "data.dstuser", "rule.description"])
    out["authentication"] = dashboard("auth-overview", "Authentication",
                                      [[(a1, 16), (a2, 16), (a3, 16)], [(a4, 48)]],
                                      [a1, a2, a3, a4], [ALERTS])

    # --- Commands: what ran (only unsilenced commands are alerts; all are in archives)
    q = "rule.groups:audit_command"
    c1 = table("cmd-programs", "Commands Programs per agent", ["agent.name", "data.audit.exe"], q,
               sizes=[10, 20])
    c2 = table("cmd-users", "Commands by user (auid / uid)",
               ["data.audit.auid", "data.audit.uid", "agent.name"], q, sizes=[10, 10, 5])
    c3 = search("cmd-events", "Commands Events", q,
                ["agent.name", "data.audit.exe", "data.audit.execve.a1", "data.audit.execve.a2",
                 "data.audit.execve.a3", "data.audit.auid", "data.audit.cwd"])
    c4 = search("cmd-base64", "Commands base64 (119950)", "rule.id:119950",
                ["agent.name", "data.audit.execve.a1", "data.audit.execve.a2", "data.audit.cwd"])
    c5 = search("cmd-project", "Commands Project detections (11995x / 11996x)",
                "rule.id:(11995* or 11996*)",
                ["rule.level", "agent.name", "rule.description", "data.audit.exe",
                 "data.audit.execve.a1", "data.audit.execve.a2", "data.audit.auid"])
    out["commands"] = dashboard("cmd-overview", "Commands (auditd)",
                                [[(c5, 48)], [(c1, 24), (c2, 24)], [(c3, 48)], [(c4, 48)]],
                                [c1, c2, c3, c4, c5], [ALERTS])

    # --- File integrity
    q = "rule.groups:(syscheck or malware)"  # 119940 (malicious hash) is FIM-based but grouped malware
    f1 = pie("fim-events", "FIM Event types", "syscheck.event", q)
    f2 = table("fim-paths", "FIM Changed paths", ["syscheck.path", "agent.name"], q, sizes=[30, 5])
    f3 = search("fim-list", "FIM Events", q,
                ["agent.name", "syscheck.event", "syscheck.path", "syscheck.audit.login_user.name",
                 "syscheck.audit.effective_user.name", "syscheck.audit.process.name",
                 "rule.description", "syscheck.sha256_after"])
    out["fim"] = dashboard("fim-overview", "File integrity (FIM)",
                           [[(f1, 16), (f2, 32)], [(f3, 48)]], [f1, f2, f3], [ALERTS])

    # --- SCA / CIS hardening
    q = "rule.groups:sca and data.sca.check.result:*"
    s1 = pie("sca-results", "SCA Check results", "data.sca.check.result", q)
    s2 = table("sca-policy", "SCA Results per policy", ["data.sca.policy", "data.sca.check.result"],
               q, sizes=[10, 3])
    s3 = table("sca-failed", "SCA Failed checks", ["data.sca.check.title", "agent.name"],
               "rule.groups:sca and data.sca.check.result:failed", sizes=[50, 5])
    out["sca"] = dashboard("sca-overview", "SCA (CIS hardening)",
                           [[(s1, 16), (s2, 32)], [(s3, 48)]], [s1, s2, s3], [ALERTS])

    # --- Vulnerabilities: inventory has no time field (always current); KEV alerts: last 7 days
    v1 = pie("vuln-severity", "Vulns Severity", "vulnerability.severity", idx=VULNS)
    v2 = table("vuln-agents", "Vulns per agent", ["agent.name", "vulnerability.severity"], idx=VULNS,
               sizes=[20, 5])
    v3 = table("vuln-packages", "Vulns Top packages", ["package.name", "agent.name"], idx=VULNS,
               sizes=[20, 5])
    v4 = search("vuln-critical", "Vulns Critical / High",
                "vulnerability.severity:(Critical or High)",
                ["agent.name", "vulnerability.id", "vulnerability.severity",
                 "vulnerability.score.base", "package.name", "package.version"],
                idx=VULNS, sort=("vulnerability.score.base", "desc"))
    v5 = search("vuln-kev", "Vulns KEV (actively exploited)",
                "rule.id:(119970 or 119971 or 119972)",
                ["rule.level", "agent.name", "data.kev.cve", "data.kev.internet_facing",
                 "data.kev.packages", "data.kev.due_date"])
    # container images (trivy-scan re-reports daily: count distinct CVEs, not events)
    trivy = "rule.id:(119991 or 119992 or 119993)"
    ucve = {"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
            "params": {"field": "data.trivy.cve"}}
    c1 = table("trivy-images", "Container images: CVEs per image",
               ["data.trivy.image", "data.trivy.severity", "agent.name"], trivy,
               sizes=[20, 2, 5], metric=ucve)
    c2 = table("trivy-pkgs", "Container images: top packages", ["data.trivy.pkg", "data.trivy.class"],
               trivy, sizes=[20, 2], metric=ucve)
    c3 = search("trivy-kev", "Container images: KEV (actively exploited)", "rule.id:119993",
                ["agent.name", "data.trivy.container", "data.trivy.image", "data.trivy.cve",
                 "data.trivy.pkg", "data.trivy.fixed", "data.trivy.ransomware"])
    c4 = search("trivy-critical", "Container images: Critical",
                "rule.id:119991 or (rule.id:119993 and data.trivy.severity:CRITICAL)",
                ["agent.name", "data.trivy.image", "data.trivy.cve", "data.trivy.cvss",
                 "data.trivy.pkg", "data.trivy.installed", "data.trivy.fixed", "data.trivy.target"])
    out["vulnerabilities"] = dashboard(
        "vuln-overview", "Vulnerabilities",
        [[(v1, 16), (v2, 16), (v3, 16)], [(v5, 48)], [(v4, 48)],
         [(c1, 24), (c2, 24)], [(c3, 48)], [(c4, 48)]],
        [v1, v2, v3, v4, v5, c1, c2, c3, c4], [ALERTS, VULNS], time_from="now-7d")
    # --- Web traffic: every request (archives, level-0 included) + web attack alerts
    req, atk = "decoder.name:web-accesslog", "rule.groups:web and rule.groups:attack"
    w1 = bars("web-requests", "Web Requests over time (by status)", req, ARCHIVES, "data.id")
    w2 = pie("web-status", "Web Status codes", "data.id", req, ARCHIVES)
    w3 = table("web-clients", "Web Top clients", ["data.srcip", "agent.name"], req, ARCHIVES,
               sizes=[20, 5])
    w4 = table("web-urls", "Web Top URLs", ["data.url", "data.id"], req, ARCHIVES, sizes=[20, 3])
    w5 = bars("web-attacks-time", "Web Attacks over time (by rule)", atk, split="rule.description")
    w6 = table("web-attackers", "Web Attacking IPs", ["data.srcip", "rule.description"], atk,
               sizes=[20, 5])
    w7 = table("web-attacked-urls", "Web Attacked URLs", ["data.url", "data.srcip"], atk,
               sizes=[20, 5])
    w8 = search("web-attack-events", "Web Attack events", atk,
                ["agent.name", "data.srcip", "data.protocol", "data.url", "data.id",
                 "rule.description"])
    out["web"] = dashboard("web-overview", "Web traffic",
                           [[(w1, 48)], [(w2, 16), (w3, 16), (w4, 16)], [(w5, 48)],
                            [(w6, 24), (w7, 24)], [(w8, 48)]],
                           [w1, w2, w3, w4, w5, w6, w7, w8], [ALERTS, ARCHIVES])

    # --- Threat Hunting: starting points for a hunt (7 days); click a value to filter the board
    distinct = {"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                "params": {"field": "rule.id"}}
    h1 = table("hunt-ip-rules", "Hunt Source IPs by distinct rules (one IP, many behaviours)",
               ["data.srcip", "agent.name"], "data.srcip:*", sizes=[20, 5], metric=distinct)
    h2 = table("hunt-ip-groups", "Hunt Source IPs outside web (web attacker doing more?)",
               ["data.srcip", "rule.level", "rule.description"],
               "data.srcip:* and not rule.groups:web", sizes=[20, 5, 3])
    # 119966/119968 carry the attacker IP and the decoded command line (119953 has neither)
    h3 = search("hunt-webshell", "Hunt Webshell: web server user commands and uploads (119953, 119966, 119968)",
                "rule.id:(119953 or 119966 or 119968)",
                ["rule.level", "agent.name", "data.srcip", "data.webshell.url", "data.webshell.cmdlines",
                 "data.webshell.files", "data.audit.exe", "data.audit.execve.a1"])
    dl = " or ".join(f"data.audit.exe:*/{x}" for x in
                     ("curl", "wget", "nc", "ncat", "socat", "base64", "python3", "perl", "scp"))
    h4 = search("hunt-download", "Hunt Download / tunnel / encode commands (all, incl. silenced)",
                dl, ["agent.name", "data.audit.exe", "data.audit.execve.a1", "data.audit.execve.a2",
                     "data.audit.execve.a3", "data.audit.auid", "data.audit.cwd"], ARCHIVES)
    h5 = table("hunt-rare-exe", "Hunt Rarest programs (all, incl. silenced)",
               ["data.audit.exe", "agent.name"], "data.audit.exe:*", ARCHIVES, sizes=[30, 3],
               order="asc")
    h6 = table("hunt-fim-who", "Hunt FIM: which process changed which file",
               ["rule.level", "syscheck.audit.process.name", "syscheck.path", "agent.name"],
               "syscheck.audit.process.name:*", sizes=[5, 15, 10, 3])
    h7 = bars("hunt-logins", "Hunt Successful logins over time (by user: odd hours?)",
              "rule.groups:authentication_success", split="data.dstuser")
    h8 = search("hunt-persistence", "Hunt Project FIM / persistence / ransomware rules (11993x, 11994x)",
                "rule.id:(11993* or 11994*)", ["rule.level", "agent.name", "rule.id", "syscheck.path",
                                   "syscheck.audit.login_user.name", "syscheck.audit.process.name"])
    h9 = search("hunt-lateral", "Hunt Lateral movement / UEBA / slow correlation "
                "(119914, 119918-19, 119922-24)", "rule.id:(119914 or 119918 or 119919 or 119922 "
                "or 119923 or 119924)",
                ["rule.level", "agent.name", "data.srcip", "rule.description",
                 "data.lateral.source_agent", "data.lateral.pivot", "data.ueba.user",
                 "data.ueba.reasons", "data.slow.attacks"])
    out["hunting"] = dashboard("hunt-overview", "Threat Hunting",
                               [[(h1, 24), (h2, 24)], [(h9, 48)], [(h3, 48)], [(h4, 48)],
                                [(h5, 24), (h6, 24)], [(h7, 48)], [(h8, 48)]],
                               [h1, h2, h3, h4, h5, h6, h7, h8, h9], [ALERTS, ARCHIVES],
                               time_from="now-7d")

    # --- SIEM health: is the SIEM itself still seeing everything (integrations/siem-health)
    e1 = bars("health-agent-events", "Health Events per agent (a gap = silent agent)", idx=ARCHIVES,
              split="agent.name")
    e2 = bars("health-canary", "Health Canary per hour (a gap = alert pipeline broken)",
              "rule.id:119915")
    e3 = search("health-failures", "Health Check failures (119916 / 119917 / 119964)",
                "rule.id:(119916 or 119917 or 119964)",
                ["rule.level", "agent.name", "data.siem_health.check", "data.siem_health.detail"])
    e4 = table("health-agent-alerts", "Health Alerts per agent", ["agent.name"], sizes=[20])
    out["health"] = dashboard("health-overview", "SIEM Health",
                              [[(e3, 48)], [(e1, 48)], [(e2, 32), (e4, 16)]],
                              [e1, e2, e3, e4], [ALERTS, ARCHIVES], refresh=True)
    return out


if __name__ == "__main__":
    for name, objs in build().items():
        with open(os.path.join(OUT, f"{name}.ndjson"), "w") as f:
            f.write("".join(json.dumps(o, ensure_ascii=False) + "\n" for o in objs))
        print(f"config/dashboards/{name}.ndjson: {len(objs)} objects")
