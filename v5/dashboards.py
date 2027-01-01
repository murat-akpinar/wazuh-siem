#!/usr/bin/env python3
"""The SOC dashboards of the 5.0 stack. Everything is defined in build(); edit there, then:

  dashboards.py build   write dashboards/*.ndjson (no server needed; commit them)
  dashboards.py load    put them into the dashboard, replacing our objects: changes made to them in the UI are lost
  dashboards.py check   run the query of every panel: field exists? any data in the panel's time range, in 30 days?

Ported from 4.14 (scripts/dashboards.py). Where the data went: wazuh-alerts -> findings, wazuh-archives -> events,
rule.id -> tag wazuh4.r<ID>, rule.level -> level name, SCA and CVEs -> state indices (always the current state).
The four Trivy panels became the section Container images of Vulnerabilities.
Queries are Lucene, not KQL, so that `check` can run them as they are.
"""
import base64, http.client, json, socket, ssl, sys

import content

OUT = content.HERE / "dashboards"
FINDINGS, EVENTS, VULNS, SCA, AGENTS = (f"proje-{x}" for x in ("findings", "events", "vulnerabilities", "sca", "agents"))
# index patterns of our own: the Wazuh plugin rewrites the ones it made
PATTERNS = {FINDINGS: ("wazuh-findings-v5-*", "@timestamp"), EVENTS: ("wazuh-events-v5-*", "@timestamp"),
            VULNS: ("wazuh-states-vulnerabilities", None), SCA: ("wazuh-states-sca", None),   # no time: current state
            AGENTS: ("wazuh-metrics-agents", "@timestamp")}                                   # a snapshot every 10 min
# the same findings for tables: a table shares its width out by the longest text of each column, so one long title
# squeezes the others to 80 px and pushes the count out of the panel. Here titles are cut to 60 characters
SHORT = "proje-findings-short"
PATTERNS[SHORT] = PATTERNS[FINDINGS]
REF = "kibanaSavedObjectMeta.searchSourceJSON.index"
COLORS = {"critical": "#BD271E", "high": "#E7664C", "medium": "#D6BF57", "low": "#6092C0", "informational": "#98A2B3",
          "Critical": "#BD271E", "High": "#E7664C", "Medium": "#D6BF57", "Low": "#6092C0", "-": "#98A2B3",
          "Passed": "#54B399", "Failed": "#BD271E", "Not applicable": "#98A2B3",
          # without fixed colours the first slice sometimes differs from its legend entry
          "Reconnaissance": "#98A2B3", "Initial Access": "#E7664C", "Execution": "#D6BF57", "Persistence": "#6092C0",
          "Privilege Escalation": "#9170B8", "Stealth": "#54B399", "Defense Impairment": "#D36086", "Credential Access": "#BD271E",
          "Discovery": "#B9A888", "Lateral Movement": "#DA8B45", "Collection": "#2B7A78", "Command and Control": "#CA8EAE",
          "Exfiltration": "#AA6556", "Impact": "#3F6FD9"}

AGENT, TITLE, LEVEL, TAG = "wazuh.agent.name", "wazuh.rule.title", "wazuh.rule.level", "wazuh.rule.tags"
IP, USER, EXE, LINE = "source.ip", "user.name", "process.executable", "process.command_line"
TACTIC, TECHNIQUE = "wazuh.rule.mitre.tactic.name", "wazuh.rule.mitre.technique.name"


def rid(*ids):
    """Findings of our rules, by 4.x ID; 11993 = all of 11993x."""
    return f"{TAG}:({' OR '.join(f'wazuh4.r{i}' + '*' * (len(str(i)) < 6) for i in ids)})"


MEDIUM = f"{LEVEL}:(medium OR high OR critical)"        # 4.x level 7+
LOW = f"{LEVEL}:(low OR medium OR high OR critical)"    # 4.x level 4+
# 4.x level 12+. Stock "high" fires all day (docker and k3s firewall rules), so high counts only from our rules
# (not 119991, 4.x level 10: every critical CVE of every container image, again each day)
TOP = f"({LEVEL}:critical OR ({LEVEL}:high AND {TAG}:wazuh4.r* AND NOT {TAG}:wazuh4.r119991))"
OFFENSE, KEV = rid(119901, 119902, 119903), rid(119970, 119971, 119972, 119993)
HEALTH, ANOMALY = rid(119916, 119917, 119964), rid(119920, 119921)
HUNT = rid(119910, 119913, 119914, 119918, 119919, 119922, 119923, 119924, 119953, 119966, 119968)
FAILED = "event.dataset:system-auth AND event.action:authentication-failure"
LOGIN = "event.dataset:system-auth AND event.action:logged-in"
WEB = "event.dataset:apache-access"
ATTACK = f"wazuh.integration.category:applications AND {LOW}"
COMMAND = "wazuh.integration.name:auditd AND event.action:started"
FIM = "event.dataset:wazuh.fim"
IDS = "wazuh.integration.name:suricata"     # findings: its alerts; events: also flow, dns, tls (event.code)
DST, PORT = "destination.ip", "destination.port"


# --- objects -------------------------------------------------------------------------------
def src(q):
    return {"searchSourceJSON": json.dumps({"query": {"query": q, "language": "lucene"}, "filter": [], "indexRefName": REF})}


def search(oid, title, q, cols, idx=FINDINGS, sort="@timestamp"):
    return {"type": "search", "id": oid, "references": [{"name": REF, "type": "index-pattern", "id": idx}], "attributes": {
        "title": title, "columns": cols, "sort": [[sort, "desc"]], "kibanaSavedObjectMeta": src(q)}}


def vis(oid, title, typ, params, aggs, q, idx):
    return {"type": "visualization", "id": oid, "references": [{"name": REF, "type": "index-pattern", "id": idx}], "attributes": {
        "title": title, "description": "", "kibanaSavedObjectMeta": src(q),
        "uiStateJSON": json.dumps({"vis": {"colors": COLORS}} if typ in ("pie", "histogram") else {}),
        "visState": json.dumps({"title": title, "type": typ, "params": params, "aggs": aggs})}}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}
OURS = "wazuh4[.].*"      # of the tags of a rule only its 4.x ID


def terms(i, field, size, schema="bucket", order="desc", include=None):
    return {"id": i, "enabled": True, "type": "terms", "schema": schema, "params": {
        "field": field, "size": size, "order": order, "orderBy": "1", "missingBucket": False, "otherBucket": False}
        | ({"include": include} if include else {})}


def table(oid, title, fields, q="", idx=FINDINGS, metric=COUNT, order="desc"):
    """fields: (field, how many, column title), the first ones are the outer groups."""
    if idx == FINDINGS and TITLE in [f[0] for f in fields]:
        idx = SHORT
    aggs = [metric]
    for n, (field, size, label) in enumerate(fields):
        a = terms(str(n + 2), field, size, order=order, include=OURS if field == TAG else None)
        a["params"]["customLabel"] = label
        aggs.append(a)
    return vis(oid, title, "table", {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                                     "showTotal": False, "totalFunc": "sum", "percentageCol": ""}, aggs, q, idx)


def pie(oid, title, field, q="", idx=FINDINGS):
    return vis(oid, title, "pie", {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
                                   "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}},
               [COUNT, terms("2", field, 12, "segment")], q, idx)


def bars(oid, title, q="", idx=FINDINGS, split=None):
    """Count over time, optionally stacked by a field."""
    aggs = [COUNT, {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {
        "field": "@timestamp", "useNormalizedEsInterval": True, "interval": "auto", "drop_partials": False, "min_doc_count": 1,
        "extended_bounds": {}}}]
    if split:
        aggs.append(terms("3", split, 8, "group"))
    labels = {"show": True, "rotate": 0, "filter": True, "truncate": 100}
    return vis(oid, title, "histogram", {
        "type": "histogram", "addTooltip": True, "addLegend": bool(split), "legendPosition": "right", "times": [],
        "addTimeMarker": False, "grid": {"categoryLines": False}, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "style": {},
                          "scale": {"type": "linear"}, "labels": labels, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"}, "labels": labels | {"filter": False}, "title": {"text": "Count"}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Count", "id": "1"},
                          "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}]},
        aggs, q, idx)


def metric(oid, title, label, q, idx=FINDINGS):
    """One big number (a count), red when it is above zero."""
    return vis(oid, title, "metric", {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
        "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "Labels",
        "colorsRange": [{"from": 0, "to": 1}, {"from": 1, "to": 1e9}], "labels": {"show": True}, "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 36}}},
        [dict(COUNT, params={"customLabel": label})], q, idx)


def markdown(oid, title, text):
    return {"type": "visualization", "id": oid, "references": [], "attributes": {
        "title": title, "uiStateJSON": "{}", "description": "",
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "lucene"}, "filter": []})},
        "visState": json.dumps({"title": title, "type": "markdown", "aggs": [],
                                "params": {"markdown": text, "openLinksInNewTab": False, "fontSize": 12}})}}


def height(o):
    return {"search": 15, "metric": 7, "markdown": 3}.get(kind(o), 13)


def kind(o):
    return "search" if o["type"] == "search" else json.loads(o["attributes"]["visState"])["type"]


BACK = markdown("soc-back", "SOC Back", "[← SOC Overview](#/view/soc-overview)")


def dashboard(oid, title, rows, time_from="now-24h", refresh=False):
    """rows of (object, width of 48). The file of a dashboard: its index patterns, its panels, itself."""
    if oid != "soc-overview":
        rows = [[(BACK, 48)], *rows]
    panels, refs, y = [], [], 0
    for row in rows:
        x, h = 0, max(height(o) for o, _ in row)
        assert sum(w for _, w in row) == 48, (oid, [o["id"] for o, _ in row])
        for o, w in row:
            n = str(len(panels))
            panels.append({"panelIndex": n, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": n}, "version": "3.6.0",
                           "panelRefName": f"panel_{n}", "embeddableConfig": {"hidePanelTitles": True} if kind(o) in ("markdown", "metric") else {}})
            refs.append({"name": f"panel_{n}", "type": o["type"], "id": o["id"]})
            x += w
        y += h
    objs = [o for row in rows for o, _ in row]
    used = {r["id"] for o in objs for r in o["references"]}
    return [{"type": "index-pattern", "id": p, "attributes": {"title": t} | ({"timeFieldName": f} if f else {}), "references": []}
            for p, (t, f) in PATTERNS.items() if p in used] + objs + [{
        "type": "dashboard", "id": oid, "references": refs, "attributes": {
            "title": title, "description": "", "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now", "refreshInterval": {"pause": not refresh, "value": 60000}}}]


# --- the dashboards ------------------------------------------------------------------------
def build():
    out = {}
    A, T = (AGENT, 10, "Server"), (TITLE, 3, "Finding")
    # commands and files with the address their user logged in from; the same panel on three boards
    who = search("who-from", "Commands and files with the source IP of the login (119978 certain, 119979 candidate)", rid(119978, 119979),
                 [AGENT, IP, USER, TITLE, LINE, "file.path"])

    # SOC Overview: the home screen (docker-compose.yml, defaultRoute). One number per area, live lists below; the
    # links on top open the board of that area
    boards = [("SOC Triage", "triage-overview"), ("Threat Hunting", "hunt-overview"), ("FIM", "fim-overview"),
              ("Vulnerabilities", "vuln-overview"), ("Authentication", "auth-overview"), ("Web", "web-overview"),
              ("Network", "net-overview"), ("Commands", "cmd-overview"), ("MITRE ATT&CK", "mitre-overview"), ("SCA", "sca-overview"),
              ("SIEM Health", "health-overview")]
    nav = markdown("soc-nav", "SOC Details", "**Details:** " + " · ".join(f"[{t}](#/view/{i})" for t, i in boards))
    tiles = [metric("soc-n-offenses", "SOC Offenses (count)", "Offenses", OFFENSE),
             metric("soc-n-critical", "SOC Critical (count)", "Critical alerts", TOP),
             metric("soc-n-hunt", "SOC Hunting (count)", "Lateral / UEBA / webshell", HUNT),
             metric("soc-n-fim", "SOC FIM (count)", "Persistence / malware FIM", f"{rid(11993, 11994)} AND {MEDIUM}"),
             metric("soc-n-cmd", "SOC Commands (count)", "Suspicious commands", f"{rid(11995, 11996)} AND {MEDIUM}"),
             metric("soc-n-web", "SOC Web attacks (count)", "Web attacks", ATTACK),
             metric("soc-n-kev", "SOC KEV (count)", "KEV CVE alerts", KEV),
             metric("soc-n-cve", "SOC Critical CVEs (count)", "Critical CVEs (now)", "vulnerability.severity:Critical", VULNS),
             metric("soc-n-auth", "SOC Failed logins (count)", "Failed logins", FAILED, EVENTS),
             metric("soc-n-sca", "SOC SCA failed (count)", "SCA failed checks (now)", "check.result:Failed", SCA),
             metric("soc-n-health", "SOC SIEM health (count)", "SIEM health failures", HEALTH),
             metric("soc-n-down", "SOC Agents down (count)", "Agent down (10 min checks)", "NOT wazuh.agent.status:active", AGENTS)]
    live = search("soc-live", "SOC Live: critical alerts and offenses", f"{TOP} OR {OFFENSE}", [AGENT, IP, LEVEL, TITLE])
    off = search("soc-offenses", "SOC Offenses", OFFENSE, [LEVEL, "event.risk_score", AGENT, IP, USER, "event.reason"])
    anom = search("soc-anomalies", "SOC Anomalies (per server)", ANOMALY, [AGENT, LEVEL, "event.reason"])
    out["soc"] = dashboard("soc-overview", "SOC Overview", [
        [(nav, 48)], [(t, 8) for t in tiles[:6]], [(t, 8) for t in tiles[6:]],
        [(bars("soc-trend", "SOC Alerts over time (medium and above)", MEDIUM, split=LEVEL), 32),
         (pie("soc-tactics", "SOC MITRE tactics", TACTIC), 16)],
        [(live, 48)], [(off, 48)], [(anom, 48)],
        [(table("soc-agent-status", "SOC Agent status (10 min checks)", [(AGENT, 20, "Server"), ("wazuh.agent.status", 5, "Status")], idx=AGENTS), 12),
         (table("soc-top-agents", "SOC Top servers (medium and above)", [A], MEDIUM), 12),
         (table("soc-top-ips", "SOC Top source IPs (click to filter)", [(IP, 10, "Source IP"), T], LOW), 24)],
        [(table("soc-project-rules", "SOC Project rules (1199xx)", [(TAG, 40, "4.x rule"), (LEVEL, 1, "Level"), (TITLE, 1, "Most frequent finding")],
                f"{TAG}:wazuh4.r*"), 48)]], refresh=True)

    # SOC Triage: what happened, who and where, on one board. Click an IP or a server in a table to filter all of
    # it; the last panel then lists everything that one did
    everything = [AGENT, IP, DST, USER, LEVEL, TITLE, "url.original", LINE, "file.path"]
    out["triage"] = dashboard("triage-overview", "SOC Triage", [
        [(metric("tri-n-offenses", "Triage Offenses", "Offenses", OFFENSE), 12),
         (metric("tri-n-critical", "Triage Critical", "Critical alerts", f"{TOP} AND NOT {OFFENSE}"), 12),
         (metric("tri-n-kev", "Triage KEV", "KEV CVE alerts", KEV), 12),
         (metric("tri-n-health", "Triage SIEM health", "SIEM health failures", HEALTH), 12)],
        [(search("tri-offenses", "Triage 1. Offenses (cases)", OFFENSE, [LEVEL, "event.risk_score", AGENT, IP, USER, "event.reason"]), 48)],
        [(search("tri-what", "Triage 2. What happened (critical: who, from where, what)", f"{TOP} AND NOT {OFFENSE}", [AGENT, IP, DST, USER, LEVEL, TITLE]), 48)],
        [(table("tri-by-ip", "Triage 3a. Source IPs (click to filter)", [(IP, 15, "Source IP"), (TITLE, 5, "Finding")], LOW), 24),
         (table("tri-by-agent", "Triage 3b. Servers (click to filter)", [(AGENT, 15, "Server"), (TITLE, 5, "Finding")], MEDIUM), 24)],
        [(who, 48)],
        [(search("tri-everything", "Triage 4. Everything (filter by an IP or server first)", "", everything), 48)]], refresh=True)

    # MITRE ATT&CK: which stages of an attack are seen, and where
    tac = f"_exists_:{TACTIC}"
    out["mitre"] = dashboard("mitre-overview", "MITRE ATT&CK", [
        [(pie("mitre-tactics", "MITRE Tactics", TACTIC), 16),
         (table("mitre-techniques", "MITRE Techniques", [("wazuh.rule.mitre.technique.id", 30, "ID"), (TECHNIQUE, 1, "Technique")]), 16),
         (table("mitre-agent-tactics", "MITRE Tactics per server", [A, (TACTIC, 15, "Tactic")]), 16)],
        [(search("mitre-events", "MITRE Findings", tac, [AGENT, IP, USER, TACTIC, "wazuh.rule.mitre.technique.id", LEVEL, TITLE]), 48)]])

    # Authentication: brute force, spraying, who logs in from where
    out["authentication"] = dashboard("auth-overview", "Authentication", [
        [(table("auth-failed-srcip", "Auth Failed logins by source IP", [(IP, 20, "Source IP"), (AGENT, 5, "Server")], FAILED, EVENTS), 16),
         (table("auth-failed-user", "Auth Failed logins by user", [(USER, 20, "User"), (AGENT, 5, "Server")], FAILED, EVENTS), 16),
         (table("auth-success", "Auth Successful logins (user, source IP)", [(USER, 20, "User"), (IP, 10, "Source IP"), (AGENT, 5, "Server")], LOGIN, EVENTS), 16)],
        [(search("auth-events", "Auth Events", f"({FAILED}) OR ({LOGIN})", [AGENT, "event.action", IP, USER, "message"], EVENTS), 48)]])

    # Commands (auditd): what ran
    ours = [AGENT, LEVEL, TITLE, EXE, LINE, USER]
    out["commands"] = dashboard("cmd-overview", "Commands (auditd)", [
        [(search("cmd-project", "Commands Project detections (11995x / 11996x)", rid(11995, 11996), ours), 48)],
        [(who, 48)],
        [(table("cmd-programs", "Commands Programs per server", [A, (EXE, 20, "Program")], COMMAND, EVENTS), 24),
         (table("cmd-users", "Commands by user (login user / runs as)", [(USER, 10, "Login user"), ("user.effective.name", 10, "Runs as"), (AGENT, 5, "Server")],
                COMMAND, EVENTS), 24)],
        [(search("cmd-events", "Commands Events (every command)", COMMAND, [AGENT, USER, "user.effective.name", LINE, "process.working_directory"], EVENTS), 48)],
        [(search("cmd-base64", "Commands base64 (119950)", rid(119950), [AGENT, USER, LINE, "process.working_directory"]), 48)]])

    # File integrity
    out["fim"] = dashboard("fim-overview", "File integrity (FIM)", [
        [(pie("fim-events", "FIM Event types", "event.action", FIM, EVENTS), 16),
         (table("fim-paths", "FIM Changed paths", [("file.path", 30, "Path"), (AGENT, 5, "Server")], FIM, EVENTS), 32)],
        [(who, 48)],
        [(search("fim-list", "FIM Events", FIM, [AGENT, "event.action", "file.path", USER, "user.effective.name", EXE, "file.hash.sha256"], EVENTS), 48)]])

    # SCA / CIS hardening: the current state
    out["sca"] = dashboard("sca-overview", "SCA (CIS hardening)", [
        [(pie("sca-results", "SCA Check results", "check.result", idx=SCA), 16),
         (table("sca-policy", "SCA Results per policy", [("policy.name", 10, "Policy"), (AGENT, 20, "Server"), ("check.result", 3, "Result")], idx=SCA), 32)],
        [(table("sca-failed", "SCA Failed checks", [("check.name", 200, "Check"), (AGENT, 5, "Server")], "check.result:Failed", SCA), 48)]])

    # Vulnerabilities: the current inventory; KEV alerts of the last 7 days. Container images are findings, not inventory:
    # trivy-scan reports every CVE again each night and once per package, so CVEs are counted, not findings
    image, cves = "container.image.name", {"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
                                           "params": {"field": "vulnerability.id", "customLabel": "CVEs"}}
    out["vulnerabilities"] = dashboard("vuln-overview", "Vulnerabilities", [
        [(pie("vuln-severity", "Vulns Severity (- = not rated yet)", "vulnerability.severity", idx=VULNS), 16),
         (table("vuln-agents", "Vulns per server", [(AGENT, 20, "Server"), ("vulnerability.severity", 5, "Severity")], idx=VULNS), 16),
         (table("vuln-packages", "Vulns Top packages", [("package.name", 20, "Package"), (AGENT, 5, "Server")], idx=VULNS), 16)],
        [(search("vuln-kev", "Vulns KEV (actively exploited)", KEV, [LEVEL, AGENT, "vulnerability.id", "vulnerability.severity", TITLE]), 48)],
        [(search("vuln-critical", "Vulns Critical / High", "vulnerability.severity:(Critical OR High)",
                 [AGENT, "vulnerability.id", "vulnerability.severity", "vulnerability.score.base", "package.name", "package.version"],
                 VULNS, "vulnerability.score.base"), 48)],
        [(markdown("vuln-img-head", "Vulns Container images", "**Container images** (trivy-scan, every night; an image removed since then stays until it leaves the time range)"), 48)],
        [(table("vuln-img-cves", "Vulns Images: different CVEs per image (critical / high)", [(image, 30, "Image"), (AGENT, 5, "Server"), ("vulnerability.severity", 2, "Severity")],
                rid(119991, 119992, 119993), metric=cves), 48)],
        [(search("vuln-img-failed", "Vulns Images: not scanned (119994), KEV list missing (119995)", rid(119994, 119995), [AGENT, image, "event.reason"]), 48)],
        [(search("vuln-img-kev", "Vulns Images: KEV (actively exploited, 119993)", rid(119993),
                 [AGENT, image, "container.name", "vulnerability.id", "package.name", "package.version", "event.reason"]), 48)]],
        time_from="now-7d")

    # Web traffic: every request, and the attacks
    status = "http.response.status_code"
    out["web"] = dashboard("web-overview", "Web traffic", [
        [(bars("web-requests", "Web Requests over time (by status)", WEB, EVENTS, status), 48)],
        [(pie("web-status", "Web Status codes", status, WEB, EVENTS), 16),
         (table("web-clients", "Web Top clients", [(IP, 20, "Client"), (AGENT, 5, "Server")], WEB, EVENTS), 16),
         (table("web-urls", "Web Top URLs", [("url.original", 20, "URL"), (status, 3, "Status")], WEB, EVENTS), 16)],
        [(bars("web-attacks-time", "Web Attacks over time (by technique)", ATTACK, split=TECHNIQUE), 48)],
        [(table("web-attackers", "Web Attacking IPs", [(IP, 20, "Source IP"), (TITLE, 5, "Finding")], ATTACK), 24),
         (table("web-attacked-urls", "Web Attacked URLs", [("url.original", 20, "URL"), (IP, 5, "Source IP")], ATTACK), 24)],
        [(search("web-attack-events", "Web Attack events", ATTACK, [AGENT, IP, "http.request.method", "url.original", status, TITLE]), 48)]])

    # Network (Suricata): who talks to whom on which port, and what the IDS says. Only servers that run it
    # (agent-setup/suricata), only their own traffic
    flow, S = f"{IDS} AND event.code:flow", (IP, 20, "Source IP")
    traffic = {"id": "1", "enabled": True, "type": "sum", "schema": "metric", "params": {"field": "network.bytes", "customLabel": "Bytes"}}
    ports, ours = rid(119976, 119977), f"({IDS} AND {MEDIUM}) OR {rid(119973, 119974, 119975, 119976, 119977)}"
    out["network"] = dashboard("net-overview", "Network", [
        [(metric("net-n-ids", "Network IDS (count)", "IDS alerts (medium and above)", f"{IDS} AND {MEDIUM}"), 12),
         (metric("net-n-answer", "Network Answered (count)", "Attack answered (119973)", rid(119973)), 12),
         (metric("net-n-out", "Network Outbound (count)", "Suspicious outbound (119974-75)", rid(119974, 119975)), 12),
         (metric("net-n-scan", "Network Scans (count)", "Port scans (119976-77)", ports), 12)],
        [(table("net-pairs", "Network Source, destination, port (click to filter)", [S, (DST, 10, "Destination IP"), (PORT, 10, "Port")], flow, EVENTS), 28),
         (table("net-ports", "Network Ports by source count", [(PORT, 20, "Port")], flow, EVENTS,
                metric={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": IP, "customLabel": "Sources"}}), 20)],
        [(bars("net-time", "Network Connections over time (by destination port)", flow, EVENTS, PORT), 48)],
        [(table("net-bytes", "Network Top talkers by bytes", [S, (DST, 5, "Destination IP")], flow, EVENTS, metric=traffic), 24),
         (table("net-dns", "Network Names asked for (DNS)", [("dns.question.name", 30, "Name"), (IP, 3, "Source IP")], IDS, EVENTS), 12),
         (table("net-tls", "Network Names connected to (TLS)", [("tls.client.server_name", 30, "Name"), (IP, 3, "Source IP")], IDS, EVENTS), 12)],
        [(table("net-signatures", "Network IDS signatures (all levels)", [("rule.name", 30, "Signature"), (IP, 3, "Source IP"), (DST, 3, "Destination IP")],
                f"{IDS} AND event.code:alert", EVENTS), 48)],
        [(search("net-alerts", "Network Alerts", ours, [LEVEL, AGENT, IP, DST, PORT, TITLE]), 48)],
        [(search("net-flows", "Network Connections", flow, [AGENT, IP, "source.port", DST, PORT, "network.transport", "network.protocol",
                                                            "network.bytes", "event.action"], EVENTS), 48)]])

    # Threat Hunting: starting points for a hunt; click a value to filter the board
    distinct = {"id": "1", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": "wazuh.rule.id", "customLabel": "Rules"}}
    tools = " OR ".join("curl wget nc ncat socat base64 python3 perl scp".split())
    out["hunting"] = dashboard("hunt-overview", "Threat Hunting", [
        [(table("hunt-ip-rules", "Hunt Source IPs by distinct rules (one IP, many behaviours)", [(IP, 20, "Source IP"), (AGENT, 5, "Server")], metric=distinct), 24),
         (table("hunt-ip-groups", "Hunt Source IPs outside web (web attacker doing more?)", [(IP, 20, "Source IP"), (LEVEL, 5, "Level"), (TITLE, 3, "Finding")],
                "NOT wazuh.integration.category:applications"), 24)],
        [(search("hunt-lateral", "Hunt Lateral movement / UEBA / attacker logs in (119910, 119913-14, 119918-19, 119922-24)",
                 rid(119910, 119913, 119914, 119918, 119919, 119922, 119923, 119924), [LEVEL, AGENT, IP, USER, TITLE]), 48)],
        [(search("hunt-webshell", "Hunt Webshell: commands and uploads of the web server user (119953, 119966, 119968)",
                 rid(119953, 119966, 119968), [LEVEL, AGENT, IP, "url.original", LINE, "file.path", EXE]), 48)],
        [(search("hunt-download", "Hunt Download / tunnel / encode commands (all of them)", f"{COMMAND} AND process.name:({tools})",
                 [AGENT, USER, LINE, "process.working_directory"], EVENTS), 48)],
        [(table("hunt-rare-exe", "Hunt Rarest programs", [(EXE, 30, "Program"), (AGENT, 3, "Server")], COMMAND, EVENTS, order="asc"), 24),
         (table("hunt-fim-who", "Hunt FIM: which process changed which file", [(EXE, 15, "Program"), ("file.path", 10, "File"), (AGENT, 3, "Server")], FIM, EVENTS), 24)],
        [(bars("hunt-logins", "Hunt Successful logins over time (by user: odd hours?)", LOGIN, EVENTS, USER), 48)],
        [(search("hunt-persistence", "Hunt Project FIM / persistence / malware rules (11993x, 11994x)", rid(11993, 11994),
                 [LEVEL, AGENT, TITLE, "file.path", USER, EXE]), 48)]], time_from="now-7d")

    # SIEM health: does the SIEM itself still see everything
    out["health"] = dashboard("health-overview", "SIEM Health", [
        [(search("health-failures", "Health Check failures (119916 / 119917 / 119964)", HEALTH, [LEVEL, AGENT, "event.reason"]), 48)],
        [(bars("health-agent-events", "Health Events per server (a gap = silent agent)", idx=EVENTS, split=AGENT), 48)],
        [(bars("health-canary", "Health Canary per hour (a gap = worker, detector or indexer broken)", rid(119915)), 32),
         (table("health-agent-alerts", "Health Findings per server", [(AGENT, 20, "Server")]), 16)]], refresh=True)
    return out


# --- server --------------------------------------------------------------------------------
class Dashboard(http.client.HTTPSConnection):
    """The certificate only names wazuh.dashboard; the port is published on this host."""
    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection(("127.0.0.1", 443), 60), server_hostname="wazuh.dashboard")


def osd(method, path, body=None):
    c = Dashboard("wazuh.dashboard", context=ssl.create_default_context(cafile=content.HERE / "config/root-ca.pem"))
    c.request(method, path, json.dumps(body) if body is not None else None, {
        "Authorization": "Basic " + base64.b64encode(f"admin:{content.password()}".encode()).decode(),
        "Content-Type": "application/json", "osd-xsrf": "true"})
    r = c.getresponse()
    text = r.read().decode()
    if r.status != 200:
        sys.exit(f"{method} {path} -> {r.status}: {text[:500]}")
    return json.loads(text)


def used_fields(o):
    """(pattern, fields) of a panel."""
    if o["type"] == "search":
        return o["references"][0]["id"], [c for c in o["attributes"]["columns"]]
    if not o["references"]:
        return None, []
    return o["references"][0]["id"], [a["params"]["field"] for a in json.loads(o["attributes"]["visState"])["aggs"] if "field" in a["params"]]


def files():
    return {p.stem: [json.loads(l) for l in p.read_text().splitlines()] for p in sorted(OUT.glob("*.ndjson"))}


def load():
    objs = {(o["type"], o["id"]): o for f in files().values() for o in f}
    need = {}
    for o in objs.values():
        if o["type"] in ("search", "visualization"):
            p, fields = used_fields(o)
            need.setdefault(p, set()).update(fields)
    level = {"id": "color", "params": {"fieldType": "string", "colors": [
        {"range": "-Infinity:Infinity", "regex": n, "text": "#FFFFFF" if n != "medium" else "#000000", "background": COLORS[n]}
        for n in ("critical", "high", "medium")]}}
    for (typ, p), o in objs.items():
        if typ != "index-pattern":
            continue
        fields = osd("GET", f"/api/index_patterns/_fields_for_wildcard?pattern={o['attributes']['title']}"
                            "&meta_fields=_source&meta_fields=_id&meta_fields=_index")["fields"]
        # a field that no document has had yet is unknown to the index, and its panel would show an error
        for name in sorted(need.get(p, set()) - {f["name"] for f in fields}):
            print(f"{o['attributes']['title']}: {name} has no data yet")
            typ, es = ("number", "long") if name.endswith(".bytes") else ("string", "keyword")    # a sum refuses a string
            fields.append({"name": name, "type": typ, "esTypes": [es], "searchable": True, "aggregatable": True, "readFromDocValues": True})
        o["attributes"] |= {"fields": json.dumps([{"count": 0, "scripted": False} | f for f in fields])}
        if p in (FINDINGS, SHORT):
            o["attributes"]["fieldFormatMap"] = json.dumps({LEVEL: level} | (
                {TITLE: {"id": "truncate", "params": {"fieldLength": 60}}} if p == SHORT else {}))
    r = osd("POST", "/api/saved_objects/_bulk_create?overwrite=true", list(objs.values()))["saved_objects"]
    if bad := [(o["id"], o["error"]) for o in r if o.get("error")]:
        sys.exit(f"not loaded: {bad}")
    print(f"{len(r)} objects loaded")


def check():
    """Every panel's query, aggregated by its own fields. A panel without data in 30 days, or with a column that never
    has a value, is wrong unless nothing of the kind has happened; one that is only empty in its own range is fine."""
    broken = empty = n = 0
    for name, objs in files().items():
        span = next(o for o in objs if o["type"] == "dashboard")["attributes"]["timeFrom"]
        for o in objs:
            if o["type"] not in ("search", "visualization") or not o["references"]:
                continue
            n += 1
            pattern, fields = used_fields(o)
            index, time = PATTERNS[pattern]
            q = json.loads(o["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])["query"]["query"]
            aggs = {f: {"filter": {"exists": {"field": f}}} for f in fields}
            hits = []
            for begin in (span, "now-30d"):
                must = [{"query_string": {"query": q or "*", "analyze_wildcard": True}}] + ([{"range": {time: {"gte": begin}}}] if time else [])
                if kind(o) in ("table", "pie", "histogram"):    # these skip a document that lacks one of the fields
                    must += [{"exists": {"field": f}} for f in fields]
                r = content.api("POST", f"/{index}/_search", {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": must}}, "aggs": aggs}, partial=True)
                hits.append(r["hits"]["total"]["value"])
            missing = [f for f in fields if hits[1] and not r["aggregations"][f]["doc_count"]]
            state = "BROKEN" if r["_shards"]["failed"] or missing else "ok" if hits[0] else "quiet" if hits[1] else "EMPTY"
            broken += state == "BROKEN"
            empty += state == "EMPTY"
            print(f"{state:6} {name:16} {o['id']:22} {hits[0]:>8} in range, {hits[1]:>8} in 30 days" + (f"  never filled: {', '.join(missing)}" if missing else ""))
    print(f"{n} panels, {broken} broken, {empty} empty")
    return 1 if broken else 0


def write():
    OUT.mkdir(exist_ok=True)
    for name, objs in build().items():
        ids = [(o["type"], o["id"]) for o in objs]
        assert len(ids) == len(set(ids)), name
        (OUT / f"{name}.ndjson").write_text("".join(json.dumps(o, ensure_ascii=False) + "\n" for o in objs))
        print(f"dashboards/{name}.ndjson: {len(objs)} objects")


if __name__ == "__main__":
    commands = {"build": write, "load": load, "check": check}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    sys.exit(commands[sys.argv[1]]())
