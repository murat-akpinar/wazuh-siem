#!/usr/bin/env python3
"""The detections of the 4.x integrations that need more than one event, for Wazuh 5.0 (its rules see one
event at a time and the manager runs no scripts any more). Compose service wazuh.worker, stdlib + PyYAML.

  worker.py               run forever (JOBS at the bottom: what, how often)
  worker.py once [JOB]    run every job (or one) now
  worker.py --selftest    offline check of the logic

It reads events and findings from the indexer and writes its results as documents into
wazuh-events-v5-security, with the agent they are about and the 4.x rule ID in event.code. rules/worker.yml
turns them into findings, so they look like every other alert. The logic of the 4.x scripts
(manager/integrations/) is imported where it did not change.

State: /data/worker.db (worker-data/ on the host). Every result has a fixed ID made from what it is about, and is
remembered in `sent`: a restart, or a crash between writing and committing, repeats no alert.
"""
import hashlib, ipaddress, json, os, re, signal, sqlite3, sys, time, traceback
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import content
from content import api

DATA = Path(os.environ.get("WORKER_DATA", "/data"))
EVENTS, FINDINGS, OUT = "wazuh-events-v5-*", "wazuh-findings-v5-*", "wazuh-events-v5-security"
LEVELS = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 14}   # as 4.x numbers
MINUTE, HOUR, DAY = 60, 3600, 86400
LAG = 150             # s; a login or command is judged after this: findings come up to 2 min after their event
KEEP = 30 * DAY       # history of logins and attackers
EVENTS_MAX = 6 * 2**30   # bytes of events kept (about 10 days at the 24 MB an hour measured here); the ISM policy goes by age
FIRST = 25 * HOUR     # how far the first run (or one after a long stop) looks back
MANAGER = {"id": "000", "name": "wazuh.manager"}

offense, ueba, webshell, kev, feeds = map(content.script_4x, (
    "custom-offense", "ueba-check", "webshell-source", "kev-check", "blocklist-update"))


# --- time, indexer, state --------------------------------------------------------------------
def ts(s):
    return datetime.fromisoformat(s).timestamp()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def g(d, path, default=None):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return default if d is None else d


def since(t):
    return {"range": {"@timestamp": {"gte": iso(t)}}}


def fetch(index, filters, fields):
    """All hits, oldest first."""
    r = api("POST", f"/{index}/_search?scroll=2m", {"size": 2000, "sort": [{"@timestamp": "asc"}], "_source": fields,
                                                    "query": {"bool": {"filter": filters}}})
    while r["hits"]["hits"]:
        yield from r["hits"]["hits"]
        r = api("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": r["_scroll_id"]})
    api("DELETE", "/_search/scroll", {"scroll_id": r["_scroll_id"]})


def aggregate(index, filters, aggs, must_not=()):
    r = api("POST", f"/{index}/_search", {"size": 0, "aggs": aggs, "query": {
        "bool": {"filter": filters, "must_not": list(must_not)}}})
    return r.get("aggregations", {})


def grouped(index, filters, fields, aggs=None):
    """[(values, bucket)] for every combination of the fields. Page by page: terms and multi_terms leave out what is over their
    size without an error, and a port scan of 10,000 ports hid the one connection to a C2 server."""
    # without the type the second page fails on an index that has no destination.port yet
    sources = [{f: {"terms": {"field": f} | ({"value_type": "long"} if f.endswith(".port") else {})}} for f in fields]
    found, after = [], {}
    while True:
        a = aggregate(index, filters, {"a": {"composite": {"size": 5000, "sources": sources} | after} | ({"aggs": aggs} if aggs else {})}).get("a", {})
        found += [([b["key"][f] for f in fields], b) for b in a.get("buckets", [])]
        if not a.get("after_key"):
            return found
        after = {"after": a["after_key"]}


def db_open(path):
    db = offense.db_open(str(path))   # tables ev, fired
    db.executescript("""
      PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS kv(k PRIMARY KEY, v);
      CREATE TABLE IF NOT EXISTS seen(id PRIMARY KEY, ts) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS sent(id PRIMARY KEY, ts) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS agents(name PRIMARY KEY, doc);
      -- what happened, one row per event. kind: login, fail, attack (web), cmd / file (by the web server
      -- user), recon, session (audit session: user = auid, what = its number, ip NULL = not remote), suspect (an alert
      -- on a command or file whose source address is looked for). extra of a login: when it happened, ts is when it arrived. done: 0 not judged yet, 1 judged, 2 used up by an alert (recon)
      CREATE TABLE IF NOT EXISTS act(id, kind, ts, agent, ip, user, what, extra, done, PRIMARY KEY(id, kind)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS act_ip ON act(ip, kind, ts);
      CREATE INDEX IF NOT EXISTS act_user ON act(user, kind, ts);
      CREATE INDEX IF NOT EXISTS act_open ON act(done, kind, ts);
      CREATE TABLE IF NOT EXISTS volume(metric, agent, slot, n, PRIMARY KEY(metric, agent, slot)) WITHOUT ROWID;
    """)
    db.execute("INSERT OR IGNORE INTO agents VALUES (?,?)", (MANAGER["name"], json.dumps({"agent": MANAGER})))
    db.commit()
    return db


def get(db, k, default=None):
    row = db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return row[0] if row else default


def put(db, k, v):
    db.execute("INSERT OR REPLACE INTO kv VALUES (?,?)", (k, v))


def new(db, table, row):
    """Insert; False if the key was there."""
    return db.execute(f"INSERT OR IGNORE INTO {table} VALUES ({','.join('?' * len(row))})", row).rowcount == 1


def remember_agent(db, src):
    w = src.get("wazuh", {})
    if name := g(w, "agent.name"):
        doc = json.dumps({"agent": w["agent"]} | ({"cluster": w["cluster"]} if "cluster" in w else {}), sort_keys=True)
        db.execute("INSERT INTO agents VALUES (?,?) ON CONFLICT(name) DO UPDATE SET doc=excluded.doc "
                   "WHERE doc<>excluded.doc", (name, doc))
    return name or MANAGER["name"]


# --- output ----------------------------------------------------------------------------------
def document(db, code, key, reason, agent, at=None, detail=None, ip=None, user=None, score=None, fields=None):
    row = db.execute("SELECT doc FROM agents WHERE name=?", (agent,)).fetchone()
    doc_id = hashlib.sha1(f"{code}|{key}".encode()).hexdigest()
    doc = {"@timestamp": iso(time.time()), "message": reason,
           "event": {"kind": "alert", "category": ["intrusion_detection"], "type": ["info"],
                     "dataset": "proje-worker", "code": code, "reason": reason[:4000],
                     "original": json.dumps(detail or {}, ensure_ascii=False)[:4000]},
           "wazuh": (json.loads(row[0]) if row else {"agent": {"name": agent}}) | {
               "event": {"id": doc_id}, "space": {"name": "custom"},
               "integration": {"name": "proje-worker", "category": "security"}},
           "related": {"user": [user] if user else [], "ip": [ip] if ip else []}} | (fields or {})
    if at:
        doc["event"]["start"] = iso(at)
    if ip:
        doc["source"] = {"ip": ip}
    if score is not None:
        doc["event"]["risk_score"] = score     # a column of the dashboards
    if user:
        doc["user"] = {"name": user}
    return doc_id, doc


def write(doc_id, doc):
    try:
        api("PUT", f"/{OUT}/_create/{doc_id}", doc)
    except SystemExit as e:
        if "-> 409" not in str(e):   # 409: written before a crash that lost the commit
            raise


def emit(db, code, key, reason, agent, **more):
    """Write one result, once per (code, key)."""
    doc_id, doc = document(db, code, key, reason, agent, **more)
    if not new(db, "sent", (doc_id, time.time())):
        return False
    write(doc_id, doc)
    print(f"{code} {agent}: {reason}"[:400], flush=True)
    return True


# --- collect ---------------------------------------------------------------------------------
def cursor(db, name, overlap, first):
    """Where to read from. Overlap: documents get searchable (events) or are made (findings) later than
    their @timestamp says; what was read before is recognised by its ID."""
    last = get(db, f"cursor:{name}")
    put(db, f"cursor:{name}", time.time())
    return max(last - overlap, time.time() - FIRST) if last else time.time() - first


SSH_FAIL = re.compile(r"^(Failed \S+ for |Connection closed by (authenticating|invalid) user )")


def happened(arrived, start):
    """When a syslog line was written. It names no time zone and is read as UTC: a time after the arrival is one of a host
    east of it, then only the delay within the quarter of an hour is known (all zones are whole quarters)."""
    t = ts(start) if start else arrived
    return t if t <= arrived else arrived - (arrived - t) % 900


def collect_logins(db):
    """Remote logins and failed ones. ponytail: sshd only (system-auth), what runs on our hosts."""
    first_run = get(db, "cursor:logins") is None
    start = cursor(db, "logins", 10 * MINUTE, FIRST)
    for h in fetch(EVENTS, [since(start), {"term": {"event.dataset": "system-auth"}}, {"exists": {"field": "source.ip"}},
                            {"terms": {"event.action": ["logged-in", "authentication-failure", "connection-closed"]}}],
                   ["@timestamp", "event.start", "event.action", "message", "source.ip", "user.name", "wazuh"]):
        s = h["_source"]
        login = s["event"]["action"] == "logged-in"
        if not login and not SSH_FAIL.match(s.get("message", "")):
            continue
        t = ts(s["@timestamp"])
        # the first run only learns from the past, it does not judge it
        done = int(not login or (first_run and t < time.time() - HOUR))
        new(db, "act", (h["_id"], "login" if login else "fail", t, remember_agent(db, s), s["source"]["ip"],
                        g(s, "user.name", "?"), None, happened(t, g(s, "event.start")), done))


AUDIT = {k: re.compile(p) for k, p in {     # of the raw record: the decoder keeps no session number
    "ts": r"msg=audit\((\d+\.\d+):", "auid": r"\bauid=(\d+)", "ses": r"\bses=(\d+)", "exe": r'\bexe="([^"]+)"',
    "addr": r"\baddr=([0-9A-Fa-f.:]+)", "res": r"\bres=(\w+)"}.items()}
NO_SESSION = "4294967295"
SAME_SESSION = re.compile(r"/(sudo|su|runuser|pkexec|doas)$")     # they open a PAM session inside the audit session of the login


def audit(raw):
    """{ts, auid, ses, exe, addr, res} of a raw audit record, None where it has none."""
    return {k: m[1] if (m := r.search(raw or "")) else None for k, r in AUDIT.items()}


def address(s):
    try:
        return str(ipaddress.ip_address(s or ""))
    except ValueError:
        return None


def collect_sessions(db):
    """Audit sessions and where they came from. Local ones (cron, console) too, without an address: the numbers start
    again at every boot, so the newest session with a number is the one that counts."""
    start = cursor(db, "sessions", 10 * MINUTE, FIRST)
    for h in fetch(EVENTS, [since(start), {"term": {"wazuh.integration.name": "auditd"}},
                            {"terms": {"event.code": ["USER_START", "USER_LOGIN"]}}], ["@timestamp", "event.original", "wazuh"]):
        s = h["_source"]
        a = audit(g(s, "event.original"))
        if a["res"] == "success" and a["ses"] not in (None, NO_SESSION) and not SAME_SESSION.search(a["exe"] or ""):
            new(db, "act", (h["_id"], "session", float(a["ts"] or ts(s["@timestamp"])), remember_agent(db, s), address(a["addr"]),
                            a["auid"], a["ses"], None, 1))


CMD_RULES = set(webshell.CMD_RULES)
POSTURE = {"wazuh-sca", "wazuh-vd", "wazuh-rootcheck", "wazuh-it-hygiene", "proje-image"}   # scans, not activity


def code_of(rule):
    return next(iter(sorted(content.rule_ids(rule))), None)


def by_web_user(s):
    return g(s, "user.effective.name") in webshell.WEB_USERS or (
        g(s, "user.effective.id") == "0" and g(s, "user.group.id") in ("33", "48"))   # as rule 119953


def peer(s, own=None):
    """The address on the other side. Suricata writes who sent the packet as the source: in the answer to an attack,
    or a connection to a C2 server, that is our own server. 119977 is a scan by our server, there it is meant."""
    src, dst = g(s, "source.ip"), g(s, "destination.ip")
    mine = {n for n, _ in (own or {}).get(src, ())}
    return dst if dst and g(s, "wazuh.agent.name") in mine and code_of(s["wazuh"]["rule"]) != "119977" else src


def as_alert(s, own=None):
    """A finding in the shape of a 4.x alert, or None if 4.x would not have sent it to the offense engine
    (level 7+, web from 5)."""
    w, rule = s["wazuh"], s["wazuh"]["rule"]
    integration, code, level = g(w, "integration.name"), code_of(rule), LEVELS[rule["level"]]
    web = g(w, "integration.category") == "applications"
    if level < (5 if web else 7) or integration in POSTURE:
        return None
    if integration == "wazuh-fim" and not code and offense.PKG_WRITER.match(g(s, "process.executable", "")):
        return None   # a package upgrade
    if not code and (NOISE.match(rule["title"]) or rule["title"].startswith("Sudo command targeting a persistence path")
                     and not PERSISTS.search(g(s, "process.command_line", ""))):
        return None
    groups = ["web"] if web else ["offense"] if code in ("119901", "119902", "119903") else \
        ["kev"] if code in ("119970", "119971", "119972") else []
    # the audit log names the login user on every command: not a sign against that user
    user = None if integration == "auditd" else g(s, "user.name")
    return {"id": g(w, "event.id"), "agent": w.get("agent", {}), "data": {"srcip": peer(s, own), "dstuser": user},
            "rule": {"id": code or rule["id"], "level": level, "description": rule["title"], "groups": groups,
                     "mitre": {"tactic": g(rule, "mitre.tactic.name", [])}}}


# Docker's own firewall rules and the agent's audit watches are filtered before (rules/core.yml, known-noise). What
# is left without an attack are the iptables-restore calls of docker and k3s, whose content the log does not
# tell: visible, but no score. A deleted rule or a changed audit configuration does score.
# Suricata's "Potential SSH Scan" (and OUTBOUND) is only a number of connections to port 22 in a time: an admin's own ssh
# is one. Not a sign of an attacker either (119914): failed logins say that, from the server's own log.
NOISE = re.compile(r"Firewall rule (added|modified)$|Suricata alert - .*ET SCAN Potential SSH Scan")
# The stock rule "Sudo command targeting a persistence path" asks for a writing tool and such a path anywhere in the
# line: a long `bash -c "cp a b; cat /etc/cron.d/x"` is one. It scores when both are in the same command.
PERSISTS = re.compile(r"(>|\b(tee|cp|mv|install|ln|rsync|touch|truncate|dd|vim?|nano|emacs|sudoedit|sed)\b)[^;|&\n]*"
                      r"(/etc/cron|/var/spool/cron|/etc/init\.d|/etc/rc\.)|\bcrontab (?!-l)")


def collect_findings(db):
    """New findings -> act (web attacks, web server user's commands and files, recon) and the offense score."""
    start = cursor(db, "findings", HOUR, HOUR)
    events, suspects, own = {}, {}, None
    for h in fetch(FINDINGS, [since(start), {"bool": {"should": [
            {"terms": {"wazuh.rule.level": ["low", "medium", "high", "critical"]}},
            {"term": {"wazuh.rule.tags": "wazuh4.r119959"}}]}}],
            ["@timestamp", "event.start", "event.created", "source.ip", "destination.ip", "user", "process.executable", "process.command_line", "file.path",
             "http.response.status_code", "event.original", "wazuh"]):
        s = h["_source"]
        t = ts(s["@timestamp"])
        if not new(db, "seen", (h["_id"], t)):
            continue
        agent, code, level = remember_agent(db, s), code_of(s["wazuh"]["rule"]), LEVELS[s["wazuh"]["rule"]["level"]]
        # @timestamp is the arrival; a file change has the time it happened in event.created
        when, eid, ip = ts(g(s, "event.start") or g(s, "event.created", s["@timestamp"])), g(s, "wazuh.event.id", h["_id"]), g(s, "source.ip")
        if g(s, "destination.ip"):
            own = server_ips() if own is None else own
            ip = peer(s, own)
        exe, line = g(s, "process.executable", ""), g(s, "process.command_line")
        if (g(s, "wazuh.integration.category") == "applications" or g(s, "wazuh.integration.name") == "suricata") and ip and level >= 8 \
                and not NOISE.match(s["wazuh"]["rule"]["title"]):
            row = (eid, "attack", t, agent, ip, None, s["wazuh"]["rule"]["title"], g(s, "http.response.status_code"), 1)
            if not new(db, "act", row):   # our own copy of a request (web-access-timing) has the same event ID and no status
                db.execute("UPDATE act SET what=?, extra=? WHERE id=? AND kind='attack' AND extra IS NULL AND ? IS NOT NULL",
                           (row[6], row[7], eid, row[7]))
        if code in CMD_RULES and by_web_user(s):
            new(db, "act", (eid, "cmd", when, agent, None, None, exe, line or "", 0))
        if code == "119930" and by_web_user(s):
            new(db, "act", (eid, "file", when, agent, None, None, g(s, "file.path", ""), None, 0))
        if code == "119959":
            new(db, "act", (eid, "recon", when, agent, None, g(s, "user.effective.name", "?"), exe, line, 0))
        # one event can give several findings (each 5.0 rule is on its own), 4.x gave one alert: the highest counts
        # (of two equal ones ours, its title says more)
        if a := as_alert(s, own):
            rank = (a["rule"]["level"], bool(code))
            if eid not in events or rank > events[eid][2]:
                events[eid] = (t, a, rank)
                if g(s, "wazuh.integration.name") in ("auditd", "wazuh-fim") and g(s, "user.name") and not ip:
                    raw = audit(g(s, "event.original"))
                    suspects[eid] = (eid, "suspect", float(raw["ts"] or when), agent, None, s["user"]["name"], json.dumps(
                        {"title": s["wazuh"]["rule"]["title"], "level": s["wazuh"]["rule"]["level"], "ses": raw["ses"],
                         "auid": raw["auid"], "exe": exe, "line": line, "path": g(s, "file.path")}), None, 0)
    for row in suspects.values():
        new(db, "act", row)
    score = SimpleNamespace(execute=db.execute, commit=lambda: None)   # run() commits, after the results are written
    for t, a, _ in sorted(events.values(), key=lambda e: e[0]):
        for ev in offense.process(a, score, t):
            o = ev["offense"]
            code = {"medium": "119901", "high": "119902", "critical": "119903"}[o["severity"]]
            top = "; ".join(r.split(": ", 1)[1] for r in o["top_rules"][:3])
            emit(db, code, f"{o['entity_type']}|{o['entity']}|{a['id']}", f"{o['summary']} | {top}",
                 (ev["_agent"] or MANAGER)["name"], at=o["first_seen"], detail=o, score=o["score"],
                 ip=o["entity"] if o["entity_type"] == "srcip" else None,
                 user=o["entity"] if o["entity_type"] == "user" else None)


# --- logins ----------------------------------------------------------------------------------
def rows(db, sql, *args):
    return db.execute("SELECT id, kind, ts, agent, ip, user, what, extra FROM act WHERE " + sql, args).fetchall()


def server_ips():
    """ip -> {(name, name)} of the monitored servers: inventory, and what the manager sees (4.14 agents have no
    inventory in 5.0)."""
    hits = []
    for h in api("POST", "/wazuh-states-inventory-networks/_search", {
            "size": 10000, "_source": ["wazuh.agent.name", "interface.name", "network.ip"]})["hits"]["hits"]:
        s = h["_source"]
        hits += [(g(s, "wazuh.agent.name"), g(s, "interface.name", ""), ip) for ip in aslist(g(s, "network.ip"))]
    for b in aggregate("wazuh-metrics-agents", [since(time.time() - DAY)], {"a": {
            "terms": {"field": "wazuh.agent.name", "size": 1000},
            "aggs": {"ip": {"terms": {"field": "wazuh.agent.host.ip", "size": 20}}}}})["a"]["buckets"]:
        hits += [(b["key"], "", i["key"]) for i in b["ip"]["buckets"]]
    return ueba.server_ips([{"_source": {"agent": {"id": n, "name": n}, "interface": {"name": i}, "network": {"ip": ip}}}
                            for n, i, ip in hits])


def aslist(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def hot_agents():
    """{agent: titles} with a high alert of ours in the last 24 h (stock ones are too noisy to call a host
    compromised). Posture, health and unusual logins do not count."""
    skip = [f"wazuh4.r{c}" for c in (119915, 119916, 119917, 119918, 119920, 119921, 119922, 119923, 119924, 119964,
                                    119970, 119971, 119972, 119991, 119993)]
    a = aggregate(FINDINGS, [since(time.time() - DAY), {"terms": {"wazuh.rule.level": ["high", "critical"]}},
                             {"prefix": {"wazuh.rule.tags": "wazuh4.r"}}],
                  {"a": {"terms": {"field": "wazuh.agent.name", "size": 1000},
                         "aggs": {"r": {"terms": {"field": "wazuh.rule.title", "size": 3}}}}},
                  [{"terms": {"wazuh.rule.tags": skip}}])
    return {b["key"]: "; ".join(r["key"] for r in b["r"]["buckets"]) for b in a["a"]["buckets"]}


def burst(times, n=8, span=120):
    """n of the (sorted) times within span seconds: stock 4.x rule 5763."""
    return any(b - a <= span for a, b in zip(times, times[n - 1:]))


def judge_logins(db):
    logins = rows(db, "done=0 AND kind='login' AND ts<=? ORDER BY ts", time.time() - LAG)
    ips = hot = None
    for eid, _, t, agent, ip, user, *_ in logins:
        out = lambda code, key, reason, **detail: emit(db, code, key, reason, agent, at=t, ip=ip, user=user, detail=detail)
        who = f"{ip}|{agent}|{user}"
        # 119910: 8 failures in 2 min, then in within 5 min
        fails = rows(db, "ip=? AND kind='fail' AND ts BETWEEN ? AND ? ORDER BY ts", ip, t - 420, t)
        if burst([f[2] for f in fails]) and t - fails[-1][2] <= 300:
            out("119910", f"{who}|{fails[-1][0]}", f"{len(fails)} failed logins in the 7 minutes before", failed=len(fails))
        # 119913: a web attack answered with 2xx in the last 10 min
        hit = rows(db, "ip=? AND kind='attack' AND ts BETWEEN ? AND ? AND extra BETWEEN 200 AND 299 ORDER BY ts DESC",
                   ip, t - 600, t)
        if hit:
            out("119913", f"{who}|{hit[0][0]}", f"{hit[0][6]} on {hit[0][3]}", attacks=[h[6] for h in hit[:20]])
        # 119914: any attack in 30 days. Up to two failed logins are typing errors (4.x counted one). No gap before the
        # login: @timestamp is the arrival, and an agent sends 10 s of lines at once (attack and login 38 ms apart)
        past = rows(db, "ip=? AND kind='attack' AND ts BETWEEN ? AND ? ORDER BY ts", ip, t - KEEP, t)
        fails = db.execute("SELECT count(*), min(ts), max(ts), group_concat(DISTINCT agent) FROM act WHERE ip=? AND "
                           "kind='fail' AND ts BETWEEN ? AND ?", (ip, t - KEEP, t)).fetchone()
        if past or fails[0] >= 3:
            what = list(dict.fromkeys(p[6] for p in past))[:5] + ([f"{fails[0]} failed SSH logins"] if fails[0] >= 3 else [])
            targets = sorted({p[3] for p in past} | set((fails[3] or "").split(",") if fails[0] >= 3 else []))
            begin = min([p[2] for p in past[:1]] + ([fails[1]] if fails[0] >= 3 else []))
            out("119914", f"{who}|{iso(t)[:10]}", f"{', '.join(targets)} since {iso(begin)[:16]}: {'; '.join(what)}",
                first_attack=iso(begin), targets=targets, attacks=what)
        # 119922-119924: unlike the user's last 30 days
        args = (user, t - KEEP, t)
        one = lambda col: {r[0] for r in db.execute(
            f"SELECT DISTINCT {col} FROM act WHERE user=? AND kind='login' AND ts>? AND ts<?", args)}
        n = db.execute("SELECT count(*) FROM act WHERE user=? AND kind='login' AND ts>? AND ts<?", args).fetchone()[0]
        if n >= ueba.MIN_LOGINS:
            known, why, hour = one("ip"), [], int(iso(t)[11:13])
            if ip not in known:
                why.append("new_ip")
            if agent not in one("agent"):
                why.append("new_host")
            if n >= ueba.MIN_LOGINS_HOUR and not one("CAST(strftime('%H', ts, 'unixepoch') AS INT)") & {
                    (hour + d) % 24 for d in (-1, 0, 1)}:
                why.append("odd_hour")
            if why:
                out("119922" if "new_ip" not in why else "119923" if len(why) == 1 else "119924", eid,
                    f"{', '.join(why)}; known: {', '.join(sorted(known))[:300]}", reasons=why, hour_utc=hour, history_logins=n)
        # 119918, 119919: from one of our own servers
        if ips is None:
            ips = server_ips()
        if ips.get(ip, set()) - {(agent, agent)}:
            hot = hot_agents() if hot is None else hot
            lat = ueba.lateral((user, agent, agent, ip, None), ips, hot)["lateral"]
            pivot = lat["pivot"] == "yes"
            out("119919" if pivot else "119918", f"{who}|{iso(t)[:13]}", f"{lat['source_agent']} -> {agent}" + (
                f"; {lat['source_agent']} raised in the last 24 h: {lat['source_alerts']}" if pivot else ""), **lat)
        db.execute("UPDATE act SET done=1 WHERE id=? AND kind='login'", (eid,))


# --- commands --------------------------------------------------------------------------------
def judge_commands(db):
    # 119960: 4 recon commands with 2+ programs in 60 s by one user; then the count starts again
    for eid, _, t, agent, _, user, *_ in rows(db, "done=0 AND kind='recon' ORDER BY ts"):
        near = rows(db, "done<2 AND kind='recon' AND user=? AND agent=? AND ts BETWEEN ? AND ? ORDER BY ts", user, agent, t - 60, t)
        db.execute("UPDATE act SET done=1 WHERE id=? AND kind='recon' AND done=0", (eid,))
        if len(near) >= 4 and len({r[6] for r in near}) >= 2:
            lines = list(dict.fromkeys(r[7] or r[6] for r in near))
            emit(db, "119960", eid, f"{len(near)} recon commands in 60 s by {user} on {agent}: {', '.join(lines)[:400]}",
                 agent, at=near[0][2], user=user, detail={"commands": lines})
            db.executemany("UPDATE act SET done=2 WHERE id=? AND kind='recon'", [(r[0],) for r in near])
    # 119966, 119968: the web request behind a command or file of the web server user
    todo = rows(db, "done=0 AND kind IN ('cmd', 'file') AND ts<=? ORDER BY ts", time.time() - LAG)
    if not todo:
        return
    day = lambda t: datetime.fromtimestamp(t, timezone.utc)
    reqs = {}
    # ponytail: one query over the whole span; many requests between two far apart commands are read in vain
    for h in fetch(EVENTS, [{"term": {"wazuh.integration.name": "apache-http"}}, {"exists": {"field": "source.ip"}},
                            {"terms": {"wazuh.agent.name": sorted({r[3] for r in todo})}},
                            {"range": {"event.start": {"gte": iso(todo[0][2] - webshell.WINDOW),
                                                       "lte": iso(todo[-1][2] + webshell.WINDOW)}}}],
                   ["event.start", "source.ip", "url.original", "wazuh.agent.name"]):
        s = h["_source"]
        reqs.setdefault(s["wazuh"]["agent"]["name"], []).append(
            (day(ts(s["event"]["start"])), s["source"]["ip"], g(s, "url.original", ""), h["_id"]))
    for kind in ("cmd", "file"):
        mine = [(day(r[2]), r[6], r[3], r[3], r[7] if kind == "cmd" else None) for r in todo if r[1] == kind]
        for ev in webshell.pair(mine, reqs):
            w, ip = ev["webshell"], ev["srcip"]
            what = {"process": {"command_line": w.get("cmdlines") or w["commands"]}} if kind == "cmd" else {
                "file": {"path": w["files"]}}
            code = "119966" if kind == "cmd" else "119968"
            emit(db, code, f"{w['agent']}|{w['request_time']}|{ip}|{w['url']}",
                 f"{ip} {w['url']} -> {w.get('cmdlines') or w.get('commands') or w.get('files')}", w["agent"],
                 at=datetime.fromisoformat(w["request_time"]).timestamp(), ip=ip, detail=w,
                 fields=what | {"url": {"original": w["url"]}})
    db.executemany("UPDATE act SET done=1 WHERE id=? AND kind=?", [(r[0], r[1]) for r in todo])


def judge_suspects(db):
    """The address behind an alert on a command or file: neither record has one, the login has it. 119978: a command
    carries the number of its login session (sudo keeps it), that is certain. 119979: a file change has only the login
    user, so all addresses that user came from in the day before are candidates, the last one first."""
    for eid, _, t, agent, _, user, what, _ in rows(db, "done=0 AND kind='suspect' AND ts<=? ORDER BY ts", time.time() - LAG):
        db.execute("UPDATE act SET done=1 WHERE id=? AND kind='suspect'", (eid,))
        w = json.loads(what)
        if w["ses"] == NO_SESSION:
            continue
        fields = {k: v for k, v in (("process", {a: b for a, b in (("executable", w["exe"]), ("command_line", w["line"])) if b}),
                                    ("file", {"path": w["path"]} if w["path"] else None)) if v}
        out = lambda code, ip, how, **more: emit(db, code, eid, f"{w['title']} ({how})", agent, at=t, ip=ip, user=user, fields=fields,
                                                 detail={"alert": w["title"], "level": w["level"], "event": eid} | more)
        session = w["ses"] and rows(db, "kind='session' AND agent=? AND what=? AND user=? AND ts<=? ORDER BY ts DESC LIMIT 1",
                                    agent, w["ses"], w["auid"], t + 1)
        if session:
            if ip := session[0][4]:     # else cron or the console: nobody came from anywhere
                out("119978", ip, f"session {w['ses']}, login {iso(session[0][2])[:16]} UTC", session=w["ses"])
            continue
        # by the time the login happened (extra), not its arrival: one made after the file change is no candidate
        came = list(dict.fromkeys(r[4] for r in rows(db, "kind='login' AND agent=? AND user=? AND coalesce(extra, ts) BETWEEN ? AND ? "
                                                         "ORDER BY coalesce(extra, ts) DESC", agent, user, t - DAY, t)))
        if came:
            also = f", also from {', '.join(came[1:6])}" if came[1:] else ""
            out("119979", came[0], f"last login of {user} in the day before{also}", candidates=came)


# --- network ---------------------------------------------------------------------------------
SCAN_PORTS = 20     # different TCP ports of one server, tried by one address in 10 min
SHELL_PORTS = [1337, 3333, 4444, 5555, 6666, 6667, 9001, 14444, 31337]   # defaults of msfvenom, nc examples, miners, IRC, Tor


def blocklisted():
    """{address or prefix that ends in ".": list}, what the decoders look up too."""
    return {k: v for f in content.load() for kv in f["kvdbs"] if content.title(kv).startswith("blocklist-ip-")
            for k, v in kv["content"].items()}


def on_list(ip, listed):
    """The list an address is on. IPv4 only, as the decoders."""
    p = ip.split(".")
    return next((listed[k] for k in (ip, *(".".join(p[:n]) + "." for n in (3, 2, 1))) if k in listed), None)


def pairs(filters, fields, aggs=None):
    """Suricata's TCP flows added up by fields: [(values, bucket)]. Only flows it saw from the start: of one picked up in the
    middle (its restart) it takes the first packet for the client's, and our server would "scan" its clients."""
    return grouped(EVENTS, [{"term": {"wazuh.integration.name": "suricata"}}, {"term": {"event.code": "flow"}},
                            {"term": {"network.transport": "tcp"}},
                            {"terms": {"event.action": ["connection-attempted", "connection-closed"]}}, *filters], fields, aggs)


def network(db):
    """ponytail: TCP only, a UDP scan is left to Suricata's own signatures; one host scanned on 20 ports, not 20 hosts on one."""
    start, now = cursor(db, "network", 5 * MINUTE, HOUR), time.time()
    who = ["wazuh.agent.name", "source.ip", "destination.ip"]
    own = server_ips()
    mine = lambda agent, ip: agent in {n for n, _ in own.get(ip, ())}
    out = lambda code, key, reason, agent, src, dst, port=None, **detail: emit(
        db, code, key, reason, agent, ip=src, detail=detail, fields={
            "destination": {"ip": dst} | ({"port": port} if port else {}), "related": {"ip": [src, dst], "user": []}})
    listed = None
    for (agent, src, dst, port), b in pairs([since(start)], who + ["destination.port"]):
        if not mine(agent, src) or mine(agent, dst):
            continue
        listed = blocklisted() if listed is None else listed
        text, day = f"{agent} ({src}) -> {dst} port {port}", int(now // DAY)
        if name := on_list(dst, listed):
            out("119974", f"{agent}|{dst}|{day}", f"{text}, on {name}", agent, src, dst, port, flows=b["doc_count"])
        elif port in SHELL_PORTS:
            out("119975", f"{agent}|{dst}|{port}|{day}", text, agent, src, dst, port, flows=b["doc_count"])
    for (agent, src, dst), b in pairs([since(now - 10 * MINUTE)], who, {"n": {"cardinality": {"field": "destination.port"}}}):
        if b["n"]["value"] >= SCAN_PORTS and src != dst:
            out("119977" if mine(agent, src) else "119976", f"{agent}|{src}|{dst}|{int(now // HOUR)}",
                f"{src} tried {b['n']['value']} ports of {dst} in 10 minutes", agent, src, dst, ports=b["n"]["value"])


# --- volume ----------------------------------------------------------------------------------
SLOT = 600
MIN_SLOTS = 2 * DAY // SLOT      # history an agent needs before it is judged
METRICS = {   # name: (index, filters, cardinality field or None for a count, below this nothing is unusual)
    "commands": (EVENTS, [{"term": {"event.code": "SYSCALL"}}, {"term": {"rule.name": "audit-wazuh-c"}}], None, 300),
    "different programs": (EVENTS, [{"term": {"event.code": "SYSCALL"}}, {"term": {"rule.name": "audit-wazuh-c"}}],
                           "process.executable", 40),
    "failed logins": (EVENTS, [{"term": {"event.dataset": "system-auth"}},
                               {"term": {"event.action": "authentication-failure"}}], None, 10),
    "web requests": (EVENTS, [{"term": {"wazuh.integration.name": "apache-http"}}], None, 200),
    "alerts": (FINDINGS, [{"terms": {"wazuh.rule.level": ["medium", "high", "critical"]}}], None, 30),
}


def unusual_volume(n, history, floor):
    """0, 1 (1.5 times) or 2 (3 times what only 1 of 200 slots exceeds)."""
    if len(history) < MIN_SLOTS:
        return 0
    usual = max(sorted(history)[int(len(history) * 0.995)], floor)
    return 2 if n >= 3 * usual else 1 if n >= 1.5 * usual else 0


def volume(db):
    """ponytail: no time of day or weekday; per-hour baselines if a host has a quiet night worth watching."""
    end = int((time.time() - LAG) // SLOT)       # first slot that is not complete
    begin = max(int(get(db, "volume:next", 0)), end - FIRST // SLOT)
    if begin >= end:
        return
    span = {"range": {"@timestamp": {"gte": iso(begin * SLOT), "lt": iso(end * SLOT)}}}
    for metric, (index, filters, field, _) in METRICS.items():
        a = aggregate(index, [span, *filters], {"a": {"terms": {"field": "wazuh.agent.name", "size": 1000}, "aggs": {
            "t": {"date_histogram": {"field": "@timestamp", "fixed_interval": f"{SLOT}s", "min_doc_count": 1},
                  "aggs": {"n": {"cardinality": {"field": field}}} if field else {}}}}},
            [{"terms": {"wazuh.integration.name": ["proje-worker", "proje-image"]}}])   # the nightly image scan is no burst of alerts
        for b in a.get("a", {}).get("buckets", []):
            for t in b["t"]["buckets"]:
                new(db, "volume", (metric, b["key"], int(t["key"] // 1000 // SLOT), t["n"]["value"] if field else t["doc_count"]))
    for metric, agent, slot, n in db.execute("SELECT * FROM volume WHERE slot>=? ORDER BY slot", (begin,)).fetchall():
        oldest = db.execute("SELECT min(slot) FROM volume WHERE agent=?", (agent,)).fetchone()[0]
        oldest = max(oldest, slot - 14 * DAY // SLOT)
        past = [r[0] for r in db.execute("SELECT n FROM volume WHERE metric=? AND agent=? AND slot>=? AND slot<?",
                                         (metric, agent, oldest, slot))]
        past += [0] * (slot - oldest - len(past))      # only slots with events are stored
        if grade := unusual_volume(n, past, METRICS[metric][3]):
            emit(db, "119921" if grade == 2 else "119920", f"{agent}|{metric}|{slot * SLOT // HOUR}",
                 f"{n} {metric} in 10 min on {agent}, usually up to {sorted(past)[int(len(past) * 0.995)]}", agent,
                 at=slot * SLOT, detail={"metric": metric, "value": n, "history_slots": len(past)})
    put(db, "volume:next", end)


# --- CISA KEV --------------------------------------------------------------------------------
def kev_check(db):
    """Every known exploited CVE per agent, repeated once a week while it is not fixed (4.x: every day)."""
    kev.CACHE, kev.SYSTEM_CA = str(DATA / "kev.json"), os.environ.get("SSL_CERT_FILE")
    # CISA's own copy on GitHub: cisa.gov answers 403 to some networks (measured 2026-12-30)
    kev.KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
    catalog = kev.kev_catalog()
    hits = grouped("wazuh-states-vulnerabilities", [{"terms": {"vulnerability.id": sorted(catalog)}}],
                   ["wazuh.agent.name", "vulnerability.id"], {
        "pkg": {"terms": {"field": "package.name", "size": 50}},
        "sev": {"terms": {"field": "vulnerability.severity", "size": 1}},
        "facing": {"filter": {"term": {"wazuh.agent.groups": kev.EXPOSED_GROUP}}}})
    buckets = [b | {"key": [agent, agent, cve]} for (agent, cve), b in hits]
    exposed = {b["key"][0] for b in buckets if b["facing"]["doc_count"]} | {
        n for n, d in db.execute("SELECT name, doc FROM agents") if kev.EXPOSED_GROUP in g(json.loads(d), "agent.groups", [])}
    for ev in kev.events(catalog, buckets, exposed):
        k, agent = ev["kev"], ev["_agent"]["name"]
        code = "119972" if k["internet_facing"] == "yes" else "119971" if k["ransomware"] == "Known" else "119970"
        emit(db, code, f"{agent}|{k['cve']}|{int(time.time() // (7 * DAY))}",
             f"{k['cve']} {k['name']} affects {k['packages']}", agent, detail=k,
             fields={"vulnerability": {"id": k["cve"], "severity": k["severity"]}, "package": {"name": k["packages"]}})
    print(f"kev: {len(catalog)} CVEs in the catalog, {len(buckets)} agent/CVE hits", flush=True)


# --- health ----------------------------------------------------------------------------------
def fail(db, check, detail, key, agent=MANAGER["name"]):
    emit(db, "119916", f"{check}|{key}", f"{check}: {detail}", agent, detail={"check": check})


def health(db):
    """One alert per outage: the key is when the last sign of life came."""
    now = time.time()
    by_agent = lambda aggs=None: {"a": {"terms": {"field": "wazuh.agent.name", "size": 1000}} | ({"aggs": aggs} if aggs else {})}
    last_event = {"last": {"max": {"field": "@timestamp"}}}
    a = aggregate(EVENTS, [since(now - DAY)], by_agent(last_event | {
        n: {"filter": {"term": {"wazuh.integration.name": n}}, "aggs": last_event} for n in ("auditd", "suricata", "proje-image", "proje-network")}),
        [{"term": {"wazuh.integration.name": "proje-worker"}}])
    # agent -> source ("" = any) -> last event. Remembered: what is silent for longer than the day read here is not in it
    seen = json.loads(get(db, "health:seen", "{}"))
    for b in a.get("a", {}).get("buckets", []):
        for name in ("", "auditd", "suricata", "proje-image", "proje-network"):
            if last := (b[name] if name else b)["last"]["value"]:
                seen.setdefault(b["key"], {})[name] = last / 1000
        if "suricata" in seen.get(b["key"], {}):   # never renewed: counted from the first look
            seen[b["key"]].setdefault("proje-network", now)
    seen = {agent: last for agent, last in seen.items() if last[""] > now - KEEP}
    put(db, "health:seen", json.dumps(seen))
    alive = {agent for agent, last in seen.items() if last[""] >= now - HOUR}
    for agent, last in seen.items():
        if agent not in alive:
            # ponytail: an agent removed on purpose gives one of these
            emit(db, "119964", f"{agent}|{int(last[''])}", f"no events from {agent} since {iso(last[''])[:16]} (agent stopped, "
                 "killed or cut off?)", agent, at=last[""])
            continue
        # ponytail: a source removed on purpose gives one a month (`sent` is kept for KEEP)
        for name, key, why in (("auditd", "", "auditd stopped, suspended on a full disk, or rules removed?"),
                               ("suricata", "suricata|", "container stopped, or the wrong interface?")):
            quiet = last.get(name)
            if quiet and quiet < now - HOUR:
                emit(db, "119917", f"{key}{agent}|{int(quiet)}", f"no {name} events from {agent} since {iso(quiet)[:16]}, "
                     f"other logs still arrive ({why})", agent, at=quiet)
    names = lambda index, *filters: {b["key"] for b in aggregate(index, list(filters), by_agent()).get("a", {}).get("buckets", [])}
    # trivy-scan runs once a day and writes a line even when it finds nothing
    docker = names("wazuh-states-inventory-processes", {"term": {"process.name": "dockerd"}})
    for agent in sorted(alive):
        scan = seen[agent].get("proje-image")
        if scan and scan < now - 30 * HOUR:
            fail(db, "trivy", f"no image scan on {agent} since {iso(scan)[:16]} (cron, trivy-scan or its log gone?)", f"{agent}|{int(scan)}", agent)
        elif not scan and agent in docker:
            fail(db, "trivy", f"{agent} runs Docker, but its images were never scanned (agent-setup/trivy-scan not installed?)", f"{agent}|never", agent)
        # update-rules.sh writes a line only when new rules were downloaded and loaded
        rules = seen[agent].get("proje-network")
        if rules and rules < now - 3 * DAY and seen[agent].get("suricata", 0) >= now - HOUR:
            fail(db, "suricata_rules", f"not renewed on {agent} since {iso(rules)[:16]}, new attacks have no signature there (on it: "
                 "journalctl -t suricata-rules; nothing there: cron or /opt/suricata/update-rules.sh gone?)", f"{agent}|{int(rules)}", agent)
    # ponytail: an agent that really has no CVE is reported too; a distribution always has some that are not fixed
    blind = alive - names("wazuh-states-vulnerabilities")
    for agent in sorted(blind & set(json.loads(get(db, "health:blind", "[]")))):   # twice in a row: a new agent is scanned within minutes
        fail(db, "vulnerabilities", f"no CVE of {agent} in the indexer: not scanned, or no package inventory; 119970-119972 are blind "
             "there", f"{agent}|{int(now // DAY)}", agent)
    put(db, "health:blind", json.dumps(sorted(blind)))
    ok = db.execute("PRAGMA quick_check").fetchone()[0]
    if ok != "ok":
        fail(db, "worker_db", ok, int(now // DAY))
    # both downloaders replace their copy only with a usable list
    age = lambda f: f.stat().st_mtime if f.exists() else None
    for name in feeds.FEEDS:
        got = age(content.HERE / "lists/cache" / name)
        if got is None and get(db, "ran:blocklist"):
            fail(db, "blocklist", f"feed {name} was never downloaded", f"{name}|{int(now // DAY)}")
        elif got is not None and got < now - 3 * DAY:
            fail(db, "blocklist", f"feed {name} not downloaded since {iso(got)[:16]}", f"{name}|{int(now // DAY)}")
    got = age(DATA / "kev.json")   # without any copy the job itself fails, and is reported
    if got is not None and got < now - 3 * DAY:
        fail(db, "kev", f"list not downloaded since {iso(got)[:16]}: a CVE added to it since then gives no 119970-119972", int(now // DAY))
    free = min(int(n["disk.avail"]) for n in api("GET", "/_cat/allocation?format=json&bytes=mb") if n.get("disk.avail"))
    if free < 6000:
        fail(db, "disk", f"{free} MB free; below 3000 disk-guard.sh stops the stack", int(now // DAY))
    done = [int(s["end_epoch"]) for s in api("GET", "/_cat/snapshots/backup?format=json") if s["status"] == "SUCCESS"]
    if max(done, default=0) < now - 30 * HOUR:
        fail(db, "backup", "no successful indexer snapshot (backup.py) in the last 30 hours", int(now // DAY))


def canary(db):
    """Worker document -> rule -> finding, the way of every result here."""
    now, last = time.time(), get(db, "canary")
    if last:
        doc_id, sent = json.loads(last)
        if now - sent > 5 * MINUTE and not api("POST", f"/{FINDINGS}/_count", {
                "query": {"term": {"wazuh.event.id": doc_id}}})["count"]:
            fail(db, "canary", f"canary of {iso(sent)[:16]} gave no finding (detector or indexer broken)", doc_id)
    doc_id, _ = document(db, "119915", int(now), "", MANAGER["name"])
    emit(db, "119915", int(now), "canary", MANAGER["name"])
    put(db, "canary", json.dumps([doc_id, now]))


def blocklist(db):
    with content.lock():
        content.blocklist_refresh()


def over_limit(indices, limit):
    """[(created, size, name, is write index)] -> the oldest closed ones to delete to get below the limit."""
    total, gone = sum(i[1] for i in indices), []
    for _, size, name, writing in sorted(indices):
        if total > limit and not writing:
            gone.append(name)
            total -= size
    return gone


def retention(db):
    """ISM (indexer-setup/stream-events-policy.json) deletes events by age. This is the limit by size, for a day
    that brings far more of them: a full disk stops the whole SIEM. Findings are never touched."""
    writing = {s["indices"][-1]["index_name"] for s in api("GET", "/_data_stream/wazuh-events-v5-*")["data_streams"]}
    found = api("GET", "/_cat/indices/.ds-wazuh-events-v5-*?format=json&bytes=b&expand_wildcards=all&h=index,store.size,creation.date")
    for name in over_limit([(int(i["creation.date"]), int(i["store.size"] or 0), i["index"], i["index"] in writing)
                            for i in found], EVENTS_MAX):
        api("DELETE", f"/{name}")
        print(f"retention: {name} deleted, events were above {EVENTS_MAX / 2**30:.0f} GB", flush=True)


def cleanup(db):
    now = time.time()
    # ponytail: every failed login is a row for 30 days, 100 a minute are about 1 GB; add them up per day if that happens
    for table, col, age in (("act", "ts", KEEP), ("seen", "ts", 2 * DAY), ("sent", "ts", KEEP), ("fired", "ts", DAY),
                            ("volume", "slot * 600", 15 * DAY)):
        db.execute(f"DELETE FROM {table} WHERE {col} < ?", (now - age,))


JOBS = {   # in this order
    "logins": (MINUTE, collect_logins), "sessions": (MINUTE, collect_sessions), "findings": (MINUTE, collect_findings),
    "judge-logins": (MINUTE, judge_logins), "judge-commands": (MINUTE, judge_commands),
    "judge-suspects": (MINUTE, judge_suspects),
    "network": (2 * MINUTE, network), "volume": (5 * MINUTE, volume), "health": (10 * MINUTE, health), "canary": (HOUR, canary),
    "kev": (6 * HOUR, kev_check), "blocklist": (6 * HOUR, blocklist), "cleanup": (DAY, cleanup),
    "retention": (HOUR, retention),
}


def run(db, name):
    """One job = one transaction: if it fails, it starts again from the same state."""
    every, job = JOBS[name]
    try:
        job(db)
        put(db, f"ran:{name}", time.time())
        put(db, f"failed:{name}", 0)
        db.commit()
        return True
    except (Exception, SystemExit) as e:   # content.py leaves with SystemExit on an API error
        db.rollback()
        traceback.print_exc()
        n = get(db, f"failed:{name}", 0) + 1
        put(db, f"failed:{name}", n)
        put(db, f"ran:{name}", time.time() - every + min(every, 10 * MINUTE))
        db.commit()
        if n >= 3:   # not the first: the indexer restarts now and then
            try:
                fail(db, "worker_job", f"{name} failed {n} times: {e!r}"[:400], f"{name}|{int(time.time() // (6 * HOUR))}")
                db.commit()
            except (Exception, SystemExit) as again:
                db.rollback()
                print(f"cannot report it: {again}", flush=True)
        return False


def main():
    db = db_open(DATA / "worker.db")
    while True:
        begin = time.time()
        signal.alarm(15 * MINUTE)   # a hung cycle kills the process, docker starts it again
        ok = [run(db, name) for name, (every, _) in JOBS.items() if begin - get(db, f"ran:{name}", 0) >= every - 5]
        if all(ok):
            (DATA / "alive").touch()   # compose healthcheck
        time.sleep(max(1, MINUTE - (time.time() - begin)))


# --- selftest --------------------------------------------------------------------------------
def selftest():
    import tempfile
    global fetch, write, server_ips, hot_agents
    d = Path(tempfile.mkdtemp())
    db, out, source = db_open(d / "worker.db"), [], {EVENTS: [], FINDINGS: []}
    write = lambda doc_id, doc: out.append(doc)
    fetch = lambda index, filters, fields: iter(source[index])
    server_ips, hot_agents = lambda: {"10.0.0.6": {("db01", "db01")}}, lambda: {}
    now = time.time()
    old = now - LAG - 100     # judged at once
    n = iter(range(10**6))

    def took():
        codes = [o["event"]["code"] for o in out]
        out.clear()
        return codes

    def login(t, ip, user="murat", agent="web01", action="logged-in", message="Accepted publickey for x", start=None):
        return {"_id": f"l{next(n)}", "_source": {"@timestamp": iso(t), "event": {"action": action} | ({"start": iso(start)} if start else {}), "message": message,
                "source": {"ip": ip}, "user": {"name": user}, "wazuh": {"agent": {"id": "1", "name": agent}}}}

    def finding(t, code, level, category="system-activity", integration="auditd", tactics=(), eid=None, **more):
        return {"_id": f"f{next(n)}", "_source": {"@timestamp": iso(t), "event": {"start": iso(t)}, **more, "wazuh": {
            "agent": {"id": "1", "name": "web01"}, "event": {"id": eid or f"e{next(n)}"},
            "integration": {"name": integration, "category": category},
            "rule": {"id": f"u{code}", "title": f"title {code}", "level": level, "tags": [f"wazuh4.r{code}"] if code else [],
                     "mitre": {"tactic": {"name": list(tactics)}}}}}}

    def go(*jobs):
        for j in jobs:
            assert run(db, j), j
        return took()
    logins = lambda *docs: (source.update({EVENTS: list(docs)}), go("logins", "judge-logins"))[1]
    put(db, "cursor:logins", now - HOUR)     # not the first run

    # the first five logins of a user are the baseline; the same address again is silent
    assert logins(*(login(old - 9000 + i, "10.0.0.5") for i in range(6))) == []
    # a new address alerts once, not per login, and a second read of the same events repeats nothing
    burst_ = [login(old - 8000, "203.0.113.9"), login(old - 7999, "203.0.113.9")]
    assert logins(*burst_) == ["119923"] and logins(*burst_) == []
    assert logins(login(old - 7000, "203.0.113.10", agent="db02")) == ["119924"]
    # from another server of ours; the pivot when that one is hot
    assert logins(login(old - 6000, "10.0.0.6", "backup")) == ["119918"]
    hot_agents = lambda: {"db01": "Webshell"}
    assert logins(login(old - 1000, "10.0.0.6", "backup")) == ["119919"]
    # brute force, then in; the same address 6 min later is only a known attacker (once a day)
    bad = [login(old - 900 + i, "198.51.100.7", "root", action="authentication-failure", message="Failed password for root")
           for i in range(8)]
    assert logins(*bad, login(old - 880, "198.51.100.7", "root")) == ["119910", "119914"]
    assert logins(login(old - 500, "198.51.100.7", "root")) == []
    # attack and login in one batch of the agent
    assert logins(*(login(old - 450, "198.51.100.9", "y", action="authentication-failure", message="Failed password for y")
                    for _ in range(3)), login(old - 449.96, "198.51.100.9", "y")) == ["119914"]
    # two typing errors are no attack
    assert logins(*(login(old - 400 + i, "198.51.100.8", "x", action="authentication-failure", message="Failed password for x")
                    for i in range(2)), login(old - 390, "198.51.100.8", "x")) == []
    assert not burst([0, 20, 40, 60, 80, 100, 110, 121]) and burst([0, 20, 40, 60, 80, 100, 110, 120])

    # web attack answered 200, then a login from there
    web = lambda t, code, level="high", ip="198.51.100.30", tactics=(), status=200: finding(
        t, code, level, "applications", "apache-http", tactics, source={"ip": ip}, http={"response": {"status_code": status}})
    findings = lambda *docs, jobs=("findings", "judge-commands"): (source.update({FINDINGS: list(docs)}), go(*jobs))[1]
    one = web(old - 300, "119986", tactics=["Discovery"])
    assert findings(one) == []
    assert logins(login(old - 200, "198.51.100.30", "x")) == ["119913", "119914"]
    # a request from a blocklisted address is decoded twice under one event ID, and our copy (119912) has no status: the
    # answer of the other one counts in any order, in one batch or two. Without an attack answered 2xx there is no 119913
    def twins(ip, *more):
        listed = web(old - 300, "119912", ip=ip, status=None)
        for f in more:
            f["_source"]["wazuh"]["event"]["id"] = listed["_source"]["wazuh"]["event"]["id"]
        return [listed, *more]
    for i, (status, want) in enumerate(((200, ["119913", "119914"]), (404, ["119914"]), (None, ["119914"]))):
        for j, order in enumerate((lambda d: [d], lambda d: [d[::-1]], lambda d: [[x] for x in d], lambda d: [[x] for x in d[::-1]])):
            ip = f"198.51.100.{100 + 10 * i + j}"
            for batch in order(twins(ip, web(old - 300, "119925", "medium", ip, status=status))):
                findings(*batch)
            assert logins(login(old - 200, ip, "x")) == want, (status, j)
    # Suricata's SSH scan signatures count connections, a user's own too: no attacker, no score. Another signature is
    def ids_alert(ip, name):
        f = web(old - 300, None, "medium", ip, status=None)
        f["_source"]["wazuh"]["agent"] = {"id": "3", "name": "ids01"}     # keeps web01's score as the next asserts expect
        f["_source"]["wazuh"]["integration"] = {"name": "suricata", "category": "security"}
        f["_source"]["wazuh"]["rule"]["title"] = f"Suricata alert - Attempted information leak or exfiltration detected - {name}"
        return f
    scans = [ids_alert("198.51.100.40", "ET SCAN Potential SSH Scan" + x) for x in ("", " OUTBOUND")]
    assert findings(*scans, ids_alert("198.51.100.41", "ET SCAN Nmap Scripting Engine")) == []
    assert logins(login(old - 200, "198.51.100.40", "x"), login(old - 200, "198.51.100.41", "x")) == ["119914"]
    assert as_alert(scans[0]["_source"]) is None
    # a second kind of attack from that address opens an offense, once; the event's lower findings do not count
    two = web(old - 299, "119981", tactics=["Execution"])
    low = finding(old - 299, None, "medium", "applications", "apache-http", eid=two["_source"]["wazuh"]["event"]["id"],
                  source={"ip": "198.51.100.30"})
    assert findings(one, low, two) == []     # 12 + 12 + 10 = 34
    source[FINDINGS] = [web(old - 298, "119982", tactics=["Impact"])]
    run(db, "findings")
    assert out[0]["event"]["risk_score"] >= offense.THRESHOLD and took() == ["119901"]
    assert db.execute("SELECT count(*) FROM ev WHERE entity='198.51.100.30'").fetchone()[0] == 3
    # what 4.x never sent to the offense engine
    assert as_alert(finding(now, None, "low")["_source"]) is None
    assert as_alert(finding(now, None, "high", integration="wazuh-sca")["_source"]) is None
    assert as_alert(finding(now, "119993", "high", "security", "proje-image")["_source"]) is None
    fim = lambda exe: finding(now, None, "medium", integration="wazuh-fim", process={"executable": exe})["_source"]
    assert as_alert(fim("/usr/bin/dpkg")) is None and as_alert(fim("/usr/bin/cp"))
    assert as_alert(finding(now, "119901", "high")["_source"])["rule"]["groups"] == ["offense"]
    stock = lambda title: finding(now, None, "high")["_source"] | {"wazuh": finding(now, None, "high")["_source"]["wazuh"] | {
        "rule": {"id": "u", "title": title, "level": "high"}}}
    assert as_alert(stock("Firewall rule added")) is None and as_alert(stock("Firewall rule deleted"))
    assert as_alert(stock("Audit configuration changed"))
    cron = lambda line: as_alert(stock("Sudo command targeting a persistence path - x") | {"process": {"command_line": line}})
    assert not cron("bash -c cp a b; sudo cat /etc/cron.d/x 2>/dev/null") and not cron("bash -c crontab -l > /tmp/x")
    assert cron("tee /etc/cron.d/x") and cron("bash -c id; echo x >> /etc/crontab") and cron("bash -c echo x | crontab -")
    cmd = finding(now, "119953", "high", user={"name": "murat"})["_source"]
    assert as_alert(cmd)["data"]["dstuser"] is None      # auditd: the login user of the session

    # a crash after writing, before the commit: written again under the same ID, state from before
    source[FINDINGS] = [web(now - 50 + i, c, ip="192.0.2.1", tactics=[c]) for i, c in enumerate(("119980", "119983", "119984"))]
    before = db.execute("SELECT count(*) FROM seen").fetchone()[0]
    collect_findings(db)
    ids = [o["wazuh"]["event"]["id"] for o in out]
    db.rollback()
    out.clear()
    assert ids and db.execute("SELECT count(*) FROM seen").fetchone()[0] == before
    collect_findings(db)
    db.commit()
    assert [o["wazuh"]["event"]["id"] for o in out] == ids and took()
    db.close()
    db = db_open(d / "worker.db")     # restart: nothing again
    assert go("findings", "judge-commands", "judge-logins") == []

    # recon: 4 commands with 2 programs in 60 s, then the count starts again
    recon = lambda t, exe: finding(t, "119959", "informational", process={"executable": exe}, user={"effective": {"name": "x"}})
    assert findings(*(recon(old + i, "/usr/bin/id") for i in range(5))) == []
    assert findings(*(recon(old + 100 + i, e) for i, e in enumerate(["/usr/bin/id", "/usr/bin/w", "/usr/bin/id", "/usr/bin/id",
                                                                     "/usr/bin/w"]))) == ["119960"]
    # webshell: command and upload of the web server user get the request's address; root's command does not
    www = {"effective": {"name": "www-data"}}
    source[EVENTS] = [{"_id": "r1", "_source": {"event": {"start": iso(old)}, "source": {"ip": "192.0.2.50"},
                       "url": {"original": "/up/s.php?c=id"}, "wazuh": {"agent": {"name": "web01"}}}}]
    run(db, "findings")
    took()
    got = findings(finding(old + 1, "119953", "high", process={"executable": "/usr/bin/id", "command_line": "id"}, user=www),
                   finding(old + 1, "119956", "high", process={"executable": "/usr/bin/bash", "command_line": "bash"},
                           user={"effective": {"name": "root", "id": "0"}, "group": {"id": "0"}}),
                   finding(old + 1, "119930", "high", integration="wazuh-fim", file={"path": "/var/www/s.php"}, user=www),
                   jobs=["findings"])
    assert run(db, "judge-commands")
    docs = {o["event"]["code"]: o for o in out}
    assert docs["119966"]["process"]["command_line"] == "id" and docs["119966"]["source"]["ip"] == "192.0.2.50", docs
    assert docs["119968"]["file"]["path"] == "/var/www/s.php" and took() and go("judge-commands") == []

    # who was behind a command: its session, also when the same user is logged in from two places; sudo's own PAM session
    # changes nothing, cron and a daemon have no address, and after a reboot the newest session with the number counts
    def session(t, ses, addr, exe="/usr/sbin/sshd", res="success", auid=1000):
        return {"_id": f"s{next(n)}", "_source": {"@timestamp": iso(t), "wazuh": {"agent": {"id": "1", "name": "web01"}}, "event": {
            "original": f"type=USER_START msg=audit({t:.3f}:7): pid=9 uid=0 auid={auid} ses={ses} subj=unconfined msg='op=PAM:session_open "
                        f"grantors=pam_unix acct=\"murat\" exe=\"{exe}\" hostname={addr} addr={addr} terminal=ssh res={res}'"}}}

    def did(t, ses, auid=1000, user="murat", code="119950", level="medium"):
        f = finding(t, code, level, process={"executable": "/usr/bin/base64", "command_line": "base64 -d x"}, user={"name": user})
        f["_source"]["event"]["original"] = f"type=SYSCALL msg=audit({t:.3f}:8): pid=9 auid={auid} uid=0 ses={ses} exe=\"/usr/bin/base64\""
        return f
    late = old - 50
    source[EVENTS] = [session(late - 500, 42, "192.0.2.1"), session(late - 90, 42, "192.0.2.60"), session(late - 80, 43, "192.0.2.61"),
                      session(late - 70, 42, "?", "/usr/bin/sudo"), session(late - 60, 44, "?", "/usr/sbin/cron"),
                      session(late - 60, 43, "192.0.2.62", res="failed")]
    run(db, "sessions")
    who = lambda *docs: (source.update({FINDINGS: list(docs)}), run(db, "findings"), out.clear(), run(db, "judge-suspects"),
                         [(o["event"]["code"], o["source"]["ip"]) for o in out], out.clear())[4]
    assert who(did(late, 42), did(late, 43), did(late, 44), did(late, NO_SESSION), did(late, 42, level="low")) == [
        ("119978", "192.0.2.60"), ("119978", "192.0.2.61")] and who() == []
    # a file change (or a session never seen) has only the user: candidates, the last first; a user who never came has none
    source[EVENTS] = [login(late - 40, "192.0.2.70", "ayse"), login(late - 30, "192.0.2.71", "ayse"), login(late - 20, "192.0.2.72", "ayse", "db02")]
    run(db, "logins")
    changed = lambda user, **more: finding(late, "119931", "high", integration="wazuh-fim", file={"path": "/root/.ssh/authorized_keys"},
                                           **({"user": {"name": user}} if user else {}), **more)
    source[FINDINGS] = [changed("ayse"), changed("nobody"), changed(None)]
    run(db, "findings")
    out.clear()
    run(db, "judge-suspects")
    assert [(o["event"]["code"], o["source"]["ip"], o["file"]["path"]) for o in out] == [("119979", "192.0.2.71", "/root/.ssh/authorized_keys")]
    assert "also from 192.0.2.70" in out[0]["event"]["reason"] and took()
    assert who(did(late, 99, user="ayse")) == [("119979", "192.0.2.71")]
    # both arrive seconds after they happened, what counts is when they happened: .81 came before the write and arrived after
    # it, .82 came between the write and its arrival, .83 after both. A host that logs in its own time zone (.91) counts too
    source[EVENTS] = [login(late - 30, "192.0.2.80", "can", start=late - 35), login(late + 6, "192.0.2.81", "can", start=late - 3),
                      login(late + 9, "192.0.2.82", "can", start=late + 2), login(late + 14, "192.0.2.83", "can", start=late + 8),
                      login(late - 30, "192.0.2.90", "ece", start=late - 35 + 3 * HOUR), login(late + 6, "192.0.2.91", "ece", start=late - 3 + 3 * HOUR)]
    run(db, "logins")
    def wrote(user):
        f = changed(user)
        f["_source"] |= {"@timestamp": iso(late + 4), "event": {"created": iso(late)}}     # FIM has no event.start
        return f
    source[FINDINGS] = [wrote("can"), wrote("ece")]
    run(db, "findings")
    out.clear()
    run(db, "judge-suspects")
    assert [json.loads(o["event"]["original"])["candidates"] for o in out] == [["192.0.2.81", "192.0.2.80"], ["192.0.2.91", "192.0.2.90"]], out
    assert {o["event"]["start"] for o in out} == {iso(late)} and took()
    assert [address(x) for x in ("192.0.2.1", "::1", "?", "", None, "1.2.3")] == ["192.0.2.1", "::1", None, None, None, None]

    # the answer to an attack comes from our server: the attacker is the other side; a scan by our server is its own
    ours = {"10.0.0.5": {("web01", "web01")}}
    ids = lambda src, dst, code=None: finding(now, code, "high", "security", "suricata", source={"ip": src}, destination={"ip": dst})["_source"]
    srcip = lambda *a: as_alert(ids(*a), ours)["data"]["srcip"]
    assert srcip("192.0.2.7", "10.0.0.5") == srcip("10.0.0.5", "192.0.2.7") == "192.0.2.7"
    assert srcip("10.0.0.5", "192.0.2.7", "119977") == "10.0.0.5"
    assert [on_list(i, {"192.0.2.": "a", "192.0.3.4": "b"}) for i in ("192.0.2.9", "192.0.3.4", "192.0.3.5", "192.0.20.1", "::1")] == ["a", "b", None, None, None]
    global aggregate, blocklisted
    real, server_ips, blocklisted = aggregate, lambda: ours, lambda: {"192.0.2.": "a"}
    flows = [["web01", "10.0.0.5", "192.0.2.7", 443], ["web01", "10.0.0.5", "192.0.9.9", 4444], ["web01", "10.0.0.5", "192.0.9.9", 443],
             ["web01", "192.0.9.8", "10.0.0.5", 4444]]
    tried = [["web01", "192.0.9.8", "10.0.0.5", 20], ["web01", "192.0.9.7", "10.0.0.5", 19], ["web01", "10.0.0.5", "10.0.0.9", 300]]
    flows[:0] = [["web01", "192.0.9.8", "10.0.0.5", p] for p in range(20001, 32001)]   # a port scan does not hide what comes after it

    def aggregate(index, filters, aggs):
        c, found = aggs["a"]["composite"], [(k[:3], {"n": {"value": k[3]}}) for k in tried] if "aggs" in aggs["a"] else [(k, {"doc_count": 1}) for k in flows]
        names = [n for source in c["sources"] for n in source]
        found = [{"key": dict(zip(names, k))} | b for k, b in found]
        first = [b["key"] for b in found].index(c["after"]) + 1 if "after" in c else 0
        page = found[first:first + c["size"]]
        return {"a": {"buckets": page} | ({"after_key": page[-1]["key"]} if page else {})}
    assert go("network") == ["119974", "119975", "119976", "119977"] and go("network") == []

    # health: what is silent for longer than the day that is read, was never there, or never scanned is not healthy
    global api
    real_api, HERE, content.HERE = api, content.HERE, d
    api = lambda method, path, body=None: [{"disk.avail": "99999"}] if "allocation" in path else [{"end_epoch": str(int(now)), "status": "SUCCESS"}]
    events, dockers, scanned = {}, {"web01"}, {"web01", "db01"}
    keys = lambda names: {"a": {"buckets": [{"key": k} for k in names]}}
    last = lambda hours: {"last": {"value": None if hours is None else (now - hours * HOUR) * 1000}}
    def aggregate(index, filters, aggs, must_not=()):
        return keys(dockers) if "processes" in index else keys(scanned) if "vulnerabilities" in index else {"a": {"buckets": [
            {"key": a, **last(h[0]), "auditd": last(h[1]), "proje-image": last(h[2]),
             "suricata": last(h[3] if h[3:] else None), "proje-network": last(h[4] if h[4:] else None)} for a, h in events.items()]}}
    def health_(**e):
        events.clear()
        events.update(e)
        assert run(db, "health")
        got = [(o["event"]["code"], o["wazuh"]["agent"]["name"], o["event"]["reason"].split(":")[0] if o["event"]["code"] == "119916" else "") for o in out]
        out.clear()
        return got
    assert health_(web01=(0, 0, 20), db01=(0, None, None)) == []
    state = json.loads(get(db, "health:seen"))
    state["web01"] |= {"auditd": now - 30 * HOUR, "proje-image": now - 31 * HOUR}      # both older than the day, the agent is alive
    put(db, "health:seen", json.dumps(state))
    silent = health_(web01=(0, None, None), db01=(0, None, None))
    assert silent == [("119917", "web01", ""), ("119916", "web01", "trivy")], silent
    assert health_(web01=(0, None, None), db01=(0, None, None)) == []                    # one per outage
    dockers.add("db01")
    assert health_(web01=(0, 0, 1), db01=(0, None, None)) == [("119916", "db01", "trivy")]
    scanned.discard("db01")
    assert health_(web01=(0, 0, 1), db01=(0, None, None)) == []                          # may be new
    assert health_(web01=(0, 0, 1), db01=(0, None, None)) == [("119916", "db01", "vulnerabilities")]
    state = json.loads(get(db, "health:seen"))
    state["db01"][""] = now - 26 * HOUR
    put(db, "health:seen", json.dumps(state))
    assert health_(web01=(0, 0, 1)) == [("119964", "db01", "")] and health_(web01=(0, 0, 1)) == []
    # Suricata rules: the clock starts with its first event, a renewal starts it again, one alert per outage
    renewed = lambda ago: put(db, "health:seen", json.dumps((s := json.loads(get(db, "health:seen"))) | {"web01": s["web01"] | {"proje-network": now - ago * DAY}}))
    assert health_(web01=(0, 0, 1, 0)) == []
    assert json.loads(get(db, "health:seen"))["web01"]["proje-network"] >= now - MINUTE
    renewed(2.9)
    assert health_(web01=(0, 0, 1, 0)) == []
    renewed(3.1)
    assert health_(web01=(0, 0, 1, 0)) == [("119916", "web01", "suricata_rules")] and health_(web01=(0, 0, 1, 0)) == []
    assert health_(web01=(0, 0, 1, 0, 2)) == []
    # a feed that never came, or came too long ago, and an old KEV list
    global DATA
    real_data, DATA, cache = DATA, d, d / "lists/cache"
    def feed(name, days, path=None):
        (path or cache / name).write_text("x")
        os.utime(path or cache / name, (now - days * DAY,) * 2)
    failed = lambda: (run(db, "health"), [o["event"]["reason"] for o in out], out.clear())[1]
    events.clear()
    cache.mkdir(parents=True)
    feed("blocklist.de", 1), feed("feodo", 4), feed("gone", 40), feed("", 2, d / "kev.json")
    assert [r.split(" since")[0] for r in failed()] == ["blocklist: feed feodo not downloaded"]      # the first download may still run
    put(db, "ran:blocklist", now)
    feed("feodo", 0), feed("", 4, d / "kev.json")
    assert [r.split(" since")[0] for r in failed()] == ["blocklist: feed spamhaus-drop was never downloaded", "kev: list not downloaded"]
    assert failed() == []                                                                 # once a day
    aggregate, api, content.HERE, DATA = real, real_api, HERE, real_data
    kev.selftest(), feeds.selftest()

    quiet = [5] * MIN_SLOTS
    assert [unusual_volume(v, quiet, 10) for v in (14, 15, 30)] == [0, 1, 2]
    assert unusual_volume(500, quiet[1:], 10) == 0 and unusual_volume(500, [400] * 9 + quiet, 10) == 0

    # the oldest closed indices go first, a write index never
    ds = [(3, 5, "c", True), (1, 5, "a", False), (2, 5, "b", False), (0, 5, "w", True)]
    assert [over_limit(ds, x) for x in (20, 19, 12, 1)] == [[], ["a"], ["a", "b"], ["a", "b"]]

    # a failing job is rolled back, reported on the third time, and does not stop the others
    def broken(db):
        new(db, "seen", ("half", 1))
        raise SystemExit("GET / -> 500")
    JOBS["broken"] = (MINUTE, broken)
    sys.stderr = open(os.devnull, "w")
    assert [run(db, "broken") for _ in range(3)] == [False] * 3 and took() == ["119916"]
    sys.stderr = sys.__stderr__
    assert not db.execute("SELECT 1 FROM seen WHERE id='half'").fetchone()

    # every code written here has a rule
    import yaml
    rules = set().union(*map(content.rule_ids, yaml.safe_load((content.HERE / "rules/worker.yml").read_text())["rules"]))
    assert rules == set(re.findall(r'"(119\d{3})"', Path(__file__).read_text().split("# --- selftest")[0])) - {"119930", "119959"}
    print("worker selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    elif sys.argv[1:2] == ["once"]:
        state = db_open(DATA / "worker.db")
        sys.exit(not all([run(state, name) for name in sys.argv[2:] or JOBS]))
    else:
        main()
