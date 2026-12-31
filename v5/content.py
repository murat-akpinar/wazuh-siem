#!/usr/bin/env python3
"""Detection content of the Wazuh 5.0 lab: rules/*.yml -> indexer spaces (draft -> test -> custom).

  content.py deploy           make draft equal to rules/*.yml, promote draft -> test
  content.py test             replay tests4/ (4.x cases) and tests/ (5.0 cases) on the test space
  content.py promote-custom   promote test -> custom, one detector per integration (live detection)
  content.py blocklist        download the attacker feeds into lists/blocklist-ip (then deploy, promote-custom)
  content.py blocklist-refresh  the same, and publish only the lists: rules/ and unpublished drafts stay as
                              they are (worker.py runs this every 6 h)
  content.py selfcheck        offline check of the regex translation

Runs on the lab host in ~/wazuh5; tests4/ is a copy of the repo's tests/, integrations/ of
manager/integrations/.
"""
import base64, fcntl, http.client, importlib.machinery, importlib.util, json, os, socket, ssl, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import yaml

HERE = Path(__file__).resolve().parent
CM = "/_plugins/_content_manager"
SAP = "/_plugins/_security_analytics"
AUTHOR = "wazuh-proje"
STANDARD_ON = ["nginx", "suricata"]  # standard integrations that ship disabled and that we need
INDEXER = os.environ.get("INDEXER_ADDR", "127.0.0.1:9201").split(":")  # inside compose: wazuh.indexer:9200
# Tactics of the techniques our rules use, named like the standard rules name them (5.0 split "Defense
# Evasion"). load() adds them to the rules; dashboards and the offense score (worker.py) read them.
TACTICS = {
    ("TA0043", "Reconnaissance"): "T1595",
    ("TA0001", "Initial Access"): "T1078 T1190",
    ("TA0002", "Execution"): "T1053 T1059 T1204 T1574",
    ("TA0003", "Persistence"): "T1053 T1078 T1098 T1136 T1505 T1543 T1546 T1554 T1556",
    ("TA0004", "Privilege Escalation"): "T1053 T1078 T1098 T1543 T1546 T1548 T1611",
    ("TA0005", "Stealth"): "T1027 T1036 T1070 T1078 T1140 T1574",
    ("TA0112", "Defense Impairment"): "T1556 T1562",
    ("TA0006", "Credential Access"): "T1003 T1110 T1552 T1556",
    ("TA0007", "Discovery"): "T1016 T1033 T1046 T1049 T1082 T1083",
    ("TA0008", "Lateral Movement"): "T1021 T1570",
    ("TA0011", "Command and Control"): "T1071 T1090 T1095 T1105 T1571 T1572",
    ("TA0040", "Impact"): "T1485 T1486 T1565",
}


# --- indexer API ---------------------------------------------------------------------------
class Indexer(http.client.HTTPSConnection):
    """The certificate only names wazuh.indexer; on the host the port is published on loopback."""
    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection(INDEXER, 60),
                                              server_hostname="wazuh.indexer")


def password():
    for line in (HERE / "config/credentials/indexer.env").read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1]
    sys.exit("no admin password in config/credentials/indexer.env")


def api(method, path, body=None, partial=False):
    """partial: also take a search or count that not every shard answered (the caller looks at _shards)."""
    if not hasattr(api, "auth"):
        api.tls = ssl.create_default_context(cafile=HERE / "config/root-ca.pem")
        api.auth = "Basic " + base64.b64encode(f"admin:{password()}".encode()).decode()
    for attempt in range(5):
        c = Indexer("wazuh.indexer", context=api.tls)
        c.request(method, path, json.dumps(body) if body is not None else None,
                  {"Authorization": api.auth, "Content-Type": "application/json"})
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        if r.status != 429:
            break
        time.sleep(1 + attempt)
    if r.status not in (200, 201):
        raise SystemExit(f"{method} {path} -> {r.status}: {text[:600]}")
    r = json.loads(text)
    # 200 too when shards are missing (just after a restart, short of memory): the hits are then only some of them. Not
    # `failed` alone: a shard that is not assigned need not be counted there. Writes report missing replicas, always here.
    if not partial and path.split("?")[0].endswith(("/_search", "/_search/scroll", "/_count")):
        shards = r.get("_shards", {})
        if r.get("timed_out") or shards.get("failed") or shards.get("successful", 0) < shards.get("total", 0):
            raise SystemExit(f"{method} {path} -> incomplete: timed_out {r.get('timed_out')}, {json.dumps(shards)[:600]}")
    return r


def search(index, query, size=1000):
    hits = api("POST", f"/{index}/_search", {"size": size, "query": query})["hits"]["hits"]
    return [h["_source"] | {"_id": h["_id"]} for h in hits]


def documents(kind, space):
    return [h["document"] for h in search(f"wazuh-threatintel-{kind}", {"term": {"space.name": space}})]


# --- rule files ----------------------------------------------------------------------------
def lucene(pattern, ignore_case=False):
    """PCRE subset -> what the 5.0 Sigma backend really runs (measured on 5.0.0).
    The pattern lands in a Lucene /regex/ inside a query string, unanchored:
    - `|re|i` is documented but answers "Unknown modifier i": letters become [xX];
    - backslashes are doubled on the way, so every escape becomes a character class;
    - "/" ends the regex, even in a class: written as the range [.-0] minus "." and "0";
    - a "-" at the end of a class starts a range: moved to the front;
    - & # @ ~ < > " are Lucene operators: put in a class;
    - "/" in a class: left out as the range .-0, then "." and "0" are put back as an alternative;
    - no lookahead: end the pattern with `([^x].*)?$` instead of `(?!x)`.
    """
    classes = {"d": "0-9", "w": "a-zA-Z0-9_", "s": " "}
    both = lambda c: c.lower() + c.upper() if ignore_case and c.isalpha() else c
    out, i, in_class = [], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 1
            c = pattern[i]
            if (c.isalnum() and c not in classes) or c in "/\\" or (in_class and c in "]^-"):
                raise ValueError(f"\\{c} is not supported here: {pattern}")
            body = classes.get(c, c)
            out.append(body if in_class else f"[{body}]")
        elif in_class:
            if c in '&"' or (c == "/" and "0" in pattern[pattern.rindex("[", 0, i):pattern.index("]", i)]):
                raise ValueError(f"{c} is not supported in this class: {pattern}")
            if c == "/":
                slash = True
            elif ignore_case and c.isalpha() and pattern[i + 1:i + 2] == "-":
                end = pattern[i + 2]
                out.append(f"{c.lower()}-{end.lower()}{c.upper()}-{end.upper()}")
                i += 2
            else:
                out.append(both(c))
            if c == "]":
                in_class = False
                if out[-2] == "-":  # Lucene reads "[.-]" as a range up to "]"
                    out.insert(start, out.pop(-2))
                if slash and out[start - 1] == "^":
                    out[-1] = ".-0]|[.0])"
                    out.insert(start - 2, "(")
                elif slash:
                    raise ValueError(f"/ is only supported in a negated class: {pattern}")
        elif c == "[":
            in_class, slash = True, False
            out.append(c)
            if pattern[i + 1] == "^":
                i += 1
                out.append("^")
            start = len(out)
        elif c == "(" and pattern[i + 1] == "?":
            raise ValueError(f"(?...) is not supported: {pattern}")
        elif c == "/":
            out.append("([.-0]&[^.0])")
        elif c in '&#@~<>"':
            out.append(f"[{c}]")
        else:
            out.append(f"[{both(c)}]" if len(both(c)) > 1 else c)
        i += 1
    return "".join(out)


def translate(selection):
    if isinstance(selection, list):
        return [translate(s) for s in selection]
    if not isinstance(selection, dict):
        return selection
    out = {}
    for key, value in selection.items():
        if key.endswith(("|re", "|re|i")):
            values = value if isinstance(value, list) else [value]
            value = [lucene(v, key.endswith("|i")) for v in values]
            key = key.removesuffix("|i")
        out[key] = value
    return out


def shards(kvdb, decoders):
    """A list with an optional downloaded part -> KVDBs <title>-0..n-1, and the decoder lines that say
    '<title>-#' once per KVDB."""
    title, n, feed = kvdb["metadata"]["title"], kvdb["shards"], HERE / kvdb["feed"]
    content = dict(l.split(":", 1) for l in feed.read_text().splitlines()) if feed.is_file() else {}
    content = sorted((content | kvdb["content"]).items())
    for d in decoders:
        for step in d["normalize"]:
            step["map"] = [json.loads(json.dumps(m).replace(f"{title}-#", f"{title}-{i}"))
                           for m in step["map"] for i in range(n if f"{title}-#" in json.dumps(m) else 1)]
    # an empty KVDB is refused
    return [{"metadata": {"title": f"{title}-{i}", "author": AUTHOR}, "enabled": True,
             "content": dict(content[i::n]) or {"-": "empty"}} for i in range(n)]


def load():
    """rules/*.yml -> [{title, category, rules, decoders}] in API form."""
    found = []
    for path in sorted((HERE / "rules").glob("*.yml")):
        f = yaml.safe_load(path.read_text())
        for r in f["rules"]:
            r["detection"] = {k: v if k == "condition" else translate(v) for k, v in r["detection"].items()}
            r["logsource"] = {"product": f["title"]}
            r["metadata"]["author"] = AUTHOR
            if techniques := r.get("mitre", {}).get("technique", {}).get("id"):
                hit = [k for k, v in TACTICS.items() if set(v.split()) & set(techniques)]
                if lost := set(techniques) - set(" ".join(TACTICS.values()).split()):
                    raise ValueError(f"no tactic in TACTICS for {lost}")
                r["mitre"] = r["mitre"] | {"tactic": {"id": [i for i, _ in hit], "name": [n for _, n in hit]}}
            r.setdefault("enabled", True)
            r.setdefault("status", "stable")
        for d in f.setdefault("decoders", []):
            d["metadata"]["author"] = AUTHOR
            d.setdefault("enabled", True)
        f["kvdbs"] = [s for k in f.get("kvdbs", []) for s in shards(k, f["decoders"])]
        found.append(f)
    return found


def rule_ids(rule):
    """4.x IDs a rule replaces, from its wazuh4.r<ID> tags."""
    return {t[len("wazuh4.r"):] for t in rule.get("tags", []) if t.startswith("wazuh4.r")}


# --- deploy --------------------------------------------------------------------------------
def title(doc):
    return doc["metadata"]["title"]


def differs(want, have):
    """True if `have` lacks something from `want` (the server adds ids and dates)."""
    if isinstance(want, dict) and isinstance(have, dict):
        if want.get("content") != have.get("content"):  # a KVDB: a removed key counts too
            return True
        return any(differs(v, have.get(k)) for k, v in want.items())
    return want != have


def sync(kind, want, have, integration=None):
    """Create / update / delete one resource type of one integration. Returns {title: id}."""
    have = {title(d): d for d in have}
    ids = {}
    for t in have.keys() - {title(w) for w in want}:
        api("DELETE", f"{CM}/{kind}/{have[t]['id']}")
        print(f"- {kind} {t}")
    for w in want:
        t = title(w)
        if t not in have:
            ids[t] = api("POST", f"{CM}/{kind}", {"integration": integration, "resource": w})["message"]
            print(f"+ {kind} {t}")
        else:
            ids[t] = have[t]["id"]
            if differs(w, have[t]):
                api("PUT", f"{CM}/{kind}/{ids[t]}", {"resource": w})
                print(f"~ {kind} {t}")
    return ids


def check_compiled(space):
    """The Sigma backend can drop a condition silently (a number above 2^31 did), which leaves a rule
    that matches far too much: every field of a rule has to be in its compiled query."""
    wanted = {r["id"]: r for r in documents("rules", space)}
    api("POST", "/.opensearch-sap-custom-rules-config/_refresh")
    for h in search(".opensearch-sap-custom-rules-config", {"match_all": {}}, 5000):
        rule = wanted.pop(h["rule"]["document"]["id"], None) if h["rule"]["space"] == space else None
        if rule is None:
            continue
        query = " ".join(q["value"] for q in h["rule"]["queries"])
        fields = {k.split("|")[0] for name, sel in rule["detection"].items() if name != "condition"
                  for s in (sel if isinstance(sel, list) else [sel]) if isinstance(s, dict) for k in s}
        lost = [f for f in fields if f not in query]
        if lost:
            sys.exit(f"{title(rule)}: {', '.join(lost)} missing from the compiled query: {query}")
    if wanted:
        sys.exit(f"not compiled: {[title(r) for r in wanted.values()]}")


def refresh():
    api("POST", "/wazuh-threatintel-*/_refresh")


def promote(space, only=None):
    refresh()
    changes = api("GET", f"{CM}/promote?space={space}")["changes"]
    if only:
        changes = {k: v if k == only else [] for k, v in changes.items()}
    n = sum(map(len, changes.values()))
    if n:
        api("POST", f"{CM}/promote", {"space": space, "changes": changes})
        refresh()
    print(f"promote from {space}: {n} changes")


def set_root(decoder_id):
    refresh()
    policy = documents("policies", "draft")[0]
    if (policy.get("root_decoder") or "") == decoder_id and policy.get("enabled") is True:
        return
    keep = ("index_unclassified_events", "index_discarded_events", "filters", "enrichments", "integrations")
    res = {k: policy[k] for k in keep if k in policy} | {"root_decoder": decoder_id, "enabled": True}
    res["metadata"] = {k: policy["metadata"].get(k) or "" for k in ("title", "author", "description", "documentation")}
    res["metadata"]["references"] = policy["metadata"].get("references") or []
    api("PUT", f"{CM}/policy/draft", {"resource": res})
    print("root decoder " + ("set" if decoder_id else "cleared"))


def sync_standard_filters(want):
    """Filters are the only thing of ours that lives in the standard space."""
    have = {d["name"]: d for d in documents("filters", "standard")}
    for f in want:
        f = {"enabled": True} | f | {"metadata": f["metadata"] | {"author": AUTHOR}}
        old = have.get(f["name"])
        if old is None or differs(f, old):
            api("PUT" if old else "POST", f"{CM}/filters" + (f"/{old['id']}" if old else ""),
                {"space": "standard", "resource": f})
            print(f"{'~' if old else '+'} standard filter {f['name']}")


def enable(integration):
    if integration.get("enabled") is not True:
        keep = ("category", "metadata", "rules", "decoders", "kvdbs")
        api("PUT", f"{CM}/integrations/{integration['id']}", {"resource": {k: integration[k] for k in keep} | {"enabled": True}})
        print(f"integration {title(integration)} enabled")


def deploy():
    for d in documents("integrations", "standard"):
        if title(d) in STANDARD_ON:
            enable(d)

    files = load()
    roots = [title(d) for f in files for d in f["decoders"] if not d.get("parents")]
    if len(roots) != 1:
        sys.exit(f"exactly one decoder without parents expected, found {roots}")
    files.sort(key=lambda f: roots[0] not in map(title, f["decoders"]))  # parents have to exist first
    sync_standard_filters([x for f in files for x in f.get("standard_filters", [])])
    refresh()
    have = {title(d): d for d in documents("integrations", "draft")}
    rules = {d["id"]: d for d in documents("rules", "draft")}
    decoders = {d["id"]: d for d in documents("decoders", "draft")}
    kvdbs = {d["id"]: d for d in documents("kvdbs", "draft")}
    for t in have.keys() - {f["title"] for f in files}:
        sync("rules", [], [rules[i] for i in have[t]["rules"]])
        sync("decoders", [], [decoders[i] for i in have[t]["decoders"]])
        sync("kvdbs", [], [kvdbs[i] for i in have[t]["kvdbs"]])
        api("DELETE", f"{CM}/integrations/{have[t]['id']}")
        print(f"- integration {t}")
    for f in files:
        old = have.get(f["title"], {"rules": [], "decoders": [], "kvdbs": [], "category": f["category"]})
        if old["category"] != f["category"]:
            sys.exit(f"{f['title']}: change of category is not supported, use a new title")
        if "id" not in old:
            old["id"] = api("POST", f"{CM}/integrations", {"resource": {
                "category": f["category"], "enabled": True,
                "metadata": {"title": f["title"], "author": AUTHOR}}})["message"]
            print(f"+ integration {f['title']}")
        else:
            enable(old)
        sync("kvdbs", f["kvdbs"], [kvdbs[i] for i in old["kvdbs"]], old["id"])
        made = sync("decoders", f["decoders"], [decoders[i] for i in old["decoders"]], old["id"])
        if roots[0] in made:
            set_root(made[roots[0]])  # before the children: they are only valid below the root
        sync("rules", f["rules"], [rules[i] for i in old["rules"]], old["id"])
    check_compiled("draft")
    promote("draft")


# --- test ----------------------------------------------------------------------------------
def fired(line, integrations, spaces):
    """4.x IDs (or titles) of our rules that match one log line, like the live path: every space
    decodes its own copy, and a detector only sees events of its integration's category. A line that is
    an event document already (tests/worker.log, what worker.py writes) skips the decoding."""
    location = "/var/log/nginx/access.log" if " HTTP/" in line else "/var/log/auth.log"
    hits = set()
    ready = line.startswith('{"@timestamp"')
    for space in spaces[:1] if ready else spaces:
        r = {"message": {"output": json.loads(line)}} if ready else api(
            "POST", f"{CM}/logtest/normalization",
            {"space": space, "queue": 1, "location": location, "event": line})
        if not isinstance(r["message"], dict) or "output" not in r["message"]:
            raise SystemExit(f"normalization failed in {space}: {json.dumps(r)[:400]}")
        event = r["message"]["output"]
        category = event.get("wazuh", {}).get("integration", {}).get("category")
        for i in integrations:
            if i["category"] != category or not i["rules"]:
                continue
            r = api("POST", f"{CM}/logtest/detection", {"space": "test", "integration": i["id"], "input": event})
            if r["message"].get("status") != "success":
                raise SystemExit(f"detection failed: {json.dumps(r)[:400]}")
            for m in r["message"]["matches"]:
                hits |= rule_ids(m["rule"]) or {m["rule"]["title"]}
    return hits


def filtered(line):
    """drop or keep: what the filters of the standard space do with an event (tests/filter.log)."""
    e = json.loads(line)
    traces = api("POST", f"{CM}/logtest/normalization", {
        "space": "standard", "queue": e["queue"], "location": e["location"], "event": e["event"],
        "trace_level": "ASSET_ONLY", "metadata": {"wazuh": {"agent": {"name": e["agent"]}}}})["message"]["asset_traces"]
    passed = {t["asset"]: t["success"] for t in traces if t["asset"].startswith("filter/")}
    if "filter/known-noise/0" not in passed:
        raise SystemExit(f"filter/known-noise/0 did not run: {passed}")
    return {"keep" if all(passed.values()) else "drop"}


def test():
    integrations = documents("integrations", "test")
    # rules on worker.py's documents cannot fire on the 4.x log lines: tests/worker.log and worker.py --selftest
    ported = set().union(*(rule_ids(r) for r in documents("rules", "test")
                           if r["logsource"]["product"] != "proje-worker"))
    spaces = ["standard"] + (["test"] if documents("decoders", "test") else [])
    old = sorted((HERE / "tests4").glob("*.log"))
    new = sorted((HERE / "tests").glob("*.log"))
    if not old or not new or not ported:
        sys.exit("no test cases (tests4/, tests/) or nothing deployed in the test space")
    # not splitlines(): it also splits at the \x1d that auditd puts before its enriched fields
    lines = {p: [l for l in p.read_text().split("\n") if l.strip()] for p in old + new}
    with ThreadPoolExecutor(8) as pool:
        run = lambda p, l: filtered(l) if p.name == "filter.log" else fired(l, integrations, spaces)
        jobs = {p: [pool.submit(run, p, l) for l in lines[p]] for p in lines}
    passed, failed, missing = [], [], []
    for p in old:
        got = set().union(*(j.result() for j in jobs[p]))
        want = set(p.with_suffix(".expect").read_text().split())
        if want & ported - got:   # as below: right after a deploy
            time.sleep(2)
            got |= set().union(*(fired(l, integrations, spaces) for l in lines[p]))
        for i in sorted(want):
            (missing if i not in ported else passed if i in got else failed).append(f"tests4/{p.name} -> {i}")
        if got - want:
            print(f"also  tests4/{p.name} -> {' '.join(sorted(got - want))}")
    for p in new:  # line n of .expect = exactly the IDs of log line n, "-" = silent; filter.log: drop or keep
        want = p.with_suffix(".expect").read_text().splitlines()
        if len(want) != len(lines[p]):
            sys.exit(f"{p.name}: {len(lines[p])} log lines, {len(want)} expectations")
        for n, (w, j) in enumerate(zip(want, jobs[p]), 1):
            w, got = set(w.split()) - {"-"}, j.result()
            if got != w:  # right after a deploy the first parallel logtests of an integration can find nothing
                time.sleep(2)
                got = run(p, lines[p][n - 1])
            text = f"tests/{p.name}:{n} -> {' '.join(sorted(w)) or 'silent'}"
            passed.append(text) if got == w else failed.append(f"{text}, got {' '.join(sorted(got)) or 'nothing'}")
    for label, group in ("ok   ", passed), ("todo ", missing), ("FAIL ", failed):
        for g in group:
            print(label, g)
    print(f"{len(passed)} pass, {len(failed)} fail, {len(missing)} 4.x IDs without a 5.0 log rule "
          f"(worker.py or dropped) ({len(lines)} files)")
    return 1 if failed else 0


# --- custom space and detectors --------------------------------------------------------------
def detector(name, category, rules):
    return {"type": "detector", "name": name, "detector_type": name, "enabled": True,
            "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "triggers": [],
            "inputs": [{"detector_input": {
                "description": f"{AUTHOR} {name}", "indices": [f"wazuh-events-v5-{category}"],
                "custom_rules": [{"id": r} for r in rules], "pre_packaged_rules": []}}]}


def used(d):
    return sorted(r["id"] for r in d["inputs"][0]["detector_input"]["custom_rules"])


def live(d):
    """What decides if a detector finds anything: one that somebody switched off is not up to date."""
    return d.get("enabled"), d.get("schedule"), d["inputs"][0]["detector_input"]["indices"], used(d)


def promote_custom():
    refresh()
    hits = api("POST", f"{SAP}/detectors/_search", {"size": 200, "query": {"match_all": {}}})["hits"]["hits"]
    detectors = {h["_source"]["name"]: h["_source"] | {"_id": h["_id"]} for h in hits if used(h["_source"])}
    for name in detectors.keys() - {title(d) for d in documents("integrations", "test")}:
        # a detector left without rules would block the promotion
        api("DELETE", f"{SAP}/detectors/{detectors[name]['_id']}")
        print(f"- detector {name}")
    promote("test")
    for i in documents("integrations", "custom"):
        name = title(i)
        body = detector(name, i["category"], sorted(i["rules"]))
        old = detectors.get(name)
        if not i["rules"] or (old and live(old) == live(body)):
            print(f"= detector {name} ({len(i['rules'])} rules)")
            continue
        api("PUT" if old else "POST", f"{SAP}/detectors" + (f"/{old['_id']}" if old else ""), body)
        print(f"{'~' if old else '+'} detector {name} ({len(i['rules'])} rules)" + (", was not enabled" if old and old.get("enabled") is not True else ""))


def script_4x(name):
    """A script of manager/integrations as a module: its logic is reused, its 4.x input and output are not."""
    path = next(d / name for d in (HERE / "integrations", HERE.parent / "manager/integrations") if d.is_dir())
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(m)
    return m


def lock():
    """A deploy by hand and the worker's refresh must not mix. Held until the returned file is closed."""
    (HERE / "lists").mkdir(exist_ok=True)
    f = open(HERE / "lists/.lock", "w")
    fcntl.flock(f, fcntl.LOCK_EX)
    return f


def keep_last(build, keys):
    """build() of the 4.x downloader, but a feed that comes back empty, as an error page or cut off (under
    a tenth of its entries) keeps the entries it had."""
    def wrapped(old, feeds):
        new = build(old, feeds).splitlines()
        have = {l.split(":", 1)[0] for l in new}
        for name, entries in feeds.items():
            last = [l for l in old if l.endswith(f":feed:{name}")]
            if last and sum(len(keys(e)) for e in entries) < len(last) / 10:
                print(f"blocklist: {name} has {len(entries)} entries, keeping the last {len(last)}")
                new += [l for l in last if l.split(":", 1)[0] not in have]
        return "".join(l + "\n" for l in new)
    return wrapped


def blocklist():
    """The 4.x feed downloader, pointed at our list and without the 4.x ruleset reload."""
    m = script_4x("blocklist-update")
    m.LIST, m.CACHE = str(HERE / "lists/blocklist-ip"), str(HERE / "lists/cache")
    m.SYSTEM_CA, m.reload_ruleset = os.environ.get("SSL_CERT_FILE"), lambda: None
    m.build = keep_last(m.build, m.keys)
    (HERE / "lists").mkdir(exist_ok=True)
    Path(m.LIST).touch()
    m.main()


def blocklist_refresh():
    """New lists into draft -> test -> custom. Only KVDBs that exist and changed are touched, so a rule file
    somebody is editing or a draft under test is never published from here."""
    blocklist()
    want = {title(k): k for f in load() for k in f["kvdbs"] if title(k).startswith("blocklist-ip-")}
    refresh()
    n = 0
    for old in documents("kvdbs", "draft"):
        new = want.get(title(old))
        if new and differs(new, old):
            api("PUT", f"{CM}/kvdbs/{old['id']}", {"resource": new})
            n += 1
    print(f"blocklist: {n} lists changed")
    promote("draft", "kvdbs")
    promote("test", "kvdbs")


def selfcheck():
    assert lucene(r"\$\{jN", True) == "[$][{][jJ][nN]"
    assert lucene("%2f/", True) == "%2[fF]([.-0]&[^.0])"
    assert lucene(r"[^=\w]\s[a-f]", True) == "[^=a-zA-Z0-9_][ ][a-fA-F]"
    assert lucene(r"[\w.-]") == "[-a-zA-Z0-9_.]"
    assert lucene("a&#") == "a[&][#]"
    assert lucene("[^/]*x") == "([^.-0]|[.0])*x" and lucene("[^-/ ]") == "([^- .-0]|[.0])"
    for bad in (r"a(?!b)", r"\bx", "[/]", "[^/0]"):
        try:
            lucene(bad)
        except ValueError:
            continue
        raise AssertionError(bad)
    assert differs({"a": {"b": 1}}, {"a": {"b": 2}}) and not differs({"a": 1}, {"a": 1, "id": 3})
    assert differs({"content": {"a": 1}}, {"content": {"a": 1, "b": 1}})
    want = detector("x", "security", ["b", "a"])
    stored = want | {"last_update_time": 1, "enabled_time": 1}
    assert live(stored) == live(want) == live(detector("x", "security", ["a", "b"]))
    for change in ({"enabled": False}, {"enabled": "paused"}, {"enabled": None}, {"schedule": {"period": {"interval": 9, "unit": "DAYS"}}},
                   {"inputs": detector("x", "security", ["a"])["inputs"]}, {"inputs": detector("x", "other", ["a", "b"])["inputs"]}):
        assert live(stored | change) != live(want), change
    build = keep_last(lambda old, feeds: "".join(f"{e}:feed:{n}\n" for n in feeds for e in feeds[n]), lambda e: [e])
    assert build(["1:feed:a", "2:feed:b"], {"a": [], "b": ["3"]}) == "3:feed:b\n1:feed:a\n"
    assert build([], {"a": []}) == ""

    # a search or count that not every shard answered is an error, not a short result; a write is not (one node: no replica)
    global Indexer
    real, reply = Indexer, {}
    Indexer = lambda *a, **k: SimpleNamespace(request=lambda *a: None, close=lambda: None, getresponse=lambda: SimpleNamespace(
        status=200, read=lambda: json.dumps(reply).encode()))
    api.tls = api.auth = None
    def refused(path, **more):
        reply.clear()
        reply.update(more)
        try:
            return api("POST", path) != reply
        except SystemExit:
            return True
    full, part = {"total": 4, "successful": 4, "failed": 0}, {"total": 4, "successful": 1, "failed": 3}
    unassigned = {"total": 2, "successful": 1, "failed": 0}
    for path in ("/x/_search", "/x/_search?scroll=2m", "/_search/scroll", "/x/_count"):
        assert not refused(path, _shards=full) and not refused(path, _shards={"total": 0, "successful": 0, "failed": 0}), path
        assert refused(path, _shards=part) and refused(path, _shards=unassigned) and refused(path, _shards=full, timed_out=True), path
    assert not refused("/x/_create/1", _shards=unassigned)
    assert api("POST", "/x/_search", partial=True) == reply
    Indexer = real
    del api.tls, api.auth
    print(f"ok, {sum(len(f['rules']) for f in load())} rules load")


if __name__ == "__main__":
    commands = {"deploy": deploy, "test": test, "promote-custom": promote_custom, "blocklist": blocklist,
                "blocklist-refresh": blocklist_refresh, "selfcheck": selfcheck}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    if sys.argv[1] in ("deploy", "promote-custom", "blocklist", "blocklist-refresh"):
        held = lock()
    sys.exit(commands[sys.argv[1]]())
