#!/usr/bin/env python3
"""Alerting monitors of the 5.0 stack: python3 monitors.py   (creates or updates them by name)

No notification channel is set: alerts show in the dashboard under Alerting. To get messages, make a channel
(Notifications) and add an action with "throttle" to the triggers here: a monitor is true for as long as its
finding is in the time window, so without throttling it would send every minute.
The windows are longer than in 4.14: a finding becomes searchable up to 2 minutes after its @timestamp.
"""
import sys

from content import api

FINDINGS = "wazuh-findings-v5-*"
MONITORS = "/_plugins/_alerting/monitors"
code = lambda *ids: {"terms": {"wazuh.rule.tags": [f"wazuh4.r{i}" for i in ids]}}
OFFENSE, KEV = code(119901, 119902, 119903), code(119970, 119971, 119972, 119993)
SOME, NONE = "ctx.results[0].hits.total.value > 0", "ctx.results[0].hits.total.value == 0"
agents = lambda field: {"by_agent": {"terms": {"field": "wazuh.agent.name", "size": 20}, "aggs": {
    "what": {"terms": {"field": field, "size": 10}}}}}

# name: (every min, window, filter, must_not, aggregations, [(trigger, severity 1-5, condition)])
WANTED = {
    # the worker writes all correlation, UEBA, KEV and health results: when it is dead nothing else says so
    "wazuh-worker-silent": (10, "2h", [code(119915)], [], {}, [
        ("no canary (119915) for 2 hours: worker, detector or indexer is broken", "1", NONE)]),
    "wazuh-offenses": (1, "10m", [OFFENSE], [], {
        "high": {"filter": code(119902, 119903)}, "what": {"terms": {"field": "wazuh.rule.title", "size": 10}}}, [
        ("offense high or critical", "1", "ctx.results[0].aggregations.high.doc_count > 0"),
        ("offense medium", "3", f"{SOME} && ctx.results[0].aggregations.high.doc_count == 0")]),
    # 4.14: level >= 12. In 5.0 "high" starts at 10 and the stock high rules fire all day (docker's firewall
    # rules), so: critical of any rule, high only of ours. Not 119991 (4.14: level 10): every
    # critical CVE of every image, again each day
    "wazuh-critical-alerts": (1, "10m", [{"bool": {"should": [
        {"term": {"wazuh.rule.level": "critical"}},
        {"bool": {"filter": [{"term": {"wazuh.rule.level": "high"}}, {"prefix": {"wazuh.rule.tags": "wazuh4.r"}}]}}]}}],
        [OFFENSE, KEV, code(119991)], agents("wazuh.rule.title"), [("critical, or high from a project rule", "1", SOME)]),
    "wazuh-kev": (60, "1d", [KEV], [], agents("vulnerability.id"), [("KEV CVE on an agent", "2", SOME)]),
    "wazuh-anomalies": (10, "20m", [code(119920, 119921)], [], agents("wazuh.rule.title"), [
        ("anomaly (119920/119921)", "2", SOME)]),
}


def monitor(name, every, window, must, must_not, aggs, triggers):
    age = {"range": {"@timestamp": {"gte": "{{period_end}}||-" + window, "lte": "{{period_end}}", "format": "epoch_millis"}}}
    return {"type": "monitor", "name": name, "monitor_type": "query_level_monitor", "enabled": True,
            "schedule": {"period": {"interval": every, "unit": "MINUTES"}},
            "inputs": [{"search": {"indices": [FINDINGS], "query": {
                "size": 0, "track_total_hits": True, "query": {"bool": {"filter": [age, *must], "must_not": must_not}}, "aggs": aggs}}}],
            "triggers": [{"query_level_trigger": {"name": t, "severity": s, "actions": [],
                                                  "condition": {"script": {"source": c, "lang": "painless"}}}}
                         for t, s, c in triggers]}


def main():
    hits = api("POST", f"{MONITORS}/_search", {"size": 500, "query": {"match_all": {}}})["hits"]["hits"]
    have = {(h["_source"].get("monitor") or h["_source"]).get("name"): h["_id"] for h in hits}
    for name, spec in WANTED.items():
        body = monitor(name, *spec)
        if name in have:     # actions added in the dashboard stay
            old = api("GET", f"{MONITORS}/{have[name]}")["monitor"]["triggers"]
            old = {t["query_level_trigger"]["name"]: t["query_level_trigger"] for t in old if "query_level_trigger" in t}
            for t in (t["query_level_trigger"] for t in body["triggers"]):
                t |= {k: old[t["name"]][k] for k in ("id", "actions") if k in old.get(t["name"], {})}
        # dry run first: a condition that does not compile only shows up as an alert in state ERROR
        run = api("POST", f"{MONITORS}/_execute?dryrun=true", body)
        errors = [run.get("error"), run["input_results"].get("error"), *(t.get("error") for t in run["trigger_results"].values())]
        if any(errors):
            sys.exit(f"{name}: {[e for e in errors if e]}")
        api("PUT" if name in have else "POST", f"{MONITORS}/{have[name]}" if name in have else MONITORS, body)
        hit = [t["name"] for t in run["trigger_results"].values() if t["triggered"]]
        print(f"{'~' if name in have else '+'} {name}: {'triggered now: ' + '; '.join(hit) if hit else 'quiet now'}")


if __name__ == "__main__":
    main()
