#!/usr/bin/env python3
"""Active response of the 5.0 stack: quarantine of malicious files (automatic, as in 4.14) and IP block (by hand).

  respond.py setup                     channels and the monitor (creates or updates them by name)
  respond.py block AGENT IP [MINUTES]  asks AGENT to drop everything from IP, undone by the agent after MINUTES (60)
  respond.py install                   as root on the 5.0 agent (this host): quarantine script, allowlist, agent restart
  respond.py selftest

Automatic is only what 4.14 did: 119940 (hash on the project list) -> the file is moved to /var/ossec/quarantine, never
deleted, never put back by a timer. 4.14 blocked no address, so nothing does here: the channel "block-ip" has no monitor.
To make a rule block, give it an Active Response monitor with that channel (Alerting > Monitors).
Only agents from 5.0 on: the manager does not send responses to 4.14 agents (vaultscan, repo).
The manager gets no result back (responses are fire-and-forget, and nothing decodes block-ip's lines): whether a block
was applied is only in the agent's active-responses.log.
Allowlist: checked here and, for every response with a source.ip, by the agent (ossec.conf). The agent adds its manager's
address and loopback on its own. End all blocks of an agent early: restart it (it undoes them when it stops).
"""
import importlib, ipaddress, os, re, shutil, subprocess, sys, time, urllib.parse, uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    from content import HERE, api
except ImportError:     # on an agent of another machine: only this file and quarantine are there, for install
    HERE = Path(__file__).resolve().parent

# LAN with manager, dashboard, agents; docker networks (the stack itself); pods and services of k3s; loopback
ALLOW = ["192.168.1.0/24", "172.16.0.0/12", "10.42.0.0/16", "10.43.0.0/16", "127.0.0.0/8", "::1/128", "fe80::/10"]
OSSEC = Path("/var/ossec")
NOTIFY, MONITORS = "/_plugins/_notifications/configs", "/_plugins/_alerting/monitors"
CHANNELS = {
    "quarantine": ("Move the file of the finding to /var/ossec/quarantine", {
        "type": "stateless", "executable": "quarantine", "location": "local"}),
    "block-ip": ("Drop everything from source.ip for an hour. No monitor uses it, see respond.py", {
        "type": "stateful", "stateful_timeout": 3600, "executable": "block-ip", "location": "local"}),
}
MONITOR = "wazuh-quarantine"


def protected(ip):
    """The network of ALLOW an address is in. A mapped or tunnelled IPv4 address counts as what it reaches."""
    ip = ipaddress.ip_address(ip)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
        return "not a host"
    return next((n for n in ALLOW if ip in ipaddress.ip_network(n)), None)


def gets_responses(version):
    """"Wazuh v5.0.0" -> True. An unknown version is a no."""
    major = re.search(r"v(\d+)\.", version)
    return bool(major) and int(major[1]) >= 5


def setup():
    ids = {}
    have = {c["config"]["name"]: c["config_id"] for c in api("GET", f"{NOTIFY}?config_type=active_response&max_items=100")["config_list"]}
    for name, (text, ar) in CHANNELS.items():
        body = {"config": {"name": name, "description": text, "config_type": "active_response", "is_enabled": True, "active_response": ar}}
        r = api("PUT" if name in have else "POST", NOTIFY + (f"/{have[name]}" if name in have else ""), body)
        ids[name] = r["config_id"]
        print(f"channel {name}: {r['config_id']}")
    query = {"id": "r119940", "name": "r119940", "query": 'wazuh.rule.tags:"wazuh4.r119940"', "fields": [], "tags": []}
    body = {"type": "monitor", "name": MONITOR, "monitor_type": "active_response_monitor", "enabled": True,
            "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"doc_level_input": {"description": "", "indices": ["wazuh-findings-v5-system-activity"], "queries": [query]}}],
            "triggers": [{"document_level_trigger": {
                "name": "malicious file (119940)", "severity": "1",
                "condition": {"script": {"source": "query[name=r119940]", "lang": "painless"}},
                "actions": [{"name": "quarantine", "destination_id": ids["quarantine"],
                             "subject_template": {"source": "quarantine", "lang": "mustache"},
                             # what the channel reads: <document id>|<index>
                             "message_template": {"source": "{{ctx.alerts.0.related_doc_ids}}", "lang": "mustache"},
                             "throttle_enabled": False,
                             "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": []}}}}]}}]}
    hits = api("POST", f"{MONITORS}/_search", {"size": 500, "query": {"match_all": {}}})["hits"]["hits"]
    old = next((h["_id"] for h in hits if (h["_source"].get("monitor") or h["_source"]).get("name") == MONITOR), None)
    r = api("PUT" if old else "POST", f"{MONITORS}/{old}" if old else MONITORS, body)
    print(f"monitor {MONITOR}: {r['_id']}")


def block(agent, ip, minutes=60):
    ip, minutes = str(ipaddress.ip_address(ip)), int(minutes)
    if net := protected(ip):
        sys.exit(f"{ip} is protected ({net}), nothing done")
    if not 1 <= minutes <= 7 * 24 * 60:
        sys.exit("MINUTES: 1 to 10080")
    # from the manager, not from wazuh-metrics-agents: that is up to 10 minutes behind an upgrade to 5.0
    manager = importlib.import_module("import-agents")
    found = manager.api("GET", f"/agents?name={urllib.parse.quote(agent)}&select=id,name,version", manager.token())["affected_items"]
    if not found:
        sys.exit(f"no agent {agent}")
    a = found[0]
    if not gets_responses(a.get("version", "")):
        sys.exit(f"{agent} runs {a.get('version')}: only agents from 5.0 on get responses")
    a = {k: a[k] for k in ("id", "name", "version") if k in a}
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    # the manager reads the address from an event, and so the request is on record; no rule matches it
    text = f"block {ip} on {agent} for {minutes} min, asked for by {os.environ.get('SUDO_USER') or os.environ.get('USER', '?')}"
    doc = uuid.uuid4().hex
    api("PUT", f"/wazuh-events-v5-security/_create/{doc}?refresh=true", {
        "@timestamp": now, "message": text, "source": {"ip": ip}, "wazuh": {"agent": a, "event": {"id": doc},
            "integration": {"name": "proje-respond", "category": "security"}, "space": {"name": "custom"}},
        "event": {"kind": "event", "category": ["network"], "type": ["denied"], "dataset": "proje-respond", "action": "block-ip", "reason": text}})
    api("POST", "/wazuh-active-responses/_doc", {
        "@timestamp": now, "event": {"doc_id": doc, "index": "wazuh-events-v5-security"}, "wazuh": {"agent": a, "active_response": {
            "name": "block-ip", "type": "stateful", "stateful_timeout": minutes * 60, "executable": "block-ip", "location": "local",
            "extra_arguments": None, "agent_id": None}}})
    print(f"{text}: sent, NOT confirmed (the manager gets no result back). On {agent}, within a minute:\n"
          f"  grep block-ip {OSSEC}/logs/active-responses.log\n"
          "  'successfully blocked' = done; 'firewall methods failed' or 'Command failed' = nothing is blocked")


def with_allowlist(conf):
    """ossec.conf with exactly the entries of ALLOW added that are missing."""
    head, tag, tail = conf.partition("<active-response>")
    body, end, rest = tail.partition("</active-response>")
    if not tag or not end:
        sys.exit("no <active-response> in ossec.conf")
    new = "".join(f"  <allowlist>{n}</allowlist>\n  " for n in ALLOW if f"<allowlist>{n}</allowlist>" not in body)
    return head + tag + body + new + end + rest


def install():
    exe, conf = OSSEC / "active-response/bin/quarantine", OSSEC / "etc/ossec.conf"
    src = HERE / "quarantine"
    if not src.exists():
        sys.exit("copy the repo's agent-setup/quarantine to this directory first")
    subprocess.run([sys.executable, "-B", src, "--selftest"], check=True)
    subprocess.run(["install", "-o", "root", "-g", "wazuh", "-m", "750", src, exe], check=True)
    old = conf.read_text()
    new = with_allowlist(old)
    if new == old:
        return print("quarantine installed, allowlist was there")
    shutil.copy2(conf, saved := conf.with_name(f"ossec.conf.bak-{time.strftime('%Y%m%d%H%M%S')}"))
    conf.write_text(new)      # keeps owner and mode
    if subprocess.run([OSSEC / "bin/wazuh-execd", "-t"]).returncode:
        conf.write_text(old)
        sys.exit("wazuh-execd refuses the new ossec.conf, old one put back")
    subprocess.run(["systemctl", "restart", "wazuh-agent"], check=True)
    print(f"quarantine and allowlist installed, agent restarted (before: {saved})")


def selftest():
    for ip in ("192.168.1.131", "127.0.0.1", "::1", "172.19.0.4", "10.42.0.9", "0.0.0.0", "::ffff:192.168.1.130", "224.0.0.1"):
        assert protected(ip), ip
    for ip in ("203.0.113.5", "8.8.8.8", "192.168.2.1", "2001:db8::1"):
        assert not protected(ip), ip
    assert [gets_responses(v) for v in ("Wazuh v4.14.9", "v4.14.9", "", "Wazuh v5.0.0", "v5.0.0", "v10.1.0")] == [False] * 3 + [True] * 3   # index and API spelling
    conf = "<a>\n  <active-response>\n    <disabled>no</disabled>\n  </active-response>\n</a>\n"
    once = with_allowlist(conf)
    assert once.count("<allowlist>") == len(ALLOW) and with_allowlist(once) == once
    assert once.endswith("::/10</allowlist>\n  </active-response>\n</a>\n"), once
    print("respond selftest ok")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["block"] and len(args) in (3, 4):
        block(*args[1:])
    elif len(args) == 1 and args[0] in ("setup", "install", "selftest"):
        globals()[args[0]]()
    else:
        sys.exit(__doc__)
