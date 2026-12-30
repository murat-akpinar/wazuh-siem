#!/usr/bin/env python3
"""Backup of the 5.0 stack, as root on the docker host, nothing is stopped (cron: see setup.sh).

  backup.py                   manager-<stamp>.tgz, config-<stamp>.tgz and indexer snapshot <stamp>
  backup.py verify [stamp]    opens the backup in throw-away places: archives in a container without volumes and
                              a temporary directory, every findings/dashboards index under restoretest-* (removed again)
  backup.py restore <stamp>   puts the MANAGER back (agents, keys, groups, API users); it is down for a minute

In $BACKUP_DIR (/var/backups/wazuh5), the last $KEEP (7), mode 700: agent keys and passwords are inside.
manager   /etc/wazuh-manager, API configuration, databases copied with SQLite's backup API (they are in use)
config    this directory: certificates, passwords, rules, lists, worker.db (same way: WAL)
indexer   findings, inventory, CVE results, dashboards, detectors, monitors, content; incremental
Left out: the CVE feed (12 GB) and the threat feeds, downloaded again; raw events: they would need their own size
again on this same disk, and the worker keeps the 30-day history it needs in worker.db; the users of the indexer
(.opendistro_security: admin certificate only), setup.sh makes them again from config/credentials.

Everything lost: give the new machine the old address (agents and certificates know it), bring $BACKUP_DIR back, then
  mkdir ~/wazuh5 && sudo tar xzpf /var/backups/wazuh5/config-<stamp>.tgz --numeric-owner -C ~/wazuh5
  cd ~/wazuh5 && HOST_IP=<address> RESTORE=<stamp> bash setup.sh      (RESTORE: agents before the ports open)
(--numeric-owner: the certificates belong to group 101 of the images, by name it becomes whatever docker's group is there.)
setup.sh loads rules, dashboards and monitors from the files. Findings: docker compose stop wazuh.worker, then per category
  DELETE /_data_stream/wazuh-findings-v5-security      (the new, empty one)
  POST /_snapshot/backup/<stamp>/_restore {"indices": "wazuh-findings-v5-security*,.ds-wazuh-findings-v5-security-*", "include_global_state": false}
and docker compose start wazuh.worker. Changes made in the dashboard UI: the same with DELETE /.kibana_1 and "indices": ".kibana_1".
Both names: the security plugin only knows the .ds- index (404/403 without it), and without the stream's own name the
index comes back outside its data stream. The retention policy attaches itself within minutes.
Copy $BACKUP_DIR to another machine (scripts/backup-pull.sh): this one shares its disk with what it backs up.
"""
import os, re, shutil, sqlite3, subprocess, sys, tarfile, tempfile, time
from pathlib import Path

import content
from content import api

HERE = content.HERE
OUT = Path(os.environ.get("BACKUP_DIR", "/var/backups/wazuh5"))
KEEP = int(os.environ.get("KEEP", 7))
MIN_FREE = 5 * 2**30
SNAP = "/_snapshot/backup"
INDICES = ("*,-wazuh-events-*,-.ds-wazuh-events-*,-wazuh-metrics-*,-.ds-wazuh-metrics-*,-wazuh-threatintel-enrichments*,"
           "-.wazuh-threatintel-vulnerabilities*,-.opendistro_security,-restoretest-*")
PYTHON = "/var/wazuh-manager/framework/python/bin/python3"

# run by the python of the manager image (it has no tar)
PACK = r"""
import io, os, sqlite3, sys, tarfile, tempfile
B = "/var/wazuh-manager/"
dbs = [B + "queue/db/global.db", B + "api/configuration/security/rbac.db"]
def pick(m):
    n = "/" + m.name
    return None if n.startswith(tuple(dbs)) or not (m.isfile() or m.isdir() or m.issym()) else m
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as tar:
    for p in ("/etc/wazuh-manager", B + "api/configuration", B + "var/multigroups", B + "queue/rids", B + "queue/keystore",
              B + "queue/agents-timestamp"):
        tar.add(p, filter=pick)
    for p in dbs:
        with tempfile.NamedTemporaryFile() as f:
            new = sqlite3.connect(f.name)
            sqlite3.connect("file:" + p + "?mode=ro", uri=True).backup(new)
            new.close()
            m, st = tar.gettarinfo(f.name, p), os.stat(p)
            m.uid, m.gid, m.mode, m.uname, m.gname = st.st_uid, st.st_gid, st.st_mode & 0o7777, "", ""
            tar.addfile(m, open(f.name, "rb"))
"""
UNPACK = r"""
import os, sqlite3, sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as tar:
    # our own archive. Not filter="tar": it drops group write, and the manager refuses to start with /etc/wazuh-manager 0750
    tar.extractall("/", filter="fully_trusted", numeric_owner=True)
    bad = [m.name for m in tar.getmembers() if not m.issym() and os.stat("/" + m.name).st_mode & 0o7777 != m.mode]
    assert not bad, bad
db = sqlite3.connect("/var/wazuh-manager/queue/db/global.db")
for p in ("queue/db/global.db", "api/configuration/security/rbac.db"):
    assert sqlite3.connect("/var/wazuh-manager/" + p).execute("PRAGMA integrity_check").fetchone()[0] == "ok", p
agents = {f"{i:03d} {n}" for i, n in db.execute("SELECT id, name FROM agent WHERE id > 0")}
keys = {" ".join(l.split()[:2]) for l in open("/etc/wazuh-manager/client.keys") if l.split()[1][0] not in "!#"}
assert keys <= agents and bool(keys) == bool(agents), (keys, agents)   # both empty: no agent enrolled yet
print("manager: databases ok, agents " + (", ".join(sorted(keys)) or "none"))
"""


def run(*cmd, **more):
    return subprocess.run(cmd, check=True, cwd=HERE, **more)


def manager():
    out = run("docker", "compose", "ps", "-aq", "wazuh.manager", capture_output=True, text=True).stdout.strip()
    return out or sys.exit("no manager container")


def image():
    return run("docker", "inspect", "-f", "{{.Config.Image}}", manager(), capture_output=True, text=True).stdout.strip()


def repository():
    api("PUT", SNAP, {"type": "fs", "settings": {"location": "/var/lib/wazuh-indexer/backup", "compress": True}})


def snapshots():
    """Finished ones, oldest first."""
    return [s["snapshot"] for s in api("GET", SNAP + "/_all")["snapshots"] if s["state"] == "SUCCESS"]


def expired(complete):
    """Everything older than this stamp goes; None: nothing yet."""
    return sorted(complete)[-KEEP] if len(complete) > KEEP else None


def backup():
    if shutil.disk_usage(OUT).free < MIN_FREE:
        sys.exit(f"less than {MIN_FREE >> 30} GB free, no backup")
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    for name in ("manager", "config"):      # .part: a broken run never looks like a backup
        part = OUT / f"{name}-{stamp}.part"
        with open(part, "wb") as f:
            if name == "manager":
                run("docker", "exec", "-u", "0", manager(), PYTHON, "-B", "-c", PACK, stdout=f)
            else:
                pack_config(f)
        part.rename(part.with_suffix(".tgz"))
        print(f"{name}: {part.with_suffix('.tgz')} ({part.with_suffix('.tgz').stat().st_size >> 10} KB)")
    repository()
    api("PUT", f"{SNAP}/{stamp}", {"indices": INDICES, "include_global_state": False})
    for _ in range(720):
        s = api("GET", f"{SNAP}/{stamp}")["snapshots"][0]
        if s["state"] != "IN_PROGRESS":
            break
        time.sleep(5)
    if s["state"] != "SUCCESS":
        sys.exit(f"indexer snapshot {stamp}: {s['state']} {str(s.get('failures'))[:500]}")
    print(f"indexer: snapshot {stamp}, {s['shards']['successful']} indices")
    # only here, after all three parts are done: a broken run deletes nothing. What counts is complete backups, so
    # the leftovers of broken runs never push a good one out
    complete = [s for s in snapshots() if all((OUT / f"{name}-{s}.tgz").exists() for name in ("manager", "config"))]
    if gone := expired(complete):
        for old in snapshots():
            if old < gone:
                api("DELETE", f"{SNAP}/{old}")
        for old in OUT.glob("*-*.tgz"):
            if old.stem.split("-", 1)[1] < gone:
                old.unlink()
    for left in OUT.glob("*.part"):
        left.unlink()
    print(f"all backups: {sum(f.stat().st_size for f in OUT.rglob('*') if f.is_file()) >> 20} MB")


def pack_config(f):
    skip = re.compile(r"\./(\.tools|worker-data|tests4|lists/cache)(/|$)|.*/__pycache__(/|$)")
    with tarfile.open(fileobj=f, mode="w|gz") as tar, tempfile.NamedTemporaryFile() as copy:
        tar.add(HERE, "./", filter=lambda m: None if skip.match(m.name if m.name.startswith("./") else "./" + m.name) else m)
        new = sqlite3.connect(copy.name)
        sqlite3.connect(HERE / "worker-data/worker.db").backup(new)
        new.close()
        m = tar.gettarinfo(copy.name, "worker-data/worker.db")
        m.uid, m.gid, m.mode, m.uname, m.gname = HERE.stat().st_uid, HERE.stat().st_gid, 0o644, "", ""
        tar.addfile(m, open(copy.name, "rb"))


def pick(stamp):
    done = snapshots()
    stamp = stamp or (done or sys.exit("no backup yet"))[-1]
    if stamp not in done:
        sys.exit(f"no snapshot {stamp}")
    return stamp


def verify(stamp=None):
    repository()
    stamp = pick(stamp)
    with open(OUT / f"manager-{stamp}.tgz", "rb") as f:
        run("docker", "run", "--rm", "-i", "-u", "0", "--network", "none", "--entrypoint", PYTHON, image(), "-B", "-c", UNPACK, stdin=f)
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(OUT / f"config-{stamp}.tgz") as tar:
            tar.extractall(d, filter="tar")
        db = sqlite3.connect(f"{d}/worker-data/worker.db")
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        n = {t: db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("act", "sent", "kv")}
        for need in ("config/credentials/indexer.env", "config/wazuh_manager/certs", "rules/worker.yml", "docker-compose.yml"):
            assert Path(d, need).exists(), need
        print(f"config: worker.db ok {n}, passwords, certificates and rules there")
    api("DELETE", "/restoretest-*?expand_wildcards=all")
    have = [i for i in api("GET", f"{SNAP}/{stamp}")["snapshots"][0]["indices"]
            if i.startswith((".ds-wazuh-findings-", ".kibana_", "wazuh-states-vulnerabilities", ".opendistro-alerting-config"))]
    try:
        api("POST", f"{SNAP}/{stamp}/_restore?wait_for_completion=true", {"indices": ",".join(have), "include_global_state": False, "include_aliases": False,
            "rename_pattern": r"^\.?(.+)$", "rename_replacement": "restoretest-$1",
            "ignore_index_settings": ["index.hidden", "index.plugins.index_state_management.policy_id"]})
        for i in have:
            new = "restoretest-" + i.removeprefix(".")
            api("GET", f"/_cluster/health/{new}?wait_for_status=yellow&timeout=50s")
            live = "" if i.startswith(".opendistro") else f", {api('GET', f'/{i}/_count')['count']} live now"   # system index: reads 0
            print(f"indexer: {i}: {api('GET', f'/{new}/_count')['count']} documents restored{live}")
    finally:
        api("DELETE", "/restoretest-*?expand_wildcards=all")
    print(f"backup {stamp} can be restored")


def restore(stamp):
    f = OUT / f"manager-{stamp}.tgz"
    with open(f, "rb") as data:
        img, mgr = image(), manager()
        run("docker", "compose", "stop", "-t", "60", "wazuh.manager")
        try:
            run("docker", "run", "--rm", "-i", "-u", "0", "--volumes-from", mgr, "--entrypoint", PYTHON, img, "-B", "-c", UNPACK, stdin=data)
        finally:
            run("docker", "compose", "up", "-d", "--force-recreate", "wazuh.manager")


if __name__ == "__main__":
    os.umask(0o077)
    assert expired([f"{i:02}" for i in range(KEEP)]) is None and expired([f"{i:02}" for i in range(KEEP + 2)]) == "02"
    if sys.argv[1:] == []:
        backup()
    elif sys.argv[1] == "verify" and len(sys.argv) < 4:
        verify(*sys.argv[2:])
    elif sys.argv[1] == "restore" and len(sys.argv) == 3:
        restore(sys.argv[2])
    else:
        sys.exit(__doc__)
