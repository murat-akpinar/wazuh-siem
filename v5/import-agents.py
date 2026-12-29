#!/usr/bin/env python3
"""Moves agents of a 4.x manager into the 5.0 manager: IDs, keys, group membership and the shared
folders of their groups. The endpoints need no change, their old key keeps working.

  sudo python3 import-agents.py /var/backups/wazuh/manager-<date>.tgz

The backup is only read. Run it BEFORE 1514/1515 are reachable: a 4.x agent that finds only 1515
open first asks for a new identity. Safe to repeat: agents and groups that exist are left alone.
"""
import io, json, sqlite3, ssl, subprocess, sys, tarfile, tempfile, time, urllib.error, urllib.request
from base64 import b64encode
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "https://127.0.0.1:55001"
SHARED = "var/ossec/etc/shared/"
TLS = ssl.create_default_context(cafile=HERE / "config/root-ca.pem")


def api(method, path, auth, body=None):
    r = urllib.request.Request(API + path, json.dumps(body).encode() if body else None,
                               {"Authorization": auth, "Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(r, context=TLS) as f:
            answer = json.load(f)
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path.split('?')[0]} -> {e.code}: {e.read().decode()[:300]}")
    if answer.get("error"):
        sys.exit(f"{method} {path.split('?')[0]}: {answer.get('message')} {answer.get('data', {}).get('failed_items')}")
    return answer.get("data")


def token():
    env = dict(l.split("=", 1) for l in (HERE / "config/credentials/manager.env").read_text().splitlines() if "=" in l)
    return "Bearer " + api("POST", "/security/user/authenticate",
                           "Basic " + b64encode(f"wazuh:{env['WAZUH_MANAGER_API_PASSWORD']}".encode()).decode())["token"]


def main(backup):
    with tarfile.open(backup) as tar:
        keys = [l.split() for l in tar.extractfile("var/ossec/etc/client.keys").read().decode().splitlines()]
        keys = [k for k in keys if len(k) == 4 and k[1][0] not in "!#"]  # "!name" = removed agent
        with tempfile.NamedTemporaryFile() as db:
            db.write(tar.extractfile("var/ossec/queue/db/global.db").read())
            db.flush()
            groups = {f"{i:03d}": (g or "default").split(",") for i, g in
                      sqlite3.connect(db.name).execute('select id, "group" from agent where id > 0')}
        auth = token()
        have = {g["name"] for g in api("GET", "/groups?limit=1000", auth)["affected_items"]}
        want = {g for i, *_ in keys for g in groups[i]} - have
        # Folders go in byte for byte (the API would re-format agent.conf): 4.x agents then see an
        # unchanged checksum and do not reload. ar.conf is only used for that comparison.
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as new:
            for m in tar.getmembers():
                name = m.name.removeprefix(SHARED)
                if name == m.name or name.endswith("merged.mg"):
                    continue
                if name.split("/")[0].rstrip("/") in want or name == "ar.conf":
                    m.name, m.mode = name, 0o770 if m.isdir() else 0o660
                    new.addfile(m, tar.extractfile(m) if m.isfile() else None)
    # as the service user (a folder it cannot open is dropped from the group list); the image has no tar
    subprocess.run(["docker", "compose", "exec", "-T", "-u", "wazuh-manager", "wazuh.manager",
                    "/var/wazuh-manager/framework/python/bin/python3", "-c",
                    "import sys, tarfile; tarfile.open(fileobj=sys.stdin.buffer, mode='r|')"
                    ".extractall('/etc/wazuh-manager/shared', filter='data')"],
                   input=out.getvalue(), cwd=HERE, check=True)
    for _ in range(60):
        if not want - {g["name"] for g in api("GET", "/groups?limit=1000", auth)["affected_items"]}:
            break
        time.sleep(1)
    present = {a["id"]: a["name"] for a in api("GET", "/agents?select=id,name&limit=10000", auth)["affected_items"]}
    for i, name, ip, key in keys:
        if i in present:
            if present[i] != name:
                sys.exit(f"ID {i} belongs to {present[i]}, not to {name}: remove that agent first")
            print(f"= {i} {name}")
            continue
        api("POST", "/agents/insert", auth, {"id": i, "name": name, "ip": ip, "key": key})
        for n, g in enumerate(groups[i]):
            if (n, g) != (0, "default"):  # a new agent is in default; the first group replaces it
                api("PUT", f"/agents/{i}/group/{g}" + ("" if n else "?force_single_group=true"), auth)
        print(f"+ {i} {name} ({', '.join(groups[i])})")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
