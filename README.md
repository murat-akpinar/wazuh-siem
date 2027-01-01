# Wazuh SIEM customizations

[![License: GPL v2](https://img.shields.io/badge/license-GPL%20v2-1a1a1a?style=flat-square&labelColor=1a1a1a&color=8a6f3a)](LICENSE)
[![Built with Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-1a1a1a?style=flat-square&labelColor=1a1a1a&color=d8b66b)](https://claude.com/claude-code)
[![Status](https://img.shields.io/badge/status-active-1a1a1a?style=flat-square&labelColor=1a1a1a&color=4a9e6b)](https://github.com/murat-akpinar/wazuh-siem)
[![Wazuh](https://img.shields.io/badge/Wazuh-5.0-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3595f9)](https://wazuh.com)
[![Docker](https://img.shields.io/badge/Docker-compose-1a1a1a?style=flat-square&labelColor=1a1a1a&color=2496ed&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Python](https://img.shields.io/badge/Python-3-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3776ab&logo=python&logoColor=white)](https://www.python.org)

[Türkçe](README_TR.md)

A layer on top of the official Wazuh Docker stack (5.0 in `v5/`, 4.14.9 before that) that **turns a pile of alerts into incidents a SOC can actually work**: custom detection rules, correlation, FIM rules and a QRadar-style **offense engine**. Wazuh source code is untouched; everything is added as configuration on top of the official images.

## Wazuh 5.0 (`v5/`)
Since 2026-12-29 the project runs on **Wazuh 5.0.0**; everything for it is in `v5/`. 5.0 has no XML rules, no integrations and no scripts on the manager, so the detections were rebuilt: the rule IDs, what they detect and the offense logic are the ones of the table below, the way they run is new. **The sections after this one describe the 4.14 stack** (`manager/`, `config/`, `scripts/`), which stays in the repo.

| In 4.14 | In 5.0 |
|---|---|
| XML rules in the image | Sigma rules in `v5/rules/*.yml`, loaded by `content.py`. The old ID is a tag: search `wazuh.rule.tags:"wazuh4.r119953"` |
| Level 0–15 | informational (0–3), low (4–6), medium (7–9), high (10–13), critical (14+) |
| Integrations and wodles (offense, UEBA, lateral movement, KEV, health, blocklist) | One container, `worker.py`. It reads events and findings and writes its results back as events, which `rules/worker.yml` turns into findings |
| Anomaly detection plugin (not in 5.0) | `worker.py`: volume per server against its own last 14 days, silent until 2 days of history exist |
| `wazuh-alerts-*`, `wazuh-archives-*` | `wazuh-findings-v5-*` (kept 90 days), `wazuh-events-v5-*` (kept 10 to 12 days, 6 GB at most) |
| Level-0 rules against noise | One filter, `filter/known-noise/0` in `rules/core.yml`, and exclusions in the rules |

### Install
Docker Engine with the Compose plugin, `python3-yaml`, 8 GB RAM and 40 GB disk (the CVE feed alone takes about 12 GB). From the repo on the server:
```sh
cd v5
HOST_IP=<address the agents dial> bash setup.sh
```
It makes certificates and passwords, starts the stack, loads rules, monitors, response channels and dashboards, installs the cron jobs (backup 02:15 UTC, disk guard) and makes a first backup. To take over the agents of a 4.14 manager add `BACKUP=/var/backups/wazuh/manager-<date>.tgz`. Dashboard: `https://<server>`, user `admin`, password in `config/credentials/indexer.env` (root and owner only, not in git).

Passwords: to **see** the dashboard's (user `admin`), the text after `=`:
```sh
sudo grep ADMIN config/credentials/indexer.env
```
To **change** it, use the image's tool. It never shows the current password: every run sets a new one, prints it once and prints the `sed` line that writes it into the file. Without that line and the restart the worker stops making offenses and the backup fails (editing only the file changes nothing on a started stack):
```sh
docker compose exec wazuh.indexer /password-tool.sh --user admin     # own password: printf '%s\n' '<password>' | docker compose exec -T wazuh.indexer /password-tool.sh --user admin --stdin
# run the printed sed line, then:
docker compose restart wazuh.worker                                  # it keeps the old file until then: every job fails with 401
```
`content.py`, `backup.py`, `monitors.py`, `dashboards.py`, `~/q5` and `~/d5` read the file at each run and need nothing. Rules: 12 to 64 characters with a lowercase and an uppercase letter, a digit and one of `. , _ + : @ % ^ = ~ -`. Measured on the local stack (2026-12-30): rule test, dashboard login and worker fine afterwards. The other accounts (`kibanaserver`, `wazuh-manager`, and the API's on `wazuh.manager`) go the same way and print more commands; not tried here.

Agents: 4.14 agents keep working through 1514. `HOST_IP=... bash upgrade-agent.sh` upgrades the Debian/Ubuntu agent of the server itself to 5.0, with `AGENT=root@<host>` the one of another machine over ssh (root or passwordless sudo); there is no way back to 4.14. Tried on containers without auditd (2026-12-30): ID, name, groups and the local `ossec.conf` are kept, about 2 minutes of log lines are lost, quarantine works; an IP block needs `iptables` there and the right to use it. Done the same day on two real LXC machines (systemd, no auditd): quarantine works and a 1-minute IP block was set and undone. `AGENT=` needs an ssh login from the server to that machine; it stops at its first step, with nothing changed, where the server has no key for it (`DisableForwarding yes` in sshd also stops a forwarded one). Command monitoring needs `agent-setup/linux-audit.rules` as [below](#setup-414).

| Port | Who |
|---|---|
| 1517/tcp | 5.0 agents |
| 1514, 1515/tcp | 4.14 agents: events, enrollment |
| 443/tcp | dashboard |
| 55001, 9201/tcp | manager API and indexer, on loopback only |

### Update
Edit in the repo, then:
```sh
rsync -a --exclude __pycache__ v5/ ubuntu:wazuh5/        # never --delete: passwords and state exist only there
rsync -a manager/integrations/ ubuntu:wazuh5/integrations/ && rsync -a tests/ ubuntu:wazuh5/tests4/
ssh ubuntu 'cd wazuh5 && python3 content.py deploy && python3 content.py test && python3 content.py promote-custom'
ssh ubuntu 'cd wazuh5 && docker compose restart wazuh.worker'     # after a change of worker.py, content.py or integrations/
```
`deploy` fills the test space, `test` replays every sample log there (`tests/`, `v5/tests/`), `promote-custom` makes it live. The noise filter is the exception: `deploy` puts it live at once. `python3 monitors.py`, `respond.py setup` and `dashboards.py load` update the rest. `python3 -B tests/e2e.py` checks the live chain in about 5 minutes: harmless web, SSH, command and file traces → event → finding → offense → quarantine → monitor → dashboard. It raises real alerts.

### Backup and restore
```sh
sudo python3 -B backup.py                    # manager, configuration, indexer snapshot -> /var/backups/wazuh5, last 7
sudo python3 -B backup.py verify             # opens the newest one in throw-away places and counts what came back
sudo python3 -B backup.py restore <stamp>    # puts the manager back
```
Raw events are not in it. New machine: unpack the configuration, then `HOST_IP=<old address> RESTORE=<stamp> bash setup.sh`, which puts the agents' keys back before the agent ports open. The exact commands, and those for findings and dashboards, are at the top of `backup.py`. The backup lies on the same disk: copy it to another machine every night with `scripts/backup-pull.sh` (setup at its top).

### Quarantine and IP block
- 119940 (hash on the project list in `rules/ioc.yml`) moves the file to `/var/ossec/quarantine` on its own, two to three minutes after it was written. Nothing is deleted. Result: 119941 or 119942.
- `python3 respond.py block <agent> <IP> [minutes]` asks the agent to block an address; the agent undoes it when the time is over. No result comes back: whether it was applied is in the agent's `active-responses.log`. Local networks are on an allowlist. No rule blocks an address on its own.
- Both need a 5.0 agent, and once `sudo python3 -B respond.py install` on it (`upgrade-agent.sh` does that).

### Network (Suricata)
Suricata listens on a server's interface and writes alerts, connections (source, destination, port, bytes), DNS queries and TLS names; the Wazuh agent of that server sends them. It blocks nothing, and it sees only the traffic of the machine it runs on. Needs Docker and about 600 MB RAM:
```sh
sudo bash agent-setup/suricata/install.sh <interface>      # image, rules (ET Open, renewed every night), log rotation, agent
```
| ID | Level | What |
|---|---|---|
| nine stock rules | by category | Suricata's signatures: exploit, C2, malware, scan, leak |
| 119973 | high | The answer of a server shows that an attack worked (`ATTACK_RESPONSE`; stock: informational) |
| 119974 | high | A server of ours connects to an address on the blocklist |
| 119975 | medium | It connects to a usual port of reverse shells, miners or IRC (4444, 1337, 3333…) |
| 119976 / 119977 | medium / high | 20 or more TCP ports of one address tried in 10 minutes, from outside / by a server of ours |

They count for the offense of the address on the other side, also when our server is the source of the packet. Except `ET SCAN Potential SSH Scan`: it only counts connections to port 22, an admin's own too, so it stays a finding but is no sign of an attacker (119914) and scores nothing. A server whose Suricata goes silent raises 119917; one whose rules were not renewed for 3 days raises 119916 (`update-rules.sh`, nightly; why: `journalctl -t suricata-rules`). An installation from before 2026-12-31 needs `install.sh` once more, or 119916 comes after 3 days.

### Source IP of commands and file changes
| ID | Level | What |
|---|---|---|
| 119978 / 119979 | low | The source IP behind a medium+ alert on a command or file, which carries none itself. 119978: from the audit session of the command, certain, also after `sudo`. 119979: candidate, the addresses that user logged in from in the day before (file changes have no session number). Needs auditd / whodata; nothing for cron and services |

### Container images (Trivy)
`agent-setup/trivy-scan` scans the images of the running containers every night and writes one line per HIGH/CRITICAL CVE, already compared with CISA KEV; the Wazuh agent of that server sends them. On each Docker host (needs [Trivy](https://trivy.dev/latest/getting-started/installation/)):
```sh
sudo install -m 755 agent-setup/trivy-scan /usr/local/sbin/
echo '30 3 * * * root /usr/local/sbin/trivy-scan' | sudo tee /etc/cron.d/trivy-scan
```
Then add this to `/var/ossec/etc/ossec.conf` and restart the agent (the shared `linux` group taken over from 4.14 has the same block; not tried whether a 5.0 agent reads it from there):
```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/trivy/findings.json</location>
    <only-future-events>no</only-future-events>
  </localfile>
</ossec_config>
```
| ID | Level | What |
|---|---|---|
| 119991 / 119992 | high / low | Critical / high CVE in a container image |
| 119993 | high | The CVE is in CISA KEV (instead of the two above) |
| 119994 | high | A container image could not be scanned: its CVEs are unknown, not zero |
| 119995 | medium | `trivy-scan` could not load the KEV list: whether the CVEs of that run are actively exploited is unknown |
| 119916 | high | No scan for 30 hours, or a server runs Docker and was never scanned (`trivy-scan` ends every run with a line, also without findings) |

They do not count for an offense. 119993 is in the KEV panels and in `wazuh-kev`; 119991 does not raise `wazuh-critical-alerts`, as in 4.14. The version that repairs it is in `event.reason`, "used by ransomware" in `vulnerability.category`. Every finding comes again each day until the image is replaced.

### Dashboards and monitors
12 dashboards, `SOC Overview` is the home screen: SOC Overview, SOC Triage, MITRE ATT&CK, Authentication, Commands, FIM, SCA, Vulnerabilities, Web traffic, Network, Threat Hunting, SIEM Health. They are made by `dashboards.py`; `load` replaces changes made in the UI, `check` runs the query of every panel. Monitors (Alerting): `wazuh-offenses`, `wazuh-critical-alerts` (critical, or high from a project rule), `wazuh-kev`, `wazuh-anomalies`, `wazuh-worker-silent`, `wazuh-quarantine`. No notification channel is set.

### Known gaps
- Recovery on a new machine (`RESTORE=`) was rehearsed with empty volumes in Docker and one 5.0 agent that kept running (2026-12-30), not on real hardware and not with 4.14 agents. Taking over 4.14 agents with `BACKUP=` was not repeated there.
- About 1% of the commands arrive in pieces, because the kernel mixes the audit records of two processes line by line and the agent joins only neighbouring lines. A rule that needs program and arguments misses those; the reverse shell rules 119956 and 119963 also match the piece with the arguments.
- FIM can hash a file that is written slowly while it is still empty; 119940 then misses it until the next scan (12 h). The same goes for a file written in the first seconds after an agent start, before its live watch is on.
- 4.14 agents get no quarantine and no block. In LXC there is no auditd: no command rules, no "who changed it".
- Network: TCP scans only (UDP is left to the signatures), and not one port tried on many hosts. The content of encrypted traffic is not seen.
- Container images: when `trivy-scan` cannot load the KEV list (CISA's copy on GitHub) it keeps no older copy: 119995 instead of 119993 that day, the CVE comes as 119991 or 119992 with `cisa-kev-unknown` in `vulnerability.category`. The images have their own section at the bottom of the `Vulnerabilities` board: CVEs per image, images that could not be scanned, KEV.
- Not ported: VirusTotal. Known hashes are caught by the project list (119940) only.
- Stock rules cannot be edited or switched off one by one. "Sudo command targeting a persistence path" also fires on a long `bash -c` line that only reads `/etc/cron.d`; the offense score ignores those, the finding stays.

## Why?

Out of the box, Wazuh produces a lot of alerts but doesn't tell a story on its own:

- **Alert flood.** We measured ~6000 alerts in 24 hours in a lab; 86% of them were command logs generated by Wazuh's own scans. Real attacks get lost in that noise.
- **Disconnected events.** Brute force from an IP, then a successful login, then an `authorized_keys` change: three separate rows in Wazuh. The analyst has to piece the attack together by hand.
- **Manual changes get lost.** Editing rules inside a container can't be reproduced on a rebuild, an upgrade or another server. A broken rule stops analysisd from starting, and you only find out in production.
- **Blind spots.** The default setup doesn't see executed commands, obfuscated (base64) commands, known malicious file hashes or scripts dropped into web directories.

## Goals

1. **Fewer, meaningful alerts:** analysts look at **offenses** scored per entity (IP / user / host), not at individual alerts.
2. **SIEM as code:** all rules, lists, agent groups and settings live in git. `docker compose build` gives the same result anywhere.
3. **Broken rules never ship:** the build validates rules; if there's an error, no image is produced.
4. **Tested detections:** every rule has a sample log and an expected ID; regression runs with one command.

## Differences from stock Wazuh

| Feature | Stock Wazuh (wazuh-docker) | This project |
|---|---|---|
| Alert grouping | Every alert is a separate row | **Offenses** scored per entity (QRadar-style) |
| Correlation | Limited in the stock ruleset | Brute force → successful login, login from blocklisted IP |
| Command monitoring | None (auditd must be set up separately) | Ready auditd rules + base64/obfuscated command detection |
| Malicious hashes | None | Hash matching via CDB list |
| FIM | Generic file-change alerts | Dedicated rules for webshells, `authorized_keys`, `hosts` |
| Rule management | Manual edits inside the container | In git; baked into the image, applied on every start |
| Rule validation | Errors show up when analysisd starts | At build time; a broken rule produces no image |
| Tests | None | wazuh-logtest regression via `scripts/test.sh` |
| Agent groups | Created by hand | `linux` / `windows` groups shipped from the repo |
| Retention | Unlimited (disk fills up) | 90-day ISM policy |
| Wazuh source code | — | Unchanged; upgrading is one line in `.env` |

## What it does

### Offense engine (`manager/integrations/custom-offense`)
Every alert of level ≥ 7 reaches the engine through Wazuh's integratord. The engine:
- Links the alert to its **entities** (source IP, user, agent) and normalizes user and IP names (`DOMAIN\user`, `user@domain`, `::ffff:` etc.).
- Computes a **score** per entity over a 1-hour sliding window: the highest level of each distinct rule plus a bonus for every extra MITRE tactic. The same rule repeating doesn't inflate the score.
- Opens an offense when the score reaches the threshold (40) with at least 2 distinct rules. The offense is sent back into Wazuh as an event and becomes a medium / high / critical alert via rules **119901–119903**.
- Doesn't re-open an offense for the same entity, but **escalates** it if the score doubles. If one alert pushes several entities over the threshold, they're merged into a single offense.

Uses only the Python standard library and SQLite, no extra dependencies. Settings are at the top of the file.

### Rules (ID block 119900–119999)
| ID | Detects |
|---|---|
| 119901–119903 | Offense (medium / high / critical) |
| 119910 | Successful SSH login after brute force |
| 119911 | Successful login from a blocklisted IP (`lists/blocklist-ip`) |
| 119912 | Web request from a blocklisted IP. `lists/blocklist-ip` is refreshed every 6 h by `integrations/blocklist-update` (blocklist.de attackers, Spamhaus DROP, abuse.ch Feodo C2; ~35k keys) with a ruleset reload, no restart. Add your own lines as `ip:any-note` (or `a.b.c.:note` for a /24); lines whose value starts with `feed:` are replaced on every run |
| 119913 | Successful login after a successful web attack (31106) from the same IP, 10 min |
| 119914 | Successful login from an IP that attacked any server in the last 30 days (web attack, scan, failed logins; a plain 4xx response, stock 31101, does not count); `integrations/slow-correlation`, hourly |
| 119915 / 119916 / 119917 | SIEM self-check, `integrations/siem-health` hourly: canary (3) must reach `wazuh-alerts-*` by the next run; any failed check (12): canary missing, offense DB corrupt, anomaly results without 119920/119921 alerts, no anomaly detector RUNNING 12 h after start; 119917 (12, routed to the agent): auditd silent for 1 h while the agent still sends other logs; 119964 (12, routed to the agent): agent sent nothing for 1 h after reporting in the last 24 h (stopped, killed or cut off; its own `systemctl stop` never arrives) |
| 119918 / 119919 | Lateral movement (`integrations/ueba-check`): login whose source IP is another monitored server's own address (syscollector network inventory, container bridges ignored) (5); the source server raised an offense or a level ≥ 12 alert in the last 24 h (13, pivot from a compromised host) |
| 119920 / 119921 | Anomaly on a server (detector grade > 0.7 / ≥ 0.9), from `integrations/anomaly-check` |
| 119922 / 119923 / 119924 | Unusual remote login vs. the user's last 30 days (`integrations/ueba-check`): new host or hour (5) / new source IP (8, feeds offense) / new IP plus another deviation (10) |
| 119930 | Script file added to a web directory (webshell): `.php` and `.php5`-like, `.phtml`, `.phar`, `.jsp(x)`, `.asp(x)`, `.ashx`, `.cgi`, `.pl`, `.py` |
| 119931 | `authorized_keys` changed (persistence); `/root/.ssh` and every `/home/*/.ssh` are watched with `report_changes`, so the alert shows the key that was added |
| 119932 | `hosts` file changed |
| 119933 | Binary in `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin` added/changed by something other than the package manager (whodata process ≠ dpkg/rpm/dnf) |
| 119934 | `/etc/ld.so.preload` written (13, library preload rootkit) |
| 119935 | sudoers / `sudoers.d` changed, not by the package manager (12) |
| 119936 | `/etc/passwd`, `shadow`, `group`, `gshadow` written directly, not by an account tool (`useradd`, `passwd`...) or the package manager (12) |
| 119937 | Cron (`/etc/cron*`, `/var/spool/cron`) or systemd unit in `/etc/systemd/system` written, not by the package manager (10) |
| 119938 | PAM (`/etc/pam.d`) or login shell config (`profile`, `profile.d`, `bashrc`, `environment`) changed (10) |
| 119939 | Ransomware decoy (`agent-setup/decoy-files`, `/home`, `/srv`, `/root/.wazuh-decoy`) changed, deleted or added (13); 119943 (0) hides the agent's own first look at them |
| 119944 | Ransomware output in a watched directory: ransom note (`HOW_TO_DECRYPT*`, `*restore_files*`, `_readme.txt`...) or known ransomware extension (`.locky`, `.lockbit`, `.encrypted`...) (13). Mass encryption of `/home` data is seen only through the decoys |
| 119940 | Known malicious file hash (`lists/malware-hashes`; contains the EICAR test hash) → quarantine active response |
| 119941 / 119942 | Malicious file quarantined on the agent / not quarantined (reason: system directory, hash changed, symlink, already gone) |
| 119950 | base64 executed (obfuscated command) |
| 119953 | Web server user (`www-data`/`nginx`/`apache`) ran a program: webshell / RCE (level 12). Also when stock 92600–92606 (python exec at level 0, `ps aux`, `ls -aR`, `lscpu`, `scp` at level 6) claim the exec before 80792. A web server user's reverse shell, container escape or log wiping is reported as the more specific 119955–57 / 119961 / 119963 (also children of 119953, same level) |
| 119955 / 119956 | Reverse shell (12): netcat with `-e`/`-c`/`--exec`; `/dev/tcp` or `/dev/udp` redirect, `socat exec:`/`system:` (args matched plain or as auditd hex) |
| 119957 | Container escape set-up (12): `docker`/`podman`/`nerdctl` with `--privileged`, `--pid=host`, host root (`-v /:/...`) or the docker socket mounted; `nsenter -t 1` |
| 119958 | `/etc/shadow` or `gshadow` read by anything but the login/account stack or Wazuh itself (12, T1003.008; read watch in `linux-audit.rules`); 119962 (0) = known readers (sshd, sudo, cron, systemd, unix_chkpwd, passwd tools, syscheck/SCA); 119967 (0) = debconf and adduser (perl) reading it during every `apt install` |
| 119959 / 119960 | Discovery burst: 4 recon commands, the last one a different tool than the earlier ones (`whoami`, `hostname`, `ip`, `ss`, `netstat`, `getent`, `getcap`, `crontab`...) by the same uid in 60 s (10). `id`/`uname`/`env`/`find` are not counted: Ubuntu's MOTD runs them at every SSH login |
| 119961 | Defense evasion (12): shell history wiped through a program (`ln -sf /dev/null ~/.bash_history`, `rm`/`truncate`/`shred`), current logs in `/var/log` truncated/shredded/removed, `systemctl` stop/disable/mask/kill of `auditd`, `rsyslog`, `systemd-journald` (not logrotate's `kill -s HUP`). `history -c` / `unset HISTFILE` are shell builtins and invisible to auditd; RHEL's legacy `service auditd stop` bypasses systemctl, only 119917 sees it (after 1 h) |
| 119963 | Python reverse shell (12): one argument with `socket` and `pty`/`dup2`/`subprocess` (plain or auditd hex) |
| 119965 | Ran from a temp dir (10): a binary in `/tmp`, `/var/tmp` or `/dev/shm`, or an interpreter (sh/bash/python/perl/php/node...) given a script there, absolute or relative with the working directory there. Dropped payloads are staged there; args that only name a temp file (`rm`, `cat`) don't match |
| 119966 | Webshell source (12): the web request that ran a web server user's command (119953 carries no IP). `integrations/webshell-source` (every 5 min) pairs each 119953 with the web requests on the same server within 10 s (script URL first, then a URL naming the command) and reports the source IP, the URL and the command line (decoded from the raw audit record: auditd hex-encodes `sh -c -- 'cmd'` and the stock decoder drops it, so this is the only place the command text appears), so the attacker IP appears in the dashboards and gets an offense. Limit: nginx logs a request when it ends, so a reverse shell or long command started through the webshell is not paired (119987 covers a request held open) |
| 119968 | Webshell upload (13): the same integration pairs a script the web server user wrote into the web root (119930 with whodata user `www-data`...: an upload through a form, no IP) with the request that carried it |
| 119951–119952 | Level 0: the Wazuh agent's own commands (noise; kept in archives) |
| 119954 | Level 0: docker's veth in promiscuous mode (80710 on every container start); a real NIC still alerts |
| 119970 / 119971 | CVE on the agent is in CISA KEV (actively exploited) / also used by ransomware |
| 119972 | Same, on an agent in the `internet-facing` group (level 14). Add servers reachable from the internet to it: `agent_groups -a -i <id> -g internet-facing` (next to their OS group) |
| 119991 / 119992 | Container image (Trivy): critical / high CVE |
| 119993 | Container image CVE is in CISA KEV (level 13) |
| 119980–119986 | Attack in a web request URL: reverse shell, command injection, Log4Shell (also in User-Agent / Referer), base64-encoded command, PHP wrapper / file inclusion, cloud metadata SSRF, `/etc/passwd`-type file read. URL only: a POST body is not in the access log |
| 119987 / 119988 | Web request held open 5+ min (HTTP tunnel: suo5, reGeorg) / request of 10 MB+. Needs the nginx log line below |
| 119989 | SQL injection probe stock 31103 misses (7): quote after a parameter value, boolean/comment tail, `sleep()`/`benchmark`/`waitfor delay` |
| 119925 | Secret / config file probe (6): `.env`, `.git/`, `.aws/`, Spring actuator, `phpunit eval-stdin.php`... Every internet scanner sends these, so it stays below the offense bonus |

The block was chosen not to collide with community rulesets (SOCFortress etc.).

### Other
- **Command monitoring:** `agent-setup/linux-audit.rules` logs every `execve`/`execveat` with auditd; rules like 119950 rely on it.
- **Agent groups:** `linux` / `windows` group configs live under `manager/etc/shared/` and are distributed from the repo.
- **Archives:** every event goes to `wazuh-archives-*`, so what level-0 rules silence stays searchable.
- **CISA KEV:** `manager/integrations/kev-check` runs daily, matches the vulnerability inventory against KEV and alerts per agent/CVE (4.14 doesn't alert on the first full scan).
- **UEBA (basic):** `integrations/ueba-check` (every 10 min) compares each remote login (`authentication_success` with a source IP, e.g. sshd) with the same user's logins of the last 30 days: new source IP, first login to that host, hour of day never used (±1 h). Needs 5 earlier logins (20 for the hour check) before judging a user; a burst from one new IP alerts once. Local logins and sudo (no source IP) are not profiled.
- **Quarantine (active response):** 119940 (and VirusTotal's 87105 once enabled) runs `agent-setup/quarantine` on the agent: the file is moved to `/var/ossec/quarantine` with mode 000 (kept as evidence, put back with `mv`), never deleted. It re-hashes the file first and refuses symlinks, hard links and system directories (`/usr`, `/etc`, `/boot`…, checked on the real parent directory, so a symlinked parent cannot point it there; a false positive there would break the host, so only alert 119942). Tested end to end with an EICAR `.php` dropped into `/var/www`. A realtime FIM directory must exist when the agent starts, otherwise it is only seen by the 12-hour scan (restart the agent after creating it). **VirusTotal** is prepared but commented out in `wazuh_manager.conf`: it needs an API key (never commit it) and only sends 119930/119933 files (free tier: 4/min, 500/day).
- **Container images (Trivy):** Wazuh's vulnerability detector only sees host deb/rpm packages. `agent-setup/trivy-scan` (daily cron on Docker hosts) scans the images of running containers, OS and app dependencies (jar, pip, npm, Go), and writes one line per HIGH/CRITICAL finding to `/var/log/trivy/findings.json`; the agent ships it. It downloads CISA KEV itself and flags matches (119993). Posture, not activity: these rules stay out of the offense engine. Limits: needs internet for the Trivy DB and KEV; findings are re-reported every day.
- **nginx request size/duration (119987/119988):** append two fields to the combined format: `log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_length $request_time';` and `access_log /var/log/nginx/access.log main;`. The stock decoder still parses the line.
- **Behind a load balancer:** a log line starting `<client IP> - <LB IP> [...]` (X-Forwarded-For first) decodes with `srcip` = client (tested). If X-Forwarded-For carries a chain (`a, b`), the decoder takes the second address; safer is nginx `set_real_ip_from <LB>; real_ip_header X-Forwarded-For;`, which puts the client in `$remote_addr`.
- **Web server logs:** Linux agents read nginx/apache/httpd access and error logs (`manager/etc/shared/linux/agent.conf`); the stock web rules (SQLi, XSS, traversal, scanners) apply. Web server in Docker: bind-mount its log dir to the same host path (e.g. `/var/log/nginx`) or add a `<localfile>` for it. Web attack alerts (level 6) also feed the offense engine through a second `<integration>` block.
- **Anomaly detection:** four OpenSearch detectors in `config/anomaly/`, see [Dashboards, anomaly detectors and alerting](#dashboards-anomaly-detectors-and-alerting). Each detector learns every server's own baseline (split by `agent.name`); `manager/integrations/anomaly-check` (every 10 min) turns results into alerts on that server, so they show in Threat Hunting, the `SOC Overview` anomalies panel and the offense engine (level 8: one more signal on the agent, not an attack by itself). New detectors need ~5.5 h of data before the first result.
- **Retention:** `scripts/setup.sh` loads a 90-day retention policy onto the alert and archive indices so the disk doesn't fill up. On the manager, `integrations/log-retention` (daily) deletes rotated `logs/alerts` and `logs/archives` files older than 90 days.
- **Backup:** `scripts/backup.sh` (root on the Docker host, daily cron) writes to `/var/backups/wazuh` (`BACKUP_DIR`, keeps the last 7, `KEEP`): manager state as a tar (`etc` with agent keys and groups, `queue` with wazuh-db, API config; the manager is stopped for a few seconds so the databases are consistent) and an indexer snapshot (alerts, archives, inventory, dashboards, detectors, monitors) through the snapshot API, never a tar of the live data directory. Left out because they rebuild themselves: the vulnerability feed (~14 GB), `logs`. Off-host copy: `scripts/backup-pull.sh` runs on another machine and pulls (a compromised manager host cannot delete those copies) through an SSH key that can only run `rrsync -ro` on the backup directory; dated copies, hard-linked, 14 days; one-time setup in the script header. To restore from it, copy a dated directory back to `/var/backups/wazuh` first. Restore: `sh scripts/backup.sh restore <stamp>` (manager); indexer: `curl -k -u admin:... -X POST https://localhost:9200/_snapshot/backup/<stamp>/_restore -H 'Content-Type: application/json' -d '{"indices":"wazuh-alerts-*","include_global_state":false}'` after deleting or closing the indices being restored (or add `rename_pattern` to restore beside them). Tested: manager restore (agents back, groups kept) and restoring an alert index under a new name (same document count).

## Design decisions
- **Official image + copy on top:** instead of building our own Wazuh image, we use the official image's `/wazuh-config-mount/` mechanism. Upgrading Wazuh is one line in `.env`.
- **Validation at build time:** the `check` stage in the `Dockerfile` runs the offense self-test and `wazuh-analysisd -t`. A broken rule breaks the image, not the server.
- **What must never be silenced is written down:** while tuning noise, auditd config changes, sudo, file deletion, download/tunnel commands (`curl`, `wget`, `nc`, `python`…) and project rules are never silenced; they're the traces of current attack techniques.

## Setup (4.14)
Needs: Docker Engine + the Compose plugin ([official install](https://docs.docker.com/engine/install/ubuntu/)), 4 CPU, 8 GB RAM, ~40 GB disk (the vulnerability feed is ~14 GB). The CPU must support x86-64-v2: on Proxmox/KVM's old default type (`kvm64`/`qemu64`) the certificate generator dies with "CPU does not support x86-64-v2"; set the VM CPU type to `host`.
```sh
cp .env.example .env     # first run: version + passwords (defaults until you change them)
docker compose -f generate-indexer-certs.yml run --rm generator   # first run: certificates
docker compose build      # includes offense self-test + rule syntax check
docker compose up -d      # wazuh.setup (one-shot) loads retention policy + dashboards
sh scripts/test.sh             # rule regression test
```
Dashboard: `https://<server>` · user `admin` · password `INDEXER_PASSWORD` from `.env` (default `SecretPassword`).

Passwords live only in `.env` (not in git). To change them: edit `.env`, then `sh scripts/set-passwords.sh` on the running stack. It also removes the demo users and can create a personal dashboard user (`SOC_USER`) whose password you then change in the UI (user menu → Reset password). Don't change `admin` in the UI: filebeat, the integrations and the backup log in as `admin` with the `.env` password.

Linux agent (Ubuntu/Debian; same version as the manager, a newer agent is refused):
```sh
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
# net-tools: the agent's listening-port check (rule 533, a new port = bind shell / backdoor)
# and rootcheck's port check call netstat, which recent distros no longer install
sudo apt-get update && sudo WAZUH_MANAGER=<manager_ip> WAZUH_AGENT_GROUP=linux apt-get install wazuh-agent=4.14.9-1 net-tools
sudo apt-mark hold wazuh-agent && sudo systemctl enable --now wazuh-agent
```
In LXC containers auditd does not run: no command monitoring and no whodata (the agent logs "Who-data engine could not start" and FIM falls back to real-time); logs, FIM, SCA, inventory and vulnerability scanning work.

Command monitoring on Linux agents:
```sh
sudo cp agent-setup/linux-audit.rules /etc/audit/rules.d/wazuh.rules && sudo augenrules --load
# default SUSPEND: a full disk stops audit logging for good, even after space is freed
sudo sed -i -E 's/^(admin_space_left_action|disk_full_action) *=.*/\1 = ROTATE/' /etc/audit/auditd.conf && sudo auditctl --signal reload
sudo systemctl restart wazuh-agent   # augenrules drops the agent's whodata watches
```
Quarantine active response on Linux agents (119940 → `/var/ossec/quarantine`):
```sh
sudo install -o root -g wazuh -m 750 agent-setup/quarantine /var/ossec/active-response/bin/
```
Ransomware decoys on Linux agents (119939; then restart the agent so FIM watches the new directories):
```sh
sudo sh agent-setup/decoy-files && sudo systemctl restart wazuh-agent
```
RHEL/Rocky 9 also needs `sudo dnf install audispd-plugins` for FIM whodata (who changed a file); without it the agent logs "Who-data engine could not start" and falls back to real-time with no user/process.
Container image scanning on Docker hosts (needs [Trivy](https://trivy.dev/latest/getting-started/installation/)):
```sh
sudo install -m 755 agent-setup/trivy-scan /usr/local/sbin/
echo '30 3 * * * root /usr/local/sbin/trivy-scan' | sudo tee /etc/cron.d/trivy-scan
```
Daily backup (from the repo directory):
```sh
echo "15 2 * * * root cd $PWD && sh scripts/backup.sh >>/var/log/wazuh-backup.log 2>&1" | sudo tee /etc/cron.d/wazuh-backup
```
Assign an agent to a group: `docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i <agent_id> -g linux`

Changing rules/settings: edit the file → `docker compose build && docker compose up -d`.

## Layout (4.14)
```
manager/          → /var/ossec (rules, lists, shared agent groups, integrations/custom-offense)
config/           → official single-node config; wazuh_cluster/wazuh_manager.conf = ossec.conf
agent-setup/      → files to install on agents (auditd rules, trivy-scan, quarantine, decoy-files)
scripts/          → test.sh (rule regression), dashboards.py (generates config/dashboards), setup.sh (retention + dashboards + dark mode default, run by wazuh.setup), backup.sh, backup-pull.sh (off-host copy), attack-layer.py (ATT&CK Navigator layer of our rules → config/attack-layer.json)
tests/            → sample logs + expected rule IDs
```

## Ports and firewall

Agents only open **outbound** connections to the manager; the manager never connects to agents. No inbound ports are needed on agent hosts.

| Port | Direction | Service | Who needs access |
|---|---|---|---|
| 1514/tcp | agent → manager | Event forwarding (encrypted) | All agents |
| 1515/tcp | agent → manager | Agent enrollment (`wazuh-authd`) | All agents, only while enrolling |
| 443/tcp | browser → dashboard | Web UI | Analysts |
| 55000/tcp | → manager API | Wazuh API | Management network only |
| 9200/tcp | → indexer | OpenSearch API | Management network only (don't expose) |
| 514/udp | device → manager | Syslog | Published in compose, but `ossec.conf` has no syslog listener; keep closed until network devices are added |

Example on the manager host (agent network `10.0.0.0/24`, management network `10.0.1.0/24`):
```sh
# Ubuntu (ufw)
sudo ufw allow from 10.0.0.0/24 to any port 1514,1515 proto tcp
sudo ufw allow from 10.0.1.0/24 to any port 443,55000,9200 proto tcp

# Rocky/RHEL (firewalld)
sudo firewall-cmd --permanent --new-zone=wazuh-agents
sudo firewall-cmd --permanent --zone=wazuh-agents --add-source=10.0.0.0/24 --add-port={1514,1515}/tcp
sudo firewall-cmd --reload
```
> Docker bypasses ufw for published ports (it writes its own iptables rules). To really restrict access, add rules to the `DOCKER-USER` chain or bind the port to a specific IP in `docker-compose.yml` (`"127.0.0.1:9200:9200"`).

## Dashboards, anomaly detectors and alerting
Loaded by the one-shot `wazuh.setup` service on every `docker compose up` (`scripts/setup.sh`). Existing objects are never overwritten, so changes made in the UI survive; to reload one, delete it in the UI and run `docker compose up -d` again.

**Colors:** `rule.level` 12+ shows white on red, 7–11 black on orange, in every table and saved search on `wazuh-alerts-*` / `wazuh-archives-*` (index pattern field format from `config/dashboards/field-colors.json`; set only when the pattern has no field formats, change it under Dashboards Management → Index patterns → `rule.level`).

**Dashboards** (Dashboard → Dashboards). Generated by `scripts/dashboards.py` into `config/dashboards/*.ndjson`; to change one, edit the script, run `python3 scripts/dashboards.py`, commit both, then delete the old object in the UI (existing objects are not overwritten).

| Dashboard | Time range | Contents |
|---|---|---|
| `SOC Overview` | 24 h, auto refresh 30 s | **Home screen** (the dashboard opens here after login, `defaultRoute`). Links to every detail board, one counter per area (red above zero), alerts over time, MITRE tactics, live lists: see the table below |
| `SOC Triage` | 24 h, auto refresh 30 s | One board for the whole morning check: counters (offenses, level 12+, KEV, SIEM health failures; red above zero), 1. offenses, 2. what happened (level 10+: server, source IP, description with the URL/command), 3. source IPs and servers (click one to filter the board), 4. everything that IP/server did |
| `MITRE ATT&CK` | 24 h | Tactics, techniques, tactics per agent, MITRE-tagged events |
| `Authentication` | 24 h | Failed logins by source IP and by user, successful logins (user + source IP), auth events |
| `Commands (auditd)` | 24 h | Project command detections (11995x/11996x: webshell, reverse shell, shadow read, discovery burst, log wiping...), programs per agent, commands by user (auid/uid), command lines, base64 hits (119950). Only unsilenced commands; the rest is in `wazuh-archives-*` |
| `File integrity (FIM)` | 24 h | Event types, changed paths, events with hash |
| `SCA (CIS hardening)` | 24 h | Pass/fail ratio, results per CIS policy, failed checks per agent |
| `Web traffic` | 24 h | Requests over time by status, status codes, top clients and URLs (every request, from `wazuh-archives-*`); web attacks over time, attacking IPs, attacked URLs, attack events |
| `Threat Hunting` | 7 d | Hunt starting points: source IPs by distinct rules, IPs active outside web, web server user commands (119953), download/tunnel/encode commands and rarest programs (from `wazuh-archives-*`, silenced ones included), which process changed which file (FIM whodata), successful logins over time per user, project FIM/persistence/ransomware rules (11993x/11994x), lateral movement / UEBA / slow correlation (119914, 119918-19, 119922-24). Click a value to filter the whole board |
| `SIEM Health` | 24 h, auto refresh 30 s | Is the SIEM still seeing everything: health check failures (119916, auditd silent 119917, agent silent 119964), events per agent over time (a gap = silent agent), hourly canary (a gap = alert pipeline broken), alerts per agent |
| `Vulnerabilities` | 7 d (KEV) | Severity, CVEs per agent, top packages, KEV CVEs, Critical/High list by CVSS, container images (Trivy: distinct CVEs per image, top packages, KEV, critical list). The inventory has no time field, so it always shows the current state |

**`SOC Overview` contents:**

| Object | Type | Shows |
|---|---|---|
| `SOC Details` | markdown | Links to the detail boards. Each opens with its own time range; pin a filter (agent, IP) to carry it over |
| Counters | metric | Offenses, level 12+, lateral/UEBA/webshell (119914, 119918-19, 119922-24, 119953, 119966, 119968), persistence/ransomware FIM (11993x/11994x, level 7+), suspicious commands (11995x/11996x, level 7+), web attacks, KEV (119970-72, 119993), Critical CVEs now (inventory), failed logins, SCA failed checks, SIEM health failures (119916/17/64), agent down (`wazuh-monitoring-*`, 15-min checks not `active`) |
| `SOC Alerts over time (level 7+)` | bars | Level 7+ alerts stacked by level |
| `SOC MITRE tactics` | pie | Tactics seen |
| `SOC Live` | saved search | `rule.level >= 12 or rule.groups:offense`: what needs a look now |
| `SOC Offenses` | saved search | Offenses with severity, entity, score, MITRE tactics, agents |
| `SOC Anomalies (per server)` | saved search | Anomaly detector results (119920/119921) |
| `SOC Agent status` / `Top agents` / `Top source IPs` | table | 15-min status checks per agent, agents with most level 7+ alerts, source IPs (level 5+, click to filter) |
| `SOC Project rules (1199xx)` | table | Hits per project rule |
| `wazuh-archives-*` | index pattern | Every event, including silenced ones (Discover) |

**Anomaly detectors** (`config/anomaly/`, OpenSearch Anomaly Detection, per agent, 10-minute interval). Each learns its own baseline (Random Cut Forest) and needs ~5 h of data before the first results; expect noise in the first week.

| Detector | Features | Catches |
|---|---|---|
| `wazuh-alert-volume` | `alert_count`, `max_level` | An agent suddenly producing more or higher-level alerts than usual |
| `wazuh-command-volume` | `command_count`, `distinct_programs` | A burst of commands / unusual programs (webshell, hands-on-keyboard attacker); only unsilenced commands count |
| `wazuh-failed-logins` | `failed_login_count`, `distinct_source_ips` | Brute force (count) and password spraying (many source IPs) |
| `wazuh-web-traffic` | `request_count`, `distinct_client_ips`, `distinct_urls` (archives) | Request floods, scans / crawling (many URLs), traffic from unusually many clients |

Results: Dashboard → OpenSearch Plugins → Anomaly Detection.

`scripts/setup.sh` creates the `.opendistro-anomaly-checkpoints` index itself (`config/anomaly-checkpoints.json`, with the admin certificate): the AD 2.19.6 plugin's own mapping rejects every checkpoint that carries cold-start samples (`MapperParsingException [samples.value_list]`), so detectors on sparse data (failed logins, commands) stayed in INIT 0% for good.

**Alerting monitors** (`config/alerting/`, Dashboard → OpenSearch Plugins → Alerting). No notification channel is configured yet: a firing monitor shows as an *Active* alert in the Alerting page and completes when its condition clears. To get notified, add a channel (Notifications) and an action with throttling to the trigger.

| Monitor | Runs every | Fires when |
|---|---|---|
| `wazuh-critical-alerts` | 1 min | Any alert with level ≥ 12 in the last 2 min (KEV and offense excluded, they have their own monitors); result grouped by agent and rule |
| `wazuh-offenses` | 1 min | An offense was opened in the last 2 min; grouped by entity and severity |
| `wazuh-kev` | 60 min | An agent or one of its container images has an actively exploited CVE (KEV alert in the last day) |
| `wazuh-anomalies` | 10 min | An anomaly alert (119920/119921, grade > 0.7) in the last 20 min |

Useful filters: offenses `rule.groups:offense` · project rules `rule.id:[119900 TO 119999]`.

## Roadmap
Notification channel, webshell command detection, Windows/Sysmon.

## License
GPL-2.0. `config/` is taken from [wazuh-docker](https://github.com/wazuh/wazuh-docker).
