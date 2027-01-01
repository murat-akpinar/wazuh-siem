## [unreleased]

### 🚀 Features

- Enable wazuh-archives (logall_json + filebeat archives)
- Silence Wazuh agent's own commands in 80792 (level 0)
- CISA KEV alerts from the vulnerability inventory
- SOC dashboard and wazuh-archives index pattern as ndjson
- Load retention policy and dashboards automatically on compose up
- Anomaly detectors, created automatically by wazuh.setup
- Alerting monitors, created automatically by wazuh.setup
- Dashboards for MITRE, authentication, commands, FIM, SCA, vulnerabilities
- Collect nginx/apache access and error logs on Linux agents
- Web traffic dashboard, web anomaly detector, web correlation rules, web attacks into offense engine
- Web URL attack rules (reverse shell, command injection, Log4Shell, base64 command, LFI, SSRF)
- Container image vulnerability scanning with Trivy (rules 119990-119993, KEV in containers, dashboard panels)
- Alert when the web server user runs a program (webshell / RCE, rule 119953)
- Alert on system binaries written outside the package manager (rule 119933, whodata)
- Web tunnel and large request rules from nginx request_time/request_length (119987, 119988)
- Anomaly detector results as Wazuh alerts on the affected server (anomaly-check, rules 119920-119921, SOC panel)
- Delete manager alert/archive files older than 90 days (log-retention wodle)
- Threat Hunting dashboard (multi-behaviour IPs, web user commands, download/rare programs from archives, FIM who-changed-what, login times)
- Web coverage gaps from lab traffic (Log4Shell in UA, SQLi probes 119989, secret file probes 119925) and docker veth promiscuous noise (119954)
- Color rule.level in dashboards (12+ red, 7-11 orange) and show it in Threat Hunting panels
- Real IP blocklist (blocklist.de, Spamhaus DROP, Feodo) refreshed every 6 h with a ruleset reload instead of a restart
- Internet-facing agent group raises its CISA KEV hits to rule 119972 (level 14)
- Scripts/backup.sh backs up manager state (tar, manager briefly stopped) and the indexer (snapshot API), with restore and rotation
- Quarantine active response moves files with a known malicious hash to /var/ossec/quarantine (119941/119942); 119940 now also fires under 119930/119933; VirusTotal block prepared, off until a key exists
- Basic UEBA, ueba-check flags remote logins with a new source IP, host or hour vs. the user's 30-day profile (119922-119924)
- Long-window correlation, slow-correlation raises 119914 for a login from an IP that attacked any server in the last 30 days
- Reverse shell detection ported from SOCFortress Linux patterns, 119955 netcat exec and 119956 /dev/tcp or socat exec (args matched plain or auditd hex)
- Siem-health hourly self-check, canary through the indexer, offense DB integrity, anomaly results without alerts, agents whose auditd went silent (119915-119917)
- Persistence FIM rules, ld.so.preload (119934), sudoers (119935), account files written directly (119936), cron/systemd units incl. user crontabs (119937), PAM and login shell config (119938); no diffs of shadow backups or ssh host keys
- Backup-pull.sh, off-host pull of the backups through a read-only rrsync key, dated hard-linked copies kept 14 days (lab: rocky-lab 02:45)
- Container escape set-up detection (119957), privileged / host-PID / host-root or docker.sock mounts via the docker CLI and nsenter into PID 1
- Attack-layer.py, ATT&CK Navigator layer of the project rules (config/attack-layer.json, 30 techniques)
- Lateral movement (119918/119919, login from another monitored server, pivot when that server raised an offense or level 12+ in 24 h) and ransomware decoys (119939, agent-setup/decoy-files; 119943 hides the agent's first look)
- Passwords in .env (untracked) + scripts/set-passwords.sh
- ATT&CK gap rules, shadow read (119958), discovery burst (119959/119960), log/history wiping and security service stop (119961), python reverse shell (119963), ransom notes/extensions (119944), silent agent (119964, siem-health); python execs no longer slip past audit rules (stock 92600 claimed them at level 0, so a www-data python webshell never raised 119953)
- Dark mode is the dashboard default (setup.sh sets it only when unset, so turning it off in Advanced settings sticks)
- SIEM Health dashboard (check failures, events per agent, canary), project command detections on Commands, lateral/UEBA/slow-correlation and ransomware rules on Threat Hunting
- 119965 run from a temp dir (/tmp, /var/tmp, /dev/shm binary or interpreter script); test.sh waits until wazuh-logtest answers (right after up -d every test failed)
- SOC Triage dashboard (counters, offenses, what happened, click an IP/server to filter, everything it did)
- 119966 webshell source: integrations/webshell-source pairs each web server user command (119953, no IP) with the web request that ran it, so the attacker IP reaches the dashboards and the offense engine
- Webshell-source decodes the command line (PHP system() runs sh -c -- 'cmd', auditd hex-encodes it and the stock decoder drops it: the analyst never saw what ran, POST-body webshells not even in the URL) and pairs a script the web server user uploaded (119930, no IP) with the form post: 119968; 119969 + sshd-closed-auth decoder: an SSH attempt that gave up before auth (webshell trying ssh to the next server) was a level-0 5722 with no IP; 119953 shows the arguments; README_TR rule table synced with README (44 rows)
- Dashboards show the webshell attacker IP and decoded command line (Hunt webshell panel now 119953/119966/119968 with srcip, URL, command line, uploaded file; Triage 4 gets the command line column)
- 119930/119931/119932 descriptions say which process and user wrote the file (an upload by php-fpm as www-data now reads differently from a deploy, in the alert line itself)
- Siem-health anomaly_stuck: 12 h after start no anomaly detector RUNNING raises 119916 (on 130 all four detectors sat in INIT for 6 h with model checkpoint writes failing, and nothing reported it)
- SOC Overview is the home screen (defaultRoute after login): links to every detail board, a counter per area (offenses, level 12+, lateral/UEBA/webshell, persistence FIM, suspicious commands, web attacks, KEV, critical CVEs, failed logins, SCA, SIEM health, agent down from wazuh-monitoring), level 7+ trend, MITRE tactics, live lists, agent status and top source IPs
- Wazuh 5.0 lab stack next to 4.14 (own ports, memory limits, OOM priority, disk guard)
- Wazuh 5.0 content pipeline (content.py: deploy, test, promote-custom) and the web rules (11 rules: 119980-119989, 119925) ported to v5/rules/web.yml; nginx integration on, a custom decoder for request length/time, a container agent that forwards the host logs
- 5.0 dashboard on 443
- 4.14 agents moved into the 5.0 manager (IDs, keys, groups from the last backup; legacy listener on 1514/1515), host agent upgraded to 5.0.0, container agent lab-logs removed
- Blocklist, quarantine and login rules on 5.0 (119911, 119912, 119940-119942, 119969); content.py loads KVDBs and the attacker feeds, veth events filtered
- Command and FIM rules on 5.0 (119930-119939, 119944, 119950, 119953, 119955-119959, 119961, 119963, 119965)
- Worker on 5.0 (offense, UEBA, lateral, webshell source, slow correlation, KEV, SIEM health, anomaly: 119901-119924, 119960, 119964, 119966, 119968, 119970-119972), blocklist refreshed every 6 h, MITRE tactics on our rules
- SOC dashboards (11, SOC Overview is the home screen), monitors, retention, nightly backup with a restore test, and quarantine on 5.0 (files automatically on 119940, IP block by hand with a timeout and an allowlist)
- Noise filter on 5.0 (docker's own firewall rules, the agent's audit watches, k3s termination logs, the proc mount of LXC) with drop/keep tests, 119959 no longer counts the agent's port check when its audit record is in pieces, 119956/119963 also match a record in pieces, tests/e2e.py checks the live chain from log line to dashboard, setup.sh installs everything a new host needs
- Network IDS on 5.0: Suricata (agent-setup/suricata), stock integration switched on, 119973 (an answer shows a successful attack), 119974/119975 (outbound to a blocklisted address or a reverse shell port), 119976/119977 (port scan from outside or by our server), offense counts for the address on the other side, silent Suricata in 119917, Network dashboard, destination IP in SOC Triage
- Source IP behind alerts on commands and files (worker.py): 119978 from the audit session, 119979 candidates from the user's logins; a panel on Triage, Commands and FIM, IP and user columns in the MITRE findings
- Container image CVEs on 5.0: decoder for the lines of agent-setup/trivy-scan (KEV list now from CISA's GitHub copy, cisa.gov answers 403 to some networks), 119991-119993 in v5/rules/image.yml, kept out of the offense score and the critical monitor, 119993 in the KEV monitor and panels
- upgrade-agent.sh AGENT=user@host upgrades the 4.14 agent of another machine over ssh; respond.py install runs on a machine that has only respond.py and quarantine (it needed content.py and PyYAML). Rehearsed on containers without auditd: ID, name, groups and ossec.conf kept, quarantine works, an IP block needs iptables. Done on two real LXC machines, quarantine and IP block work there
- Container images on the Vulnerabilities board: different CVEs per image and severity, images that could not be scanned (119994) or compared with the KEV list (119995), KEV with the fixed version

### 🐛 Bug Fixes

- Narrow 119952 to an allowlist; keep KEV out of offense scoring
- Import dashboard objects one by one; English names; document them
- Show malicious hash alerts (119940) on the FIM dashboard
- Web scanner noise no longer opens offenses (tactic bonus from level 10+, agent needs host evidence)
- Package upgrades and SCA scans no longer open offenses (package-manager FIM and sca group not scored)
- Package-manager offense skip only for stock FIM rules 550/553/554 by dpkg/rpm (python dropper and high rules like 119940 still score)
- Blocklist-update writes via random O_EXCL temp files (root writer in the wazuh-writable lists dir could follow a planted symlink)
- Blocklist-update reads the list with O_NOFOLLOW and checks the open fd (no check-then-open race)
- Blocklist-update opens non-blocking and refuses FIFOs/hardlinks before reading
- Quarantine works relative to the kernel-resolved parent dir fd and checks the moved inode (symlinked parent could redirect it to a system dir), refuses hard links, allows /dev/shm
- Ueba-check keys both the new logins and the history on data.dstuser (a srcuser-only login never got a baseline)
- Project state survives container recreate (offense DB and wodle state on a wazuh_var_project volume, included in backups); anomaly-check reads results through the AD API (direct system-index search returned 0); sparse detectors impute empty intervals as zero
- Wazuh-anomalies monitor reads anomaly alerts 119920/119921 from wazuh-alerts-* (the direct system-index search never matched)
- Lateral source lookup keeps every agent claiming an IP (agent-reported inventory: a compromised agent claiming another server's address can no longer hide or replace the real source)
- 119917 description (agent.name is not substituted there)
- 119953 also under stock 92603-92606 (a webshell's ps aux landed on 92604 level 6), 119961 drops the dead service branch and has a systemctl stop auditd test, siem-health reports check errors as check_error (an error in the audit_silent check raised a false 119917), README: restart the agent after augenrules (it drops the whodata watches)
- /var/www watched with whodata (was realtime: a file written into the web root had no user/process, so a webshell upload by www-data looked the same as a deploy); FIM dashboard shows who and which process
- Audit findings: apt installs no longer raise 119958/119961 (debconf perl reads shadow, logrotate's systemctl kill -s HUP rsyslog; both made a false offense), every user's ~/.ssh and /usr/local/{bin,sbin} watched, SSH keys and crontabs with report_changes, rootcheck signatures shipped to the linux group (agents skipped the rootkit/trojan checks), execveat audited, SOC Anomalies panel by ID and failed logins show non-existent users
- Kev-check skips a run less than 20 h after the last one: run_on_start re-sent every KEV hit on each manager restart (8 times on 2026-12-06, and every night after the backup restart)
- A webshell's reverse shell showed only as 119953 "ran /usr/bin/bash -c" (119953 is the first child of 80792 and the /dev/tcp argument is hex): the level-12 detections 119955-57, 119961, 119963 are now also children of 119953, and webshell-source pairs them for web server users
- Slow-correlation no longer counts a plain 4xx (stock 31101, level 5, group attack) as an attack: a normal client's 404/403 made repo's nightly backup-pull login a level-12 119914 for 30 days
- Anomaly detectors sat in INIT 0% for 9 h: the AD 2.19.6 plugin's own checkpoint mapping makes samples.value_list a nested object but the plugin writes a double array, so every checkpoint with cold-start samples was rejected and sparse detectors never trained; setup.sh now creates .opendistro-anomaly-checkpoints with value_list as double (admin cert) and replaces a broken one with the running detectors stopped
- Auditd rotates instead of suspending on a full disk (on ubuntu it stopped logging for 3.5 days after the disk filled up on Dec 26)
- 119914 on 5.0 missed an attacker whose attack and login reached the manager in the same batch (it wanted a second between them)
- Offense score on 5.0 counts deleted firewall rules and changed audit configuration again, and a "persistence path" finding only when the command writes there
- First fresh install of 5.0: the worker starts after the rules are loaded, backup.py verify accepts a manager without agents, KEV list from the CISA copy on GitHub (cisa.gov answered 403 on one network), content.py test retries the 4.x samples right after a deploy
- backup.py restore on 5.0 left the manager stopped: unpacking dropped group write and the manager refuses /etc/wazuh-manager with mode 0750; verify now compares the modes too. The documented restore of a findings stream answered 404, corrected
- Recovery of 5.0 on a new machine, found by a rehearsal: setup.sh RESTORE=<stamp> puts the agent keys back before the agent ports open (a 5.0 agent that met the empty manager threw away its re-enrollment secret and stayed out until restarted), the worker no longer fails on a worker-data/ owned by root, snapshots copied back from another machine get their owner again, and the documented unpacking keeps the numeric group of the certificates
- backup-pull.sh deleted every off-host copy, the new one included, once the backups on the manager were older than 14 days (the copy took the date of the source); half-written .part files are left out
- Before the first rollout on the real server, from a review: containers get 60 s to stop (a host reboot gave 10 s), Suricata's nightly rule reload moved to 04:40 (it doubled memory while trivy-scan ran) and its install waits 180 s without a false failure, backup-pull.sh keeps the old copies when the new one holds no manager backup, the nightly image scan no longer counts as an unusual volume of alerts (119920/119921)
- respond.py block claimed success although the agent could not apply the block (no firewall tool, no right to use it): the manager gets no result back, the command now says sent, not confirmed, and what to look for in the agent's active-responses.log. It also refused an agent for up to 10 minutes after its upgrade to 5.0: the version now comes from the manager, not from the metrics index
- dashboards.py load: network.bytes was stored as text when no Suricata event had arrived yet, the traffic panel of the Network board showed an error
- worker.py: Suricata's "ET SCAN Potential SSH Scan" (a count of connections to port 22) no longer makes an address an attacker (false 119914 for an admin's ssh) and no longer scores
- worker.py: 119979 could name an address that logged in after the file was changed. Login and file change are compared by the time they happened (event.start, FIM event.created), not by their arrival; 119968 pairs a file with its web request by that time too
- A search or count that not every shard answered is an error, not a short result (just after an indexer restart the worker skipped the logins it could not read)
- Quarantine reports 119942 when the move itself fails (chattr +i, full or read-only disk), before it stopped without a log line
- An image Trivy cannot scan raises 119994 and trivy-scan exits 1, before it looked like an image without CVEs
- Health check sees what never reported: no Trivy scan for 30 h or never on a Docker host, an agent without any CVE (119916), auditd or Suricata silent for more than 24 h (119917)
- Trivy-scan gives an image 30 minutes instead of Trivy's 5: the Nexus image on a server with one CPU was never finished
- A port scan of 10,000 or more ports no longer hides a connection to a C2 server (119974/119975): the worker reads every address/port combination page by page; the KEV check had the same limit
- 119930 also catches .phar, .php5, .php7, .jspx, .ashx, .cgi, .pl and .py in a web directory, the list webshell-source uses
- An empty or broken KEV list or blocklist feed no longer replaces the last good copy or looks freshly downloaded; 119916 when a feed never came, or a feed or the KEV list is older than 3 days
- Content.py turns a project detector, integration or policy that was switched off back on; it said "unchanged" and the rules stayed silent
- 119913 no longer gets lost for a blocklisted address: 119912 has the same event ID and no HTTP status, and when it came first the attack's 200 was thrown away
- A failed nightly renewal of the Suricata rules is no longer hidden: suricata-update exits 0 when it cannot download (with 394 instead of 54000 rules on a new install), now it fails, keeps the old rules and says why in the journal; 119916 when the rules were not renewed for 3 days
- Trivy-scan without the KEV list (download failed, empty or broken) raises 119995 and exits 1, and its CVEs say "unknown"; before every CVE was reported as not in KEV and nothing showed in the SIEM

### 📚 Documentation

- README rozetleri
- README genişletildi, CHANGELOG eklendi
- Backup-pull example points at the current manager (192.168.1.130)
- Net-tools is an agent prerequisite: the stock listening-port check (rule 533, new port = bind shell / backdoor) and rootcheck's port check run netstat, missing on all three agents, so 533 had never fired; installed on the lab agents, 533 verified with a new listener
- Wazuh 5.0 in both READMEs (install, update, backup, quarantine, dashboards, known gaps)
- README: reading and changing the dashboard password on 5.0 (password-tool.sh, then the worker has to restart)
- READMEs show seeing and changing the dashboard password apart: password-tool.sh sets a new one at every run

### 🚜 Refactor

- Move scripts to scripts/, untrack local-only files, translate comments to English, add ports section

### 🧪 Testing

- Web logs behind a load balancer (X-Forwarded-For first) decode the client as srcip

### ⚙️ Miscellaneous Tasks

- Tmp/ repodan çıkarıldı
