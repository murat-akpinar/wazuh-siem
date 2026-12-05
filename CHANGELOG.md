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

### 📚 Documentation

- README rozetleri
- README genişletildi, CHANGELOG eklendi

### 🚜 Refactor

- Move scripts to scripts/, untrack local-only files, translate comments to English, add ports section

### 🧪 Testing

- Web logs behind a load balancer (X-Forwarded-For first) decode the client as srcip

### ⚙️ Miscellaneous Tasks

- Tmp/ repodan çıkarıldı
