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

### 🐛 Bug Fixes

- Narrow 119952 to an allowlist; keep KEV out of offense scoring
- Import dashboard objects one by one; English names; document them
- Show malicious hash alerts (119940) on the FIM dashboard

### 📚 Documentation

- README rozetleri
- README genişletildi, CHANGELOG eklendi

### 🚜 Refactor

- Move scripts to scripts/, untrack local-only files, translate comments to English, add ports section

### 🧪 Testing

- Web logs behind a load balancer (X-Forwarded-For first) decode the client as srcip

### ⚙️ Miscellaneous Tasks

- Tmp/ repodan çıkarıldı
