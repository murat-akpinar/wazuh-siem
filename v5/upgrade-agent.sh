#!/bin/bash
# Upgrades the 4.14 agent of the Debian/Ubuntu host this stack runs on to 5.0.0. It keeps its ID, name
# and groups (run import-agents.py first); the token has no credential, it only brings the manager's CA and the new address.
# There is no way back to 4.14: the old configuration is copied to /root/ossec-etc-4.14.
#   HOST_IP=192.168.1.130 bash upgrade-agent.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${HOST_IP:?address the agent dials, it has to be in the manager certificate}"
deb=wazuh-agent_5.0.0_amd64.deb
[ -f "/tmp/$deb" ] || curl -fsSo "/tmp/$deb" "https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-agent/$deb"
sudo test -d /root/ossec-etc-4.14 || sudo cp -a /var/ossec/etc /root/ossec-etc-4.14
api=https://127.0.0.1:55001
jwt=$(printf 'user = "wazuh:%s"\n' "$(grep ^WAZUH_MANAGER_API_PASSWORD= config/credentials/manager.env | cut -d= -f2-)" \
  | curl -fsS --cacert config/root-ca.pem -K - -X POST "$api/security/user/authenticate?raw=true")
token=$(printf 'header = "Authorization: Bearer %s"\n' "$jwt" | curl -fsS --cacert config/root-ca.pem -K - \
  -H 'Content-Type: application/json' -d "{\"address\": \"$HOST_IP\", \"embed_ca\": true, \"no_credential\": true}" \
  "$api/agents/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
sudo apt-mark unhold wazuh-agent
# through the environment of a root shell: an argument would be visible in ps and in the audit log
printf '%s\n' "$token" | sudo sh -c "read -r WAZUH_ENROLLMENT_TOKEN; export WAZUH_ENROLLMENT_TOKEN
  dpkg -i --force-confold /tmp/$deb </dev/null"
sudo apt-mark hold wazuh-agent
sudo systemctl daemon-reload
sudo systemctl restart wazuh-agent
# quarantine script and allowlist (copy the repo's agent-setup/quarantine next to this file)
if [ -f quarantine ]; then sudo python3 -B respond.py install; else echo 'no quarantine script here: respond.py install not run'; fi
sudo /var/ossec/bin/wazuh-control status
