#!/bin/bash
# Upgrades a 4.14 agent on Debian/Ubuntu to 5.0.0: the one of the host this stack runs on, or with AGENT= the one of
# another machine (run it here all the same: the token comes from this manager and goes over ssh). It keeps its ID, name
# and groups (run import-agents.py first); the token has no credential, it only brings the manager's CA and the new address.
# There is no way back to 4.14: the old configuration is copied to /root/ossec-etc-4.14.
#   HOST_IP=192.168.1.130 bash upgrade-agent.sh
#   HOST_IP=192.168.1.130 AGENT=root@vaultscan bash upgrade-agent.sh     # ssh login: root, or a user with passwordless sudo
set -euo pipefail
cd "$(dirname "$0")"
: "${HOST_IP:?address the agent dials, it has to be in the manager certificate}"
deb=wazuh-agent_5.0.0_amd64.deb
[ -f "/tmp/$deb" ] || curl -fsSo "/tmp/$deb" "https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-agent/$deb"
pkg=/tmp/$deb
# as root where the agent is; over ssh the words are quoted again for the shell on the other side
root() { sudo "$@"; }
if [ -n "${AGENT:-}" ]; then
  root() { ssh "$AGENT" "s=; [ \"\$(id -u)\" = 0 ] || s=sudo; \$s $(printf '%q ' "$@")"; }
  scp -q "$pkg" "$AGENT:$deb"
  pkg=$deb
fi
root test -d /root/ossec-etc-4.14 || root cp -a /var/ossec/etc /root/ossec-etc-4.14
api=https://127.0.0.1:55001
jwt=$(printf 'user = "wazuh:%s"\n' "$(grep ^WAZUH_MANAGER_API_PASSWORD= config/credentials/manager.env | cut -d= -f2-)" \
  | curl -fsS --cacert config/root-ca.pem -K - -X POST "$api/security/user/authenticate?raw=true")
token=$(printf 'header = "Authorization: Bearer %s"\n' "$jwt" | curl -fsS --cacert config/root-ca.pem -K - \
  -H 'Content-Type: application/json' -d "{\"address\": \"$HOST_IP\", \"embed_ca\": true, \"no_credential\": true}" \
  "$api/agents/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
root apt-mark unhold wazuh-agent
# through the environment of a root shell: an argument would be visible in ps and in the audit log
printf '%s\n' "$token" | root sh -c "read -r WAZUH_ENROLLMENT_TOKEN; export WAZUH_ENROLLMENT_TOKEN; dpkg -i --force-confold $pkg </dev/null"
root apt-mark hold wazuh-agent
root systemctl daemon-reload
root systemctl restart wazuh-agent
# quarantine script and allowlist (copy the repo's agent-setup/quarantine next to this file)
if [ -f quarantine ]; then
  [ -z "${AGENT:-}" ] || scp -q respond.py quarantine "$AGENT:"
  root python3 -B respond.py install
else echo 'no quarantine script here: respond.py install not run'; fi
root /var/ossec/bin/wazuh-control status
