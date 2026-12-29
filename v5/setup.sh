#!/bin/bash
# First start of the 5.0 lab: certificates and passwords with the official v5.0.0 tools, then
# `up`. Run on the test host from v5/: HOST_IP=192.168.1.130 bash setup.sh
# Existing certificates/passwords are kept. Needs sudo (the tools set root ownership).
set -euo pipefail
cd "$(dirname "$0")"
: "${HOST_IP:?address the agents dial, e.g. HOST_IP=192.168.1.130}"
T=.tools
if [ ! -d config/credentials ]; then
  [ -d $T ] || git clone -q --depth 1 -b v5.0.0 https://github.com/wazuh/wazuh-docker.git $T
  base=https://packages.wazuh.com/production/5.x/installation-assistant
  curl -fsS -o wazuh-certs-tool.sh $base/wazuh-certs-tool-5.0.0.sh
  cat > config.yml <<Y
nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      ip: "$HOST_IP"
      dns:
        - "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
Y
  [ -d config/root-ca ] || sudo bash $T/tools/utils/deployment/certificates-conf.sh --cert --copy --priv
  sudo bash $T/tools/utils/deployment/credentials-conf.sh
fi
# readable copy of the public CA certificate for content.py (its directory is root only)
sudo install -m 644 config/root-ca/certs/root-ca.pem config/root-ca.pem
docker compose up -d --wait wazuh.indexer wazuh.manager
if ! grep -qs ^WAZUH_ENROLLMENT_TOKEN= .env; then
  api=https://127.0.0.1:55001
  jwt=$(printf 'user = "wazuh:%s"\n' "$(grep ^WAZUH_MANAGER_API_PASSWORD= config/credentials/manager.env | cut -d= -f2-)" \
    | curl -fsS --cacert config/root-ca.pem -K - -X POST "$api/security/user/authenticate?raw=true")
  # the agent container reaches the manager by its compose name, which is in the certificate
  token=$(printf 'header = "Authorization: Bearer %s"\n' "$jwt" | curl -fsS --cacert config/root-ca.pem -K - \
    -H 'Content-Type: application/json' -d '{"address": "wazuh.manager", "embed_ca": true}' \
    "$api/agents/enrollment-tokens" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
  (umask 077; echo "WAZUH_ENROLLMENT_TOKEN=$token" >> .env)
fi
docker compose up -d --wait
python3 content.py deploy
python3 content.py promote-custom
