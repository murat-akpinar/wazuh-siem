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
docker compose up -d
