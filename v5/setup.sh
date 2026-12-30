#!/bin/bash
# First start of the 5.0 lab: certificates and passwords with the official v5.0.0 tools, then
# `up`. Run on the test host from v5/: HOST_IP=192.168.1.130 bash setup.sh
# Existing certificates/passwords are kept. Needs sudo (the tools set root ownership).
# Agents: BACKUP=/var/backups/wazuh/manager-<date>.tgz also takes over the agents of the 4.14 manager,
# before the ports open. RESTORE=<stamp> does the same with a backup of this stack (new machine, see backup.py).
# Then upgrade-agent.sh for the agent of this host; the others can stay on 4.14.
set -euo pipefail
cd "$(dirname "$0")"
: "${HOST_IP:?address the agents dial, e.g. HOST_IP=192.168.1.130}"
# everything the later steps need, before anything is started
python3 -c 'import yaml' || { echo 'python3-yaml is missing (apt install python3-yaml)'; exit 1; }
[ "$(sysctl -n vm.max_map_count)" -ge 262144 ] || { echo 'the indexer needs vm.max_map_count >= 262144 (sysctl)'; exit 1; }
# content.py and worker.py import the 4.x scripts, respond.py installs the quarantine: from the repo around
# this directory, or copied here before
[ -d integrations ] || cp -R ../manager/integrations integrations
[ -f quarantine ] || cp ../agent-setup/quarantine quarantine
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
# retention policies: read by the indexer at its start, which refuses mounted files that are not root's
sudo install -d -m 755 config/wazuh_indexer/setup
sudo install -m 644 indexer-setup/* config/wazuh_indexer/setup/
sudo install -d -m 700 /var/backups/wazuh5
sudo install -d -m 700 -o 101 -g 101 /var/backups/wazuh5/indexer   # wazuh-indexer in the image
sudo chown -R 101:101 /var/backups/wazuh5/indexer   # a copy brought back from another machine: rsync maps owners by name
if [ -n "${BACKUP:-}${RESTORE:-}" ]; then
  # agents that find only 1515 open would ask for a new identity, and a 5.0 agent that meets a manager without its key
  # throws its re-enrollment secret away and stays out until it is restarted: no agent ports until the keys are there
  printf 'services: {wazuh.manager: {ports: !override ["127.0.0.1:55001:55000"]}}\n' > .no-agents.yml
  docker compose -f docker-compose.yml -f .no-agents.yml up -d --wait wazuh.indexer wazuh.manager
  [ -z "${BACKUP:-}" ] || sudo python3 import-agents.py "$BACKUP"
  [ -z "${RESTORE:-}" ] || sudo python3 -B backup.py restore "$RESTORE"   # starts the manager again, with its ports
fi
mkdir -p lists worker-data   # before `up`: docker would create them for root
sudo chown "$(id -u):$(id -g)" lists worker-data   # unpacked from a backup as root: worker-data/ is not in the archive, only its file
# the worker runs as the owner of these directories
[ "$(id -u)" = 1000 ] || grep -qs ^WORKER_UID= .env || echo "WORKER_UID=$(id -u)" >> .env
docker compose up -d --wait wazuh.indexer wazuh.manager wazuh.dashboard
# without the feeds only the manual entries match
python3 content.py blocklist || echo 'no blocklist feeds'
python3 content.py deploy
python3 content.py promote-custom
python3 monitors.py
python3 respond.py setup
python3 dashboards.py load
docker compose up -d --wait   # the worker last: it needs the rules, and its first canary a detector
# disk-guard.sh stops the stack before the disk is full; nightly backup (backup.py verify tests it)
sudo install -m 755 disk-guard.sh /usr/local/sbin/wazuh5-disk-guard
echo '* * * * * root /usr/local/sbin/wazuh5-disk-guard' | sudo tee /etc/cron.d/wazuh5-disk-guard >/dev/null
printf '%s\n' "15 2 * * * root python3 -B $PWD/backup.py >>/var/log/wazuh5-backup.log 2>&1" | sudo tee /etc/cron.d/wazuh5-backup >/dev/null
# the first one now: it also makes the snapshot repository, whose absence the worker's health check reports
sudo python3 -B backup.py
