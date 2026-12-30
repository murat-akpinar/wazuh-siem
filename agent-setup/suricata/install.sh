#!/bin/bash
# Suricata on this docker host, its eve.json to the local Wazuh agent: sudo bash install.sh <interface>
# It sees the traffic of this machine only. Again after a change of compose.yml or wazuh.yaml: same command.
set -euo pipefail
cd "$(dirname "$0")"
iface=${1:?network interface, see: ip -br addr}
[ -d "/sys/class/net/$iface" ] || { echo "no interface $iface"; exit 1; }
conf=/var/ossec/etc/ossec.conf
[ -f $conf ] || { echo "no Wazuh agent here"; exit 1; }
install -d /opt/suricata
install -m 644 compose.yml wazuh.yaml /opt/suricata/
echo "SURICATA_IFACE=$iface" > /opt/suricata/.env
docker compose -f /opt/suricata/compose.yml up -d --force-recreate
# every night: new rules, and eve.json rotated (3 days kept)
cat > /etc/cron.d/suricata <<'C'
40 3 * * * root cd /opt/suricata && docker compose run --rm rules >/dev/null 2>&1; docker exec suricata suricatasc -c reload-rules >/dev/null; docker exec suricata logrotate -f /etc/logrotate.d/suricata
C
if ! grep -q /var/log/suricata/eve.json $conf; then
  cp -p $conf $conf.bak-suricata
  # an ossec.conf may have several <ossec_config> blocks, the agent reads them all
  printf '\n<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/suricata/eve.json</location>\n  </localfile>\n</ossec_config>\n' >> $conf
  systemctl restart wazuh-agent
fi
for _ in $(seq 60); do
  docker logs suricata 2>&1 | grep -q 'Engine started' && { echo "Suricata listens on $iface"; exit 0; }
  sleep 1
done
docker logs --tail 20 suricata; exit 1
