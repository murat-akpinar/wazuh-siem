#!/bin/sh
# The lab shares its disk with the 4.14 indexer, whose indices go read-only at 95% use.
# Stop the lab (data kept) before that. Cron, every minute.
free=$(df --output=avail -BM / | tail -1 | tr -dc 0-9)
[ "$free" -ge 3000 ] && exit 0
logger -t wazuh5-disk-guard "only ${free} MB free, stopping the wazuh5 lab"
docker compose -p wazuh5 stop
