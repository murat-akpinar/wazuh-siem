#!/bin/sh
# Stops the stack (data kept) before the disk is full, for the sake of everything else on this host.
# Cron, every minute (setup.sh installs it).
free=$(df --output=avail -BM / | tail -1 | tr -dc 0-9)
[ "$free" -ge 3000 ] && exit 0
logger -t wazuh5-disk-guard "only ${free} MB free, stopping the wazuh5 lab"
docker compose -p wazuh5 stop
