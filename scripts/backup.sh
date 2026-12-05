#!/bin/sh
# Backup of the stack's state, run as root on the Docker host from the repo root (daily cron):
#   sh scripts/backup.sh               -> $BACKUP_DIR/manager-<stamp>.tgz + indexer snapshot <stamp>
#   sh scripts/backup.sh restore <stamp>   (manager volumes only; indexer: see README)
# Manager: etc (client.keys, agent groups), queue (wazuh-db: agents, FIM/syscollector), API config.
# The manager is stopped for the tar (seconds) so the SQLite DBs are consistent; agents buffer.
# Left out, rebuilt on their own: queue/vd* (vulnerability feed, ~14 GB, re-downloaded),
# queue/indexer (sync cache), logs (alerts/archives are in the indexer snapshot).
# Indexer: snapshot API into $BACKUP_DIR/indexer (bind mount, path.repo); a tar of the live
# data directory would be inconsistent. Copy $BACKUP_DIR off the host.
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] && { set -a; . ./.env; set +a; }  # cron and manual runs get no compose env
B=${BACKUP_DIR:-/var/backups/wazuh} KEEP=${KEEP:-7}
U=${INDEXER_URL:-https://localhost:9200} A="admin:${INDEXER_PASSWORD:-SecretPassword}"
mgr=$(docker compose ps -aq wazuh.manager)
img=$(docker inspect -f '{{.Config.Image}}' "$mgr")
# recreate, not `start`: a stop during startup leaves var/start-script-lock in the container layer
# and the next start fails with "Another instance is locking this process" (happened)
up="docker compose up -d --force-recreate wazuh.manager"
P="var/ossec/etc var/ossec/queue var/ossec/api/configuration var/ossec/var/multigroups var/ossec/var/project"

if [ "${1:-}" = restore ]; then
  f="$B/manager-${2:?usage: backup.sh restore <stamp>}.tgz"; [ -f "$f" ] || { echo "no $f" >&2; exit 1; }
  docker compose stop -t 60 wazuh.manager
  docker run --rm --volumes-from "$mgr" -v "$B:/b:ro" --entrypoint tar "$img" -xzpf "/b/${f##*/}" -C /
  $up
  echo "restored $f"; exit 0
fi

s=$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$B/indexer"; chmod 700 "$B"; chown 1000:1000 "$B/indexer"   # client.keys inside; wazuh-indexer uid

docker compose stop -t 60 wazuh.manager
trap "$up" EXIT
docker run --rm --volumes-from "$mgr" -v "$B:/b" --entrypoint tar "$img" --warning=no-file-ignored -czpf "/b/manager-$s.tgz" -C / \
  --exclude=var/ossec/queue/vd --exclude=var/ossec/queue/vd_updater --exclude=var/ossec/queue/indexer $P
$up; trap - EXIT
echo "manager: $B/manager-$s.tgz ($(du -h "$B/manager-$s.tgz" | cut -f1))"

api() { curl -sfk -u "$A" -H 'Content-Type: application/json' "$@"; }
api -X PUT "$U/_snapshot/backup" -d '{"type":"fs","settings":{"location":"/mnt/snapshots","compress":true}}' >/dev/null \
  || { echo "indexer: cannot register snapshot repo at $U" >&2; exit 1; }
r=$(api -X PUT "$U/_snapshot/backup/$s?wait_for_completion=true" -d '{"indices":"*,-.opendistro_security","include_global_state":false}' || true)
case $r in *'"state":"SUCCESS"'*) echo "indexer: snapshot $s" ;; *) echo "indexer snapshot FAILED: $r" >&2; exit 1 ;; esac

# keep the last $KEEP of each (snapshot names sort by date)
ls "$B"/manager-*.tgz | head -n -"$KEEP" | xargs -r rm -f
api "$U/_cat/snapshots/backup?h=id&s=id" | head -n -"$KEEP" | while read -r old; do
  api -X DELETE "$U/_snapshot/backup/$old" >/dev/null && echo "deleted snapshot $old"
done
