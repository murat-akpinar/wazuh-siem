#!/bin/sh
# Push the passwords in .env into the running stack (idempotent). Docker host, repo root:
#   sh scripts/set-passwords.sh
# admin/kibanaserver are reserved: only the super-admin cert (admin.pem) can change them. The
# security index keeps them; internal_users.yml is read only when that index is first created.
# Manager (filebeat, API user wazuh-wui) and dashboard read their passwords from the environment
# at start, so they are recreated. SOC_USER is created once with SOC_PASSWORD (admin role) and
# then left alone: its password is changed from the dashboard (user menu -> Reset password).
set -eu
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a

# containers' init scripts put these through sed and unquoted echo
for v in INDEXER_PASSWORD DASHBOARD_PASSWORD API_PASSWORD ${SOC_USER:+SOC_PASSWORD}; do
  eval "p=\${$v:-}"
  ok='[A-Za-z0-9_.-]'; [ $v = API_PASSWORD ] && ok='[A-Za-z0-9_.*-]'
  printf %s "$p" | grep -Eqx "$ok{8,64}" || { echo "$v: 8-64 chars of $ok" >&2; exit 1; }
done

C=/usr/share/wazuh-indexer/config/certs
api() { docker compose exec -T wazuh.indexer curl -sS --fail-with-body --cacert $C/root-ca.pem \
  --cert $C/admin.pem --key $C/admin-key.pem -H 'Content-Type: application/json' "$@" && echo; }
S=https://wazuh.indexer:9200/_plugins/_security/api

i=0
until api https://wazuh.indexer:9200/_plugins/_security/health >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -gt 60 ] && { echo "indexer not reachable" >&2; exit 1; }; sleep 5
done

api -X PATCH "$S/internalusers" -d "[
  {\"op\":\"add\",\"path\":\"/admin\",\"value\":{\"password\":\"$INDEXER_PASSWORD\",\"backend_roles\":[\"admin\"]}},
  {\"op\":\"add\",\"path\":\"/kibanaserver\",\"value\":{\"password\":\"$DASHBOARD_PASSWORD\"}}]"
for u in kibanaro logstash readall snapshotrestore; do  # demo users, public passwords
  api -X DELETE "$S/internalusers/$u" >/dev/null 2>&1 || true
done
if [ -n "${SOC_USER:-}" ] && ! api "$S/internalusers/$SOC_USER" >/dev/null 2>&1; then
  api -X PUT "$S/internalusers/$SOC_USER" -d "{\"password\":\"$SOC_PASSWORD\",\"backend_roles\":[\"admin\"]}"
fi

# the dashboard writes the API host block (with API_PASSWORD) only when it is missing
docker compose run --rm --no-deps -T --entrypoint sed wazuh.dashboard \
  -i '/^hosts:/,$d' /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
docker compose up -d --force-recreate wazuh.manager wazuh.dashboard wazuh.setup
