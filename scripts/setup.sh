#!/bin/sh
# One-shot setup: 90-day ISM retention policy + SOC dashboard objects. Runs automatically as
# the wazuh.setup compose service on every `up`; idempotent. Existing dashboard objects are
# not overwritten, so edits made in the UI survive. Manual run from the repo root:
#   sh scripts/setup.sh
set -eu
cd "$(dirname "$0")/.."
U=${INDEXER_URL:-https://localhost:9200} D=${DASHBOARD_URL:-https://localhost}
A="admin:${INDEXER_PASSWORD:-SecretPassword}"

i=0  # the dashboard comes up last; wait up to ~10 min
until curl -sfk -u "$A" "$D/api/status" >/dev/null; do
  i=$((i + 1)); [ $i -gt 60 ] && { echo "setup: dashboard not reachable at $D" >&2; exit 1; }
  sleep 10
done

# ISM: update in place if the policy exists ("already has a policy" on the add call is normal)
seq=$(curl -sk -u "$A" "$U/_plugins/_ism/policies/wazuh-retention" | grep -o '"_seq_no":[0-9]*,"_primary_term":[0-9]*' || true)
q=""; [ -n "$seq" ] && q="?if_seq_no=$(echo "$seq" | grep -o '_seq_no":[0-9]*' | cut -d: -f2)&if_primary_term=$(echo "$seq" | grep -o 'term":[0-9]*' | cut -d: -f2)"
curl -sk -u "$A" -X PUT "$U/_plugins/_ism/policies/wazuh-retention$q" -H 'Content-Type: application/json' -d @config/ism-retention.json; echo
curl -sk -u "$A" -X POST "$U/_plugins/_ism/add/wazuh-alerts-*,wazuh-archives-*" -H 'Content-Type: application/json' -d '{"policy_id":"wazuh-retention"}'; echo

for f in config/dashboards/*.ndjson; do
  curl -sk -u "$A" -X POST "$D/api/saved_objects/_import" -H "osd-xsrf: true" --form "file=@$f"; echo
done
