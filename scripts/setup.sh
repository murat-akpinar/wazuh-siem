#!/bin/sh
# One-shot setup: 90-day ISM retention policy, SOC dashboard objects, anomaly detectors,
# alerting monitors. Runs automatically as
# the wazuh.setup compose service on every `up`; idempotent. Existing dashboard objects are
# not overwritten, so edits made in the UI survive. Manual run from the repo root:
#   sh scripts/setup.sh
set -eu
cd "$(dirname "$0")/.."
[ -f .env ] && { set -a; . ./.env; set +a; }  # cron and manual runs get no compose env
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

# Dark mode as the default; only when unset, so turning it off in Advanced settings sticks
case $(curl -sk -u "$A" "$D/api/opensearch-dashboards/settings") in
  *'"theme:darkMode"'*) echo "dark mode: set in the UI, skipped" ;;
  *'"settings"'*)
    curl -sk -u "$A" -X POST "$D/api/opensearch-dashboards/settings" -H "osd-xsrf: true" \
      -H 'Content-Type: application/json' -d '{"changes":{"theme:darkMode":true}}' >/dev/null
    echo "dark mode: on" ;;
  *) echo "dark mode: settings API not reachable, skipped" >&2 ;;
esac

# One object per import: a single conflict makes OSD reject the whole file, so importing the
# file at once would skip everything as soon as one object exists. Order in the file matters
# (index pattern, searches/visualizations, then the dashboard that references them).
tmp=$(mktemp)
for f in config/dashboards/*.ndjson; do
  while IFS= read -r obj; do
    printf '%s\n' "$obj" > "$tmp"
    r=$(curl -sk -u "$A" -X POST "$D/api/saved_objects/_import" -H "osd-xsrf: true" --form "file=@$tmp;filename=object.ndjson")
    id=$(printf '%s' "$obj" | grep -o '"id": *"[^"]*"' | head -1 | cut -d'"' -f4)
    case $r in
      *'"success":true'*) echo "$f: $id imported" ;;
      *'"type":"conflict"'*) echo "$f: $id exists, skipped" ;;
      *) echo "$f: $id FAILED: $r" >&2 ;;
    esac
  done < "$f"
done
rm -f "$tmp"

# Field colors (rule.level 12+ red, 7-11 orange) on both patterns; only when the pattern has
# no field formats yet, so formats set in the UI survive
fmt=$(tr -d '\n' < config/dashboards/field-colors.json | sed 's/\\/\\\\/g; s/"/\\"/g')
for p in wazuh-alerts-* wazuh-archives-*; do
  case $(curl -sk -u "$A" "$D/api/saved_objects/index-pattern/$p") in
    *fieldFormatMap*) echo "$p: field formats exist, skipped" ;;
    *'"title"'*)
      curl -sk -u "$A" -X PUT "$D/api/saved_objects/index-pattern/$p" -H "osd-xsrf: true" \
        -H 'Content-Type: application/json' -d "{\"attributes\":{\"fieldFormatMap\":\"$fmt\"}}" >/dev/null
      echo "$p: field colors set" ;;
    *) echo "$p: index pattern not found, colors skipped" >&2 ;;
  esac
done

# AD 2.19.6 bug: its own checkpoint mapping makes samples.value_list a nested object, but the
# plugin writes a plain double array, so every checkpoint carrying cold-start samples is
# rejected (CheckpointWriteWorker MapperParsingException [samples.value_list]), the samples are
# lost and sparse HC detectors sit in INIT 0% forever. Create the index with value_list as double
# (as the plugin's forecast-checkpoint.json has it) before the plugin does; a broken one is
# replaced with the running detectors stopped. System index: needs the admin certificate.
K=config/wazuh_indexer_ssl_certs
ad_x() { curl -sk --cert $K/admin.pem --key $K/admin-key.pem "$@"; }
case $(ad_x "$U/.opendistro-anomaly-checkpoints/_mapping") in
  *'"value_list":{"type":"double"}'*) echo "anomaly checkpoints: mapping ok" ;;
  *'"value_list":{"type":"nested"'* | *index_not_found_exception*)
    run=$(ad_x "$U/.opendistro-anomaly-detector-jobs/_search?q=enabled:true&size=100&_source=false" | grep -o '"_id":"[^"]*"' | cut -d'"' -f4 || true)
    for id in $run; do curl -sk -u "$A" -X POST "$U/_plugins/_anomaly_detection/detectors/$id/_stop" >/dev/null; done
    ad_x -X DELETE "$U/.opendistro-anomaly-checkpoints" >/dev/null
    ad_x -X PUT "$U/.opendistro-anomaly-checkpoints" -H 'Content-Type: application/json' -d @config/anomaly-checkpoints.json; echo
    for id in $run; do curl -sk -u "$A" -X POST "$U/_plugins/_anomaly_detection/detectors/$id/_start" >/dev/null; done
    echo "anomaly checkpoints: index (re)created, restarted: $(echo $run)" ;;
  *) echo "anomaly checkpoints: mapping not readable (admin cert?), skipped" >&2 ;;
esac

# Anomaly detectors: create + start only when new; an existing name is left alone (it may
# have been stopped or tuned on purpose in the UI)
for f in config/anomaly/*.json; do
  r=$(curl -sk -u "$A" -X POST "$U/_plugins/_anomaly_detection/detectors" -H 'Content-Type: application/json' -d @"$f")
  id=$(echo "$r" | grep -o '"_id":"[^"]*"' | head -1 | cut -d'"' -f4)
  if [ -n "$id" ]; then
    curl -sk -u "$A" -X POST "$U/_plugins/_anomaly_detection/detectors/$id/_start" >/dev/null
    echo "$f: created + started ($id)"
  else
    echo "$f: exists, skipped"
  fi
done

# Alerting monitors (no notification channel yet: alerts show under Alerting → Alerts).
# Created only when the name is new; edits made in the UI are left alone.
for f in config/alerting/*.json; do
  name=$(grep -o '"name": *"[^"]*"' "$f" | head -1 | cut -d'"' -f4)
  r=$(curl -sk -u "$A" -X POST "$U/_plugins/_alerting/monitors/_search" -H 'Content-Type: application/json' \
      -d "{\"query\":{\"match_phrase\":{\"monitor.name\":\"$name\"}}}")
  case $r in
    *'"total":{"value":0'* | *'no such index [.opendistro-alerting-config]'*)  # none yet (fresh install)
      curl -sk -u "$A" -X POST "$U/_plugins/_alerting/monitors" -H 'Content-Type: application/json' -d @"$f" >/dev/null
      echo "$f: $name created" ;;
    *'"hits":{"total"'*) echo "$f: $name exists, skipped" ;;
    *) echo "$f: monitor search failed: $r" >&2 ;;
  esac
done
