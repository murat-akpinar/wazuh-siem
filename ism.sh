#!/bin/sh
# Saklama politikasını indexer'a yükler (bir kere yeter; yeni indeksler otomatik alır,
# mevcut indekslere de ekler; ikinci çalıştırmada "already has a policy" uyarısı normal).
set -eu
cd "$(dirname "$0")"
U="https://localhost:9200" A="admin:${INDEXER_PASSWORD:-SecretPassword}"
seq=$(curl -sk -u "$A" "$U/_plugins/_ism/policies/wazuh-retention" | grep -o '"_seq_no":[0-9]*,"_primary_term":[0-9]*' || true)
q=""; [ -n "$seq" ] && q="?if_seq_no=$(echo "$seq" | grep -o '_seq_no":[0-9]*' | cut -d: -f2)&if_primary_term=$(echo "$seq" | grep -o 'term":[0-9]*' | cut -d: -f2)"
curl -sk -u "$A" -X PUT "$U/_plugins/_ism/policies/wazuh-retention$q" -H 'Content-Type: application/json' -d @config/ism-retention.json; echo
curl -sk -u "$A" -X POST "$U/_plugins/_ism/add/wazuh-alerts-*,wazuh-archives-*" -H 'Content-Type: application/json' -d '{"policy_id":"wazuh-retention"}'; echo
