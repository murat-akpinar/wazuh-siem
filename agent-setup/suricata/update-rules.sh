#!/bin/bash
# New Suricata rules, every night from cron (install.sh). The result goes to the journal, which the Wazuh agent reads:
# 3 days without "rules renewed" raise 119916 (worker.py), whatever the reason. See: journalctl -t suricata-rules
cd "$(dirname "$0")" || exit 1
say() { logger -t suricata-rules -- "$1"; echo "suricata-rules: $1"; }
ctl() { docker exec suricata suricatasc -c "$1" 2>&1; }
if out=$(docker compose run --rm rules 2>&1 </dev/null) && out=$(ctl reload-rules) && out=$(ctl ruleset-stats); then
  loaded=$(grep -o '"rules_loaded": *[0-9]*' <<<"$out" | tr -dc 0-9)
  # ET Open has about 54000: far fewer is a broken download, not a renewal
  [ "${loaded:-0}" -ge 10000 ] && { say "rules renewed, $loaded loaded" >/dev/null; exit 0; }
fi
say "renewal FAILED: $(grep -v '<Info>' <<<"$out" | tail -n 3 | tr '\n' ' ' | cut -c1-600)" >&2
exit 1
