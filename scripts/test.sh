#!/bin/sh
# Rule regression test: runs tests/*.log through wazuh-logtest on the running manager and
# checks that every rule ID in tests/*.expect fires.
# Usage (from the repo root): sh scripts/test.sh
set -eu
cd "$(dirname "$0")/.."
fail=0
# right after `up -d` the manager is still starting and every test would fail: wait (max ~3 min)
i=0
until echo 'Dec  6 00:00:00 h sshd[1]: test' | docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest 2>&1 | grep -q 'Phase 1'; do
  i=$((i + 1)); [ $i -gt 36 ] && { echo "wazuh-logtest not ready" >&2; exit 1; }
  sleep 5
done
for log in tests/*.log; do
  exp=${log%.log}.expect
  got=$(docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest < "$log" 2>&1 \
        | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p")
  for id in $(cat "$exp"); do
    if echo "$got" | grep -qx "$id"; then echo "ok   $log → $id"; else echo "FAIL $log → $id"; fail=1; fi
  done
done
exit $fail
