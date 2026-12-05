#!/bin/sh
# Kural regresyon testi: tests/*.log dosyalarını çalışan manager'da wazuh-logtest'ten geçirir,
# tests/*.expect içindeki her kural ID'sinin tetiklendiğini doğrular.
# Kullanım (compose dizininde): sh test.sh
set -eu
cd "$(dirname "$0")"
fail=0
for log in tests/*.log; do
  exp=${log%.log}.expect
  got=$(docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest < "$log" 2>&1 \
        | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p")
  for id in $(cat "$exp"); do
    if echo "$got" | grep -qx "$id"; then echo "ok   $log → $id"; else echo "FAIL $log → $id"; fail=1; fi
  done
done
exit $fail
