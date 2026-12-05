# Wazuh SIEM customizations

[Türkçe](README_TR.md)

Official Wazuh 4.14.9 Docker stack. Project rules, FIM settings and the offense engine are baked into the manager image.

## Setup
```sh
docker compose -f generate-indexer-certs.yml run --rm generator   # first run: certificates
docker compose build      # includes offense self-test + rule syntax check
docker compose up -d
sh test.sh                # rule regression test
```
Dashboard: `https://<server>` · user `admin` · password `SecretPassword` (official default, **change it**).

Changing rules/settings: edit the file → `docker compose build && docker compose up -d`.

## Layout
```
manager/          → /var/ossec (rules, lists, shared agent groups, integrations/custom-offense)
config/           → official single-node config; wazuh_cluster/wazuh_manager.conf = ossec.conf
tests/            → sample logs + expected rule IDs
tmp/docs/         → notes
```

## Dashboard filters
- Offenses: `rule.groups:offense`
- Project rules: `rule.id:[119900 TO 119999]`

Assign agents to a group: `docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i <agent_id> -g linux`

## License
GPL-2.0. `config/` is taken from [wazuh-docker](https://github.com/wazuh/wazuh-docker).
