# Wazuh SIEM özelleştirmeleri

[![License: GPL v2](https://img.shields.io/badge/license-GPL%20v2-1a1a1a?style=flat-square&labelColor=1a1a1a&color=8a6f3a)](LICENSE)
[![Built with Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-1a1a1a?style=flat-square&labelColor=1a1a1a&color=d8b66b)](https://claude.com/claude-code)
[![Status](https://img.shields.io/badge/status-active-1a1a1a?style=flat-square&labelColor=1a1a1a&color=4a9e6b)](https://github.com/murat-akpinar/wazuh-siem)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3595f9)](https://wazuh.com)
[![Docker](https://img.shields.io/badge/Docker-compose-1a1a1a?style=flat-square&labelColor=1a1a1a&color=2496ed&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Python](https://img.shields.io/badge/Python-3-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3776ab&logo=python&logoColor=white)](https://www.python.org)

[English](README.md)

Resmi Wazuh 4.14.9 Docker stack'i. Manager imajına proje kuralları, FIM ayarları ve offense motoru gömülü.

## Kurulum
```sh
docker compose -f generate-indexer-certs.yml run --rm generator   # ilk sefer: sertifikalar
docker compose build      # offense self-test + kural sözdizimi kontrolü dahil
docker compose up -d
sh test.sh                # kural regresyon testi
```
Panel: `https://<sunucu>` · kullanıcı `admin` · şifre `SecretPassword` (resmi varsayılan, **değiştir**).

Kural/ayar değişikliği: dosyayı düzenle → `docker compose build && docker compose up -d`.

## Düzen
```
manager/          → /var/ossec (rules, lists, shared ajan grupları, integrations/custom-offense)
config/           → resmi single-node config; wazuh_cluster/wazuh_manager.conf = ossec.conf
tests/            → örnek loglar + beklenen kural ID'leri
tmp/docs/         → notlar
```

## Panel filtreleri
- Offense'ler: `rule.groups:offense`
- Proje kuralları: `rule.id:[119900 TO 119999]`

Ajanları gruba ata: `docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i <ajan_id> -g linux`
