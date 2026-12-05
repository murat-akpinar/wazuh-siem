# Wazuh SIEM özelleştirmeleri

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
