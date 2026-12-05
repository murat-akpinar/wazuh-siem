# Wazuh SIEM özelleştirmesi

Resmi Wazuh 4.14 Docker stack'i + gömülü proje kuralları ve offense motoru. Wazuh kaynak koduna dokunulmaz.
Kullanıcıyla Türkçe konuş.

## Düzen
- `manager/` → manager container'ında `/var/ossec` üzerine kopyalanır (imajda `/wazuh-config-mount/`, her açılışta uygulanır).
- `config/` → resmi `wazuh-docker` v4.14.9 `single-node/config` kopyası. `config/wazuh_cluster/wazuh_manager.conf` = ossec.conf (proje eklemeleri `proje` yorumuyla işaretli).
- `Dockerfile` → `check` aşaması: offense self-test + `wazuh-analysisd -t`. Kural hatası build'i kırar.
- `docker/0z-project-perms` → init sonrası sahiplik düzeltmesi (kopyalanan dosyalar root:root geliyor).
- `tests/*.log` + `*.expect` → `test.sh` ile wazuh-logtest regresyonu.
- `tmp/docs/` → doğrulanmış notlar ve araştırma.

## Kural ID bloğu: 119900–119999
119900–09 offense · 119910–29 korelasyon · 119930–49 FIM. Yeni blok açmadan önce SOCFortress Wazuh-Rules ile çakışma kontrolü yap.

## Test döngüsü (test sunucusu: murat@192.168.1.151, Ubuntu, key + şifresiz sudo)
```sh
rsync -a --delete --exclude 'config/wazuh_indexer_ssl_certs/' ./ murat@192.168.1.151:wazuh/
ssh murat@192.168.1.151 'cd wazuh && docker compose build && docker compose up -d && sh test.sh'
```
Yeni kural = `tests/` altına örnek log + beklenen ID ekle.
Offense'i uçtan uca denemek için logtest yetmez (integration'ları tetiklemez). Logları `/var/ossec/queue/sockets/queue` soketine `1:/var/log/secure:<satır>` biçiminde gönder.

## Wazuh tuzakları (yaşandı)
- `timeframe`/`frequency` `<rule>` etiketinin özelliği olmalı, alt etiket olarak yazılırsa analysisd açılmaz.
- Wazuh'un kendi ID'si/alan adı hafızadan yazılmaz: `tmp/docs/dogrulanan-bilgiler.md`'ye veya v4.14.0 ruleset'ine bak.
- `wazuh-logtest -q` çıktısında kural ID'si yok, `test.sh` `-q`'suz çalışır.
- Sertifika dizini (`config/wazuh_indexer_ssl_certs/`) gizli, repoya ve rsync'e girmez.
