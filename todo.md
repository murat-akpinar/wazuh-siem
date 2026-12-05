# TODO

## Bitti (2026-12-05 · manager 192.168.1.151 · ajanlar 001 ubuntu-lab, 002 rocky-lab)
- [x] Docker stack, imaja gömülü kurallar, build'de kural doğrulaması, `test.sh`
- [x] Korelasyon 119910/119911 · offense motoru uçtan uca + varlık birleştirme
- [x] ISM saklama 90 gün (`ism.sh`) · `linux`/`windows` grupları manager DB'sinde kayıtlı
- [x] İki ajan bağlı (`linux` grubu, auditd) · CDB hash tespiti 119940 (suo5 ile test edildi)
- [x] Komut izleme + base64 tespiti 119950 (iki ajanda test edildi)

## 1. Gürültü tuning — "bizi patlatmayacak şekilde"
Ölçüm (son 24 saat, 6162 alarm):

| Kural | Adet | Ne | Karar |
|---|---|---|---|
| 80792 komut | 5297 (%86) | Wazuh'un kendi SCA/syscollector taramaları: `wazuh-modulesd`, `ps`, `dash`, `rpm`, `stat`, `findmnt`, `dpkg-query` | Ayıkla (aşağıdaki kurallarla) |
| 19007/19008/19009 SCA | ~630 | CIS benchmark sonuçları, 12 saatte bir | Kalsın, canlı akışta değil SCA ekranında izlenir |
| 5501/5502/5715 | ~130 | SSH/PAM girişleri (çoğu benim testlerim) | Kalsın |
| 80705 auditd config | 25 | auditd kuralı yükleme (benim kurulumum) | **Asla susturma** |

Adımlar (sıra önemli):
- [ ] **Önce arşivi aç:** `logall_json` + filebeat archives → susturduğumuz her şey `wazuh-archives-*`'te aranabilir kalsın (ISM 90 gün zaten kapsıyor). Böylece alarm ekranı temizlenir, adli kayıt kaybolmaz
- [ ] 80792 → `level="0"` alt kural: sadece Wazuh'un kendi taramalarının ürettiği iyi bilinen komutlar. Her değişiklikten sonra 119950 (base64) hâlâ tetikleniyor mu test et
- [ ] Ölçüm 1 hafta sonra tekrar: en çok tetiklenen 15 kural (sorgu: CLAUDE.md test döngüsüne eklenebilir)
- [ ] Offense eşiği/pencere (`custom-offense` başı). Not: SCA 19007 seviye 7, offense motoruna giriyor; tek başına offense açamıyor ama izle

**Asla susturulmayacaklar** (güncel saldırı teknikleri, tespiti kör eder):
- auditd'yi `auid=unset` ile filtreleme → webshell'in çalıştırdığı komutlar da `auid` olmadan gelir, **web saldırılarına kör oluruz**
- 80705 auditd config değişikliği (T1562.012 Impair Defenses: saldırgan audit'i kapatır)
- 553 dosya silme, 5402 sudo, 119940/119950 ve tüm 1199xx proje kuralları
- `base64`, `curl`, `wget`, `nc`/`ncat`/`socat`, `python*`, `perl` komutları (indirme/tünel/gizleme)

## 2. CVE önceliklendirme (güncel CVE'ye göre)
Envanter: ubuntu-lab 7638 CVE (500 Critical, 2756 High), rocky-lab 1268 (çoğu kernel paketi). Bu sayı elle takip edilemez.
- [ ] **CISA KEV listesi** (aktif istismar edilen CVE'ler) → CDB listesi + kural: ajandaki CVE KEV'de varsa yüksek seviye alarm. Listeyi periyodik güncelleyen küçük betik
- [ ] 4.14'te zafiyetler alarm akışına düşmüyor, sadece `wazuh-states-vulnerabilities-*` envanterinde. KEV kuralı için önce zafiyet olayının alarm olarak üretilip üretilmediğini doğrula; üretilmiyorsa command wodle ile envanteri sorgula
- [ ] Rocky kernel CVE'leri: `dnf update kernel` sonrası envanterin düştüğünü doğrula (tespitin canlı çalıştığının testi)

## 3. Dashboards (şu an boş)
- [ ] "SOC Canlı" kayıtlı arama: `rule.level >= 12 or rule.groups:offense`, 24 saat, 30 sn yenileme
- [ ] Pano: son offense'lar · seviyeye göre dağılım · en çok alarm üreten ajanlar · 1199xx proje kuralları · KEV CVE'leri
- [ ] `.ndjson` olarak repoya koy (`config/dashboards/`), import adımı README'de

## 4. Alerting / bildirim (şu an boş)
- [ ] Kanal seçimi: e-posta / Slack / Telegram
- [ ] Monitör: seviye ≥ 12 veya offense → bildirim. Aynı offense tekrarında susturma (bildirim seli olmasın)

## Bilinen sınırlar
- [ ] base64 tespiti (119950) `test.sh` ile kapsanmıyor (auditd zinciri gerekiyor), regresyon için ayrı yöntem lazım
- [ ] Web tarafı base64/encoded payload (webshell POST): web sunucusu ajanı gelince
- [ ] FIM alarmında whodata kullanıcı alanının gerçek adı → offense varlık listesini düzelt
- [ ] `etc/lists/blocklist-ip` içindeki örnek satırı sil, gerçek liste koy
- [ ] Rocky'de FIM kurallarını (119931 authorized_keys, 119932 hosts) gerçek değişiklikle test et

## Sonra
- [ ] Web sunucusu komut tespiti: web kullanıcısı (`www-data`/`nginx`/`apache`) shell komutu çalıştırırsa yüksek alarm (T1505.003 webshell)
- [ ] Windows'a Sysmon, ağ cihazlarından syslog + decoder'lar
- [ ] Uzun süreli korelasyon (7–30 gün): command wodle → indexer sorgusu → alarm
- [ ] UEBA basit hali: kullanıcı giriş saati / IP / host profili
- [ ] SOCFortress kural seti (ID çakışmasını kontrol et) · Sigma → Wazuh çevirici
- [ ] VirusTotal + Active Response (FIM'de yakalanan zararlı dosya)
- [ ] Volume yedekleme (wazuh_etc, wazuh_queue, indexer data)

## Notlar
- Homelab: varsayılan şifreler bilerek kalıyor.
- Wazuh 5.0 kural modelini değiştiriyor (Security Analytics / WCS); bu XML kurallar 4.x için.
- Kural dosyası repodan silinirse container volume'unda kalır (init sadece kopyalar, silmez); volume'dan da sil.
