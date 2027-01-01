# Wazuh SIEM özelleştirmeleri

[![License: GPL v2](https://img.shields.io/badge/license-GPL%20v2-1a1a1a?style=flat-square&labelColor=1a1a1a&color=8a6f3a)](LICENSE)
[![Built with Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-1a1a1a?style=flat-square&labelColor=1a1a1a&color=d8b66b)](https://claude.com/claude-code)
[![Status](https://img.shields.io/badge/status-active-1a1a1a?style=flat-square&labelColor=1a1a1a&color=4a9e6b)](https://github.com/murat-akpinar/wazuh-siem)
[![Wazuh](https://img.shields.io/badge/Wazuh-5.0-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3595f9)](https://wazuh.com)
[![Docker](https://img.shields.io/badge/Docker-compose-1a1a1a?style=flat-square&labelColor=1a1a1a&color=2496ed&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Python](https://img.shields.io/badge/Python-3-1a1a1a?style=flat-square&labelColor=1a1a1a&color=3776ab&logo=python&logoColor=white)](https://www.python.org)

[English](README.md)

Resmi Wazuh Docker stack'inin (5.0 `v5/` altında, öncesi 4.14.9) üzerine kurulmuş, **alarm yığınını SOC'un işleyebileceği olaylara çeviren** bir katman: özel tespit kuralları, korelasyon, FIM kuralları ve QRadar tarzı bir **offense motoru**. Wazuh kaynak koduna dokunulmaz; her şey resmi imajın üstüne konfigürasyon olarak eklenir.

## Wazuh 5.0 (`v5/`)
Proje 2026-12-29'dan beri **Wazuh 5.0.0** üzerinde çalışıyor; ona ait her şey `v5/` altında. 5.0'da XML kural, integration ve manager'da betik yok, bu yüzden tespitler yeniden kuruldu: kural ID'leri, neyi yakaladıkları ve offense mantığı aşağıdaki tabloyla aynı, çalışma biçimi yeni. **Bu bölümden sonrası 4.14 stack'ini anlatır** (`manager/`, `config/`, `scripts/`); o dosyalar repoda duruyor.

| 4.14'te | 5.0'da |
|---|---|
| İmaja gömülü XML kurallar | `v5/rules/*.yml` içinde Sigma kuralları, `content.py` yükler. Eski ID etikettir: `wazuh.rule.tags:"wazuh4.r119953"` diye aranır |
| Seviye 0–15 | informational (0–3), low (4–6), medium (7–9), high (10–13), critical (14+) |
| Integration ve wodle'lar (offense, UEBA, yayılma, KEV, sağlık, blocklist) | Tek container, `worker.py`. Olayları ve finding'leri okur, sonucunu olay olarak geri yazar, `rules/worker.yml` onu finding yapar |
| Anomali eklentisi (5.0'da yok) | `worker.py`: sunucu başına hacim, kendi son 14 gününe göre; 2 gün geçmiş birikene kadar sessiz |
| `wazuh-alerts-*`, `wazuh-archives-*` | `wazuh-findings-v5-*` (90 gün), `wazuh-events-v5-*` (10-12 gün, en çok 6 GB) |
| Gürültüye karşı seviye 0 kurallar | `rules/core.yml` içinde tek filtre, `filter/known-noise/0`, ve kuralların kendi istisnaları |

### Kurulum
Docker Engine + Compose eklentisi, `python3-yaml`, 8 GB RAM, 40 GB disk (yalnız CVE verisi yaklaşık 12 GB). Sunucuda, repodan:
```sh
cd v5
HOST_IP=<ajanların bağlanacağı adres> bash setup.sh
```
Sertifika ve parolaları üretir, stack'i başlatır, kuralları, monitörleri, müdahale kanallarını ve panoları yükler, cron'ları kurar (yedek 02:15 UTC, disk bekçisi) ve ilk yedeği alır. 4.14 manager'ının ajanlarını devralmak için `BACKUP=/var/backups/wazuh/manager-<tarih>.tgz` ekle. Panel: `https://<sunucu>`, kullanıcı `admin`, parola `config/credentials/indexer.env` içinde (yalnız root ve sahibi okur, git'e girmez).

Parolalar: panelinkini (kullanıcı `admin`) **görmek** için, `=` işaretinden sonrası:
```sh
sudo grep ADMIN config/credentials/indexer.env
```
**Değiştirmek** için imajın aracı. Bu araç mevcut parolayı göstermez: her çalıştığında yenisini koyar, bir kez ekrana yazar ve dosyaya işleyen `sed` satırını verir. O satır ve yeniden başlatma yapılmazsa worker offense üretmeyi bırakır, yedek de başarısız olur (yalnız dosyayı düzenlemek çalışan stack'te hiçbir şeyi değiştirmez):
```sh
docker compose exec wazuh.indexer /password-tool.sh --user admin     # kendi parolan: printf '%s\n' '<parola>' | docker compose exec -T wazuh.indexer /password-tool.sh --user admin --stdin
# ekrana yazılan sed satırını çalıştır, sonra:
docker compose restart wazuh.worker                                  # o zamana kadar eski dosyayı görür: her işi 401 ile düşer
```
`content.py`, `backup.py`, `monitors.py`, `dashboards.py`, `~/q5` ve `~/d5` dosyayı her çalıştığında okur, bir şey gerekmez. Kural: 12-64 karakter, küçük ve büyük harf, rakam ve `. , _ + : @ % ^ = ~ -` işaretlerinden biri. Yerel stack'te ölçüldü (2026-12-30): sonrasında kural testi, panel girişi ve worker sorunsuz. Öbür hesaplar (`kibanaserver`, `wazuh-manager`, `wazuh.manager`'daki API hesapları) aynı yoldan gider ve daha çok komut yazdırır; burada denenmedi.

Ajanlar: 4.14 ajanları 1514 üzerinden çalışmaya devam eder. `HOST_IP=... bash upgrade-agent.sh` sunucunun kendi Debian/Ubuntu ajanını 5.0'a yükseltir, `AGENT=root@<makine>` ile başka makineninkini ssh üzerinden (root ya da parolasız sudo); 4.14'e dönüş yoktur. auditd'siz konteynerlerde denendi (2026-12-30): ID, ad, gruplar ve yerel `ossec.conf` kalır, yaklaşık 2 dakikalık log satırı kaybolur, karantina çalışır; IP engeli orada `iptables` ve onu kullanma yetkisi ister. Aynı gün iki gerçek LXC makinede yapıldı (systemd var, auditd yok): karantina çalışıyor, 1 dakikalık IP engeli kondu ve kalktı. `AGENT=` sunucudan o makineye ssh girişi ister; sunucunun orada anahtarı yoksa ilk adımda, hiçbir şey değiştirmeden durur (sshd'deki `DisableForwarding yes` iletilen anahtarı da engeller). Komut izleme için `agent-setup/linux-audit.rules` gerekir, [aşağıdaki](#kurulum-414) gibi.

| Port | Kim |
|---|---|
| 1517/tcp | 5.0 ajanları |
| 1514, 1515/tcp | 4.14 ajanları: olay, kayıt |
| 443/tcp | panel |
| 55001, 9201/tcp | manager API ve indexer, yalnız loopback |

### Güncelleme
Repoda düzenle, sonra:
```sh
rsync -a --exclude __pycache__ v5/ ubuntu:wazuh5/        # --delete asla: parolalar ve durum yalnız orada
rsync -a manager/integrations/ ubuntu:wazuh5/integrations/ && rsync -a tests/ ubuntu:wazuh5/tests4/
ssh ubuntu 'cd wazuh5 && python3 content.py deploy && python3 content.py test && python3 content.py promote-custom'
ssh ubuntu 'cd wazuh5 && docker compose restart wazuh.worker'     # worker.py, content.py ya da integrations/ değiştiyse
```
`deploy` test alanını doldurur, `test` bütün örnek logları orada dener (`tests/`, `v5/tests/`), `promote-custom` canlıya alır. Gürültü filtresi istisna: `deploy` onu hemen canlıya koyar. Gerisini `python3 monitors.py`, `respond.py setup` ve `dashboards.py load` günceller. `python3 -B tests/e2e.py` canlı zinciri yaklaşık 5 dakikada dener: zararsız web, SSH, komut ve dosya izleri → olay → finding → offense → karantina → monitör → pano. Gerçek alarm üretir.

### Yedek ve geri yükleme
```sh
sudo python3 -B backup.py                    # manager, ayarlar, indexer snapshot -> /var/backups/wazuh5, son 7
sudo python3 -B backup.py verify             # en yenisini geçici yere açar, geri geleni sayar
sudo python3 -B backup.py restore <damga>    # manager'ı geri koyar
```
Ham olaylar yedekte yoktur. Yeni makine: ayar arşivini aç, sonra `HOST_IP=<eski adres> RESTORE=<damga> bash setup.sh`; ajan anahtarlarını ajan portları açılmadan yerine koyar. Tam komutlar, bulgular ve panolar için olanlarla birlikte `backup.py`'nin başında. Yedek aynı diskte: `scripts/backup-pull.sh` ile her gece başka makineye kopyala (kurulumu dosyanın başında).

### Karantina ve IP engeli
- 119940 (`rules/ioc.yml`'deki proje listesinde olan hash) dosyayı yazıldıktan 2-3 dakika sonra kendiliğinden `/var/ossec/quarantine`'e taşır. Hiçbir şey silinmez. Sonuç: 119941 ya da 119942.
- `python3 respond.py block <ajan> <IP> [dakika]` ajandan adresi engellemesini ister, süre bitince ajan kaldırır. Sonuç geri gelmez: uygulanıp uygulanmadığı ajanın `active-responses.log` dosyasındadır. Yerel ağlar izin listesinde. Hiçbir kural kendiliğinden IP engellemez.
- İkisi de 5.0 ajanı ve orada bir kez `sudo python3 -B respond.py install` ister (`upgrade-agent.sh` bunu yapar).

### Ağ (Suricata)
Suricata sunucunun ağ arayüzünü dinler; alarmları, bağlantıları (kaynak, hedef, port, bayt), DNS sorgularını ve TLS adlarını yazar, o sunucunun Wazuh ajanı gönderir. Hiçbir şeyi engellemez, yalnızca kurulu olduğu makinenin trafiğini görür. Docker ve yaklaşık 600 MB RAM ister:
```sh
sudo bash agent-setup/suricata/install.sh <arayüz>      # imaj, kurallar (ET Open, her gece yenilenir), log döndürme, ajan
```
| ID | Seviye | Ne |
|---|---|---|
| dokuz stok kural | kategoriye göre | Suricata imzaları: istismar, C2, zararlı yazılım, tarama, sızıntı |
| 119973 | high | Sunucunun yanıtı saldırının tuttuğunu gösteriyor (`ATTACK_RESPONSE`; stokta: informational) |
| 119974 | high | Bizim sunucu engel listesindeki bir adrese bağlanıyor |
| 119975 | medium | Reverse shell, madenci ya da IRC'nin alışılmış portuna bağlanıyor (4444, 1337, 3333…) |
| 119976 / 119977 | medium / high | 10 dakikada bir adresin 20 ya da daha çok TCP portu denendi: dışarıdan / bizim sunucudan |

Paketin kaynağı bizim sunucumuz olsa da puan karşı taraftaki adresin offense'ine yazılır. Suricata'sı susan sunucu 119917, kuralları 3 gündür yenilenmeyen sunucu 119916 üretir (`update-rules.sh`, her gece; nedeni: `journalctl -t suricata-rules`). 2026-12-31'den önceki kurulumda `install.sh` bir kez daha koşulmalı, yoksa 3 gün sonra 119916 gelir.

### Komut ve dosya alarmlarının kaynak IP'si
| ID | Seviye | Ne |
|---|---|---|
| 119978 / 119979 | low | Kendisinde IP olmayan, medium ve üstü komut ya da dosya alarmının arkasındaki kaynak IP. 119978: komutun audit oturumundan, kesin, `sudo` sonrasında da. 119979: aday, o kullanıcının önceki bir günde girdiği adresler (dosya değişikliğinde oturum numarası yok). auditd / whodata ister; cron ve servisler için çıkmaz |

### Container imajları (Trivy)
`agent-setup/trivy-scan` her gece çalışan container'ların imajlarını tarar, HIGH/CRITICAL CVE başına bir satır yazar ve CISA KEV ile kendisi karşılaştırır; o sunucunun Wazuh ajanı gönderir. Her Docker host'unda ([Trivy](https://trivy.dev/latest/getting-started/installation/) gerekir):
```sh
sudo install -m 755 agent-setup/trivy-scan /usr/local/sbin/
echo '30 3 * * * root /usr/local/sbin/trivy-scan' | sudo tee /etc/cron.d/trivy-scan
```
Sonra `/var/ossec/etc/ossec.conf`'a şunu ekle ve ajanı yeniden başlat (4.14'ten devralınan paylaşılan `linux` grubunda aynı blok var; 5.0 ajanının onu oradan okuduğu denenmedi):
```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/trivy/findings.json</location>
    <only-future-events>no</only-future-events>
  </localfile>
</ossec_config>
```
| ID | Seviye | Ne |
|---|---|---|
| 119991 / 119992 | high / low | Container imajında kritik / yüksek CVE |
| 119993 | high | CVE CISA KEV'de (üsttekilerin yerine çıkar) |
| 119994 | high | Container imajı taranamadı: CVE'leri sıfır değil, bilinmiyor |
| 119995 | medium | `trivy-scan` KEV listesini yükleyemedi: o taramadaki CVE'lerin aktif istismar edilip edilmediği bilinmiyor |
| 119916 | high | 30 saattir tarama yok ya da sunucuda Docker çalışıyor ama hiç taranmamış (`trivy-scan` bulgu olmasa da her çalışmayı bir satırla bitirir) |

Offense puanına girmezler. 119993 KEV panellerinde ve `wazuh-kev`'de görünür; 119991, 4.14'teki gibi `wazuh-critical-alerts`'i tetiklemez. Düzelten sürüm `event.reason`'da, "fidye yazılımı kullanıyor" bilgisi `vulnerability.category`'de. İmaj yenilenene kadar her bulgu her gün yeniden gelir.

### Panolar ve monitörler
12 pano, ana ekran `SOC Overview`: SOC Overview, SOC Triage, MITRE ATT&CK, Authentication, Commands, FIM, SCA, Vulnerabilities, Web traffic, Network, Threat Hunting, SIEM Health. `dashboards.py` üretir; `load` arayüzde yapılan değişikliğin üzerine yazar, `check` her panelin sorgusunu çalıştırır. Monitörler (Alerting): `wazuh-offenses`, `wazuh-critical-alerts` (critical ya da proje kuralından high), `wazuh-kev`, `wazuh-anomalies`, `wazuh-worker-silent`, `wazuh-quarantine`. Bildirim kanalı kurulu değil.

### Bilinen eksikler
- Yeni makinede kurtarma (`RESTORE=`) Docker'da boş volume'larla ve çalışmaya devam eden bir 5.0 ajanıyla prova edildi (2026-12-30); gerçek makinede ve 4.14 ajanlarıyla denenmedi. `BACKUP=` ile 4.14 ajanlarını devralma orada tekrarlanmadı.
- Komutların yaklaşık %1'i parça parça gelir: çekirdek iki sürecin denetim kayıtlarını satır satır karıştırır, ajan yalnız yan yana satırları birleştirir. Program ve argümanı birlikte isteyen kural bunları kaçırır; reverse shell kuralları 119956 ve 119963 argümanlı parçayı da yakalar.
- Yavaş yazılan dosyanın hash'i dosya daha boşken alınabilir; 119940 onu sonraki taramaya (12 saat) kadar kaçırır. Ajan açılışının ilk saniyelerinde, canlı izleme başlamadan yazılan dosya için de aynısı geçerli.
- 4.14 ajanları karantina ve engel komutu almaz. LXC'de auditd yok: komut kuralları ve "kim değiştirdi" bilgisi yok.
- Ağ: yalnız TCP taraması (UDP imzalara kalır), çok makinede tek port denemesi sayılmaz. Şifreli trafiğin içeriği görülmez.
- Container imajları: `trivy-scan` KEV listesini (CISA'nın GitHub kopyası) yükleyemezse eski kopya kullanmaz: o gün 119993 yerine 119995 çıkar, CVE 119991 ya da 119992 olarak, `vulnerability.category`'de `cisa-kev-unknown` ile gelir. İmajların `Vulnerabilities` panosunun altında kendi bölümü var: imaj başına CVE, taranamayan imajlar, KEV.
- Taşınmadı: VirusTotal.
- Stok kurallar tek tek düzenlenemez, kapatılamaz. "Sudo command targeting a persistence path" yalnızca `/etc/cron.d` okuyan uzun bir `bash -c` satırında da çıkar; offense puanı bunları saymaz, finding görünmeye devam eder.

## Neden?

Kutudan çıkan Wazuh çok alarm üretir ama tek başına bir hikâye anlatmaz:

- **Alarm seli.** Lab ortamında 24 saatte ~6000 alarm ölçtük. Bunların %86'sı Wazuh'un kendi taramalarının ürettiği komut kayıtlarıydı. Bu kadar alarmın arasında gerçek saldırı kaybolur.
- **Olaylar birbirinden kopuk.** Aynı IP'den gelen brute force, ardından başarılı giriş, ardından `authorized_keys` değişikliği; Wazuh'ta üç ayrı satırdır. Saldırının bir bütün olduğunu analistin kendisi birleştirmek zorundadır.
- **Elle yapılan değişiklik kaybolur.** Container'a girip kural düzenlemek; yeniden kurulumda, güncellemede ya da başka sunucuda tekrarlanamaz. Hatalı bir kural analysisd'yi açılmaz hale getirir ve bu ancak üretimde fark edilir.
- **Kör noktalar.** Varsayılan kurulum çalıştırılan komutları, gizlenmiş (base64) komutları, bilinen zararlı dosya hash'lerini ve web dizinine düşen script dosyalarını görmez.

## Hedef

1. **Az ama anlamlı alarm:** Analist tek tek alarmlara değil, varlık (IP / kullanıcı / host) başına skorlanmış **offense**'lara bakar.
2. **Kod olarak SIEM:** Tüm kurallar, listeler, ajan grupları ve ayarlar git'te. `docker compose build` ile her yerde aynı sonuç.
3. **Bozuk kural üretime çıkmaz:** Build aşaması kuralları doğrular, hata varsa imaj oluşmaz.
4. **Tespitler testli:** Her kuralın örnek logu ve beklenen ID'si var, regresyon tek komutla çalışır.

## Resmi Wazuh'tan farkları

| Özellik | Resmi Wazuh (wazuh-docker) | Bu proje |
|---|---|---|
| Alarm gruplama | Her alarm ayrı satır | Varlık başına skorlanan **offense** (QRadar tarzı) |
| Korelasyon | Hazır kurallarda sınırlı | Brute force → başarılı giriş, kara liste IP girişi |
| Komut izleme | Yok (auditd ayrıca kurulmalı) | Hazır auditd kuralları + base64/gizlenmiş komut tespiti |
| Zararlı hash | Yok | CDB listesiyle hash eşleştirme |
| FIM | Genel dosya değişikliği alarmı | Webshell, `authorized_keys`, `hosts` için özel kurallar |
| Kural yönetimi | Container içinde elle düzenleme | Git'te; imaja gömülü, her açılışta uygulanır |
| Kural doğrulama | Hata analysisd açılışta çıkar | Build aşamasında; bozuk kural imaj üretmez |
| Test | Yok | `scripts/test.sh` ile wazuh-logtest regresyonu |
| Ajan grupları | Elle oluşturulur | `linux` / `windows` grupları repodan dağıtılır |
| Veri saklama | Sınırsız (disk dolar) | 90 günlük ISM politikası |
| Wazuh kaynak kodu | — | Değişmedi; sürüm güncellemesi `.env`'de tek satır |

## Ne yapıyor?

### Offense motoru (`manager/integrations/custom-offense`)
Seviye ≥ 7 her alarm Wazuh integratord üzerinden motora gelir. Motor:
- Alarmı ilgili **varlıklara** (kaynak IP, kullanıcı, ajan) bağlar; kullanıcı ve IP adlarını normalleştirir (`DOMAIN\user`, `user@domain`, `::ffff:` vb.).
- Varlık başına 1 saatlik kayan pencerede **skor** hesaplar: farklı kuralların en yüksek seviyeleri + her ek MITRE taktiği için bonus. Aynı kuralın tekrar etmesi skoru şişirmez.
- Skor eşiği (40) ve en az 2 farklı kural sağlanırsa offense açar. Offense, Wazuh'a geri olay olarak gönderilir ve **119901–119903** kurallarıyla orta / yüksek / kritik alarm olur.
- Aynı varlık için tekrar offense açmaz, ancak skor ikiye katlanırsa **tırmandırır**. Tek alarm birden fazla varlığı eşiğin üstüne çıkarırsa tek offense'ta birleştirir.

Sadece Python standart kütüphanesi ve SQLite kullanır, ek bağımlılık yoktur. Ayarlar dosyanın başındadır.

### Kurallar (ID bloğu 119900–119999)
| ID | Ne yakalar |
|---|---|
| 119901–119903 | Offense (orta / yüksek / kritik) |
| 119910 | SSH brute force sonrası başarılı giriş |
| 119911 | Kara listedeki IP'den başarılı giriş (`lists/blocklist-ip`) |
| 119912 | Kara listedeki IP'den web isteği. `lists/blocklist-ip` 6 saatte bir `integrations/blocklist-update` ile yenilenir (blocklist.de saldırganları, Spamhaus DROP, abuse.ch Feodo C2; ~35 bin anahtar), restart yok, ruleset reload. Kendi satırlarını `ip:herhangi-not` (bir /24 için `a.b.c.:not`) olarak ekle; değeri `feed:` ile başlayan satırlar her çalışmada yenilenir |
| 119913 | Aynı IP'den başarılı web saldırısından (31106) sonra 10 dk içinde başarılı giriş |
| 119914 | Son 30 günde herhangi bir sunucuya saldırmış (web saldırısı, tarama, başarısız giriş; sadece 4xx yanıt, stok 31101, sayılmaz) IP'den başarılı giriş; `integrations/slow-correlation`, saatlik |
| 119915 / 119916 / 119917 | SIEM öz denetimi, `integrations/siem-health` saatlik: canary (3) bir sonraki çalışmaya kadar `wazuh-alerts-*`'e ulaşmalı; başarısız her denetim (12): canary yok, offense DB bozuk, anomali sonucu var ama 119920/119921 alarmı yok, başlatıldıktan 12 saat sonra hiçbir anomali detektörü RUNNING değil; 119917 (12, ajana yönlendirilir): ajan başka log gönderirken auditd 1 saattir sessiz; 119964 (12, ajana yönlendirilir): son 24 saatte raporlayan ajan 1 saattir hiçbir şey göndermedi (durduruldu, öldürüldü ya da bağlantısı kesildi; kendi `systemctl stop`'u hiç gelmez) |
| 119918 / 119919 | Yayılma (`integrations/ueba-check`): kaynak IP'si izlenen başka bir sunucunun kendi adresi olan giriş (syscollector ağ envanteri, container köprüleri hariç) (5); kaynak sunucu son 24 saatte offense ya da seviye ≥ 12 alarm üretmiş (13, ele geçirilmiş sunucudan pivot) |
| 119920 / 119921 | Sunucuda anomali (detektör puanı > 0,7 / ≥ 0,9), `integrations/anomaly-check`'ten |
| 119922 / 119923 / 119924 | Kullanıcının son 30 gününe göre olağandışı uzak giriş (`integrations/ueba-check`): yeni host ya da saat (5) / yeni kaynak IP (8, offense'a girer) / yeni IP + başka bir sapma (10) |
| 119930 | Web dizinine script dosyası eklendi (webshell): `.php` ve `.php5` gibileri, `.phtml`, `.phar`, `.jsp(x)`, `.asp(x)`, `.ashx`, `.cgi`, `.pl`, `.py` |
| 119931 | `authorized_keys` değişti (kalıcılık); `/root/.ssh` ve her `/home/*/.ssh` `report_changes` ile izlenir, alarm eklenen anahtarı gösterir |
| 119932 | `hosts` dosyası değişti |
| 119933 | `/usr/bin`, `/usr/sbin`, `/usr/local/bin` ya da `/usr/local/sbin`'e paket yöneticisi dışında dosya eklendi/değişti (whodata süreci ≠ dpkg/rpm/dnf) |
| 119934 | `/etc/ld.so.preload` yazıldı (13, kütüphane preload rootkit'i) |
| 119935 | sudoers / `sudoers.d` paket yöneticisi dışında değişti (12) |
| 119936 | `/etc/passwd`, `shadow`, `group`, `gshadow` hesap aracı (`useradd`, `passwd`...) ya da paket yöneticisi dışında doğrudan yazıldı (12) |
| 119937 | Cron (`/etc/cron*`, `/var/spool/cron`) ya da `/etc/systemd/system`'deki systemd birimi paket yöneticisi dışında yazıldı (10) |
| 119938 | PAM (`/etc/pam.d`) ya da giriş kabuğu ayarı (`profile`, `profile.d`, `bashrc`, `environment`) değişti (10) |
| 119939 | Fidye yazılımı tuzağı (`agent-setup/decoy-files`, `/home`, `/srv`, `/root/.wazuh-decoy`) değişti, silindi ya da eklendi (13); 119943 (0) ajanın onlara ilk bakışını gizler |
| 119944 | İzlenen dizinde fidye yazılımı çıktısı: fidye notu (`HOW_TO_DECRYPT*`, `*restore_files*`, `_readme.txt`...) ya da bilinen fidye uzantısı (`.locky`, `.lockbit`, `.encrypted`...) (13). `/home` verisinin toplu şifrelenmesi sadece tuzaklarla görülür |
| 119940 | Bilinen zararlı dosya hash'i (`lists/malware-hashes`; EICAR test hash'i içinde) → karantina active response |
| 119941 / 119942 | Zararlı dosya ajanda karantinaya alındı / alınamadı (sebep: sistem dizini, hash değişti, symlink, dosya yok) |
| 119950 | base64 çalıştırıldı (gizlenmiş komut) |
| 119953 | Web sunucusu kullanıcısı (`www-data`/`nginx`/`apache`) program çalıştırdı: webshell / RCE (seviye 12). Stok 92600–92606 (seviye 0 python exec, seviye 6 `ps aux`, `ls -aR`, `lscpu`, `scp`) exec'i 80792'den önce alsa da tetiklenir. Web sunucusu kullanıcısının reverse shell'i, container kaçışı ya da log silmesi daha özel 119955–57 / 119961 / 119963 olarak gelir (bunlar 119953'ün de çocuğu, seviye aynı) |
| 119955 / 119956 | Reverse shell (12): `-e`/`-c`/`--exec` ile netcat; `/dev/tcp` ya da `/dev/udp` yönlendirmesi, `socat exec:`/`system:` (argümanlar düz ya da auditd hex olarak aranır) |
| 119957 | Container kaçışı hazırlığı (12): `--privileged`, `--pid=host`, host kökü (`-v /:/...`) ya da docker soketi bağlı `docker`/`podman`/`nerdctl`; `nsenter -t 1` |
| 119958 | `/etc/shadow` ya da `gshadow`'u giriş/hesap yığını ve Wazuh dışında biri okudu (12, T1003.008; okuma izi `linux-audit.rules`'ta); 119962 (0) = bilinen okuyucular (sshd, sudo, cron, systemd, unix_chkpwd, passwd araçları, syscheck/SCA); 119967 (0) = her `apt install`'da okuyan debconf ve adduser (perl) |
| 119959 / 119960 | Keşif patlaması: aynı uid'den 60 sn içinde 4 keşif komutu, sonuncusu öncekilerden farklı bir araç (`whoami`, `hostname`, `ip`, `ss`, `netstat`, `getent`, `getcap`, `crontab`...) (10). `id`/`uname`/`env`/`find` sayılmaz: Ubuntu'nun MOTD'si her SSH girişinde çalıştırır |
| 119961 | Savunma atlatma (12): kabuk geçmişi bir programla silindi (`ln -sf /dev/null ~/.bash_history`, `rm`/`truncate`/`shred`), `/var/log`'taki güncel loglar kesildi/silindi, `auditd`, `rsyslog`, `systemd-journald` `systemctl` ile durduruldu/kapatıldı/maskelendi/öldürüldü (logrotate'in `kill -s HUP`'ı hariç). `history -c` / `unset HISTFILE` kabuk iç komutu, auditd görmez; RHEL'in eski `service auditd stop`'u systemctl'i atlar, sadece 119917 görür (1 saat sonra) |
| 119963 | Python reverse shell (12): `socket` ile `pty`/`dup2`/`subprocess` aynı argümanda (düz ya da auditd hex) |
| 119965 | Geçici dizinden çalıştırma (10): `/tmp`, `/var/tmp` ya da `/dev/shm` içindeki bir program, ya da oradaki bir betiği çalıştıran yorumlayıcı (sh/bash/python/perl/php/node...), mutlak yolla ya da çalışma dizini oradayken göreli yolla. Saldırganlar indirdikleri yükü buraya koyar; sadece geçici dosyayı argüman alan komutlar (`rm`, `cat`) eşleşmez |
| 119966 | Webshell kaynağı (12): web sunucusu kullanıcısının komutunu çalıştıran web isteği (119953'te IP yok). `integrations/webshell-source` (5 dakikada bir) her 119953'ü aynı sunucuda 10 saniye içindeki web istekleriyle eşleştirir (önce betik URL'si, sonra komutu içeren URL) ve kaynak IP'yi, URL'yi ve komut satırını bildirir (ham audit kaydından çözülür: auditd `sh -c -- 'komut'`'u hex yazar, stok decoder atar; komut metni sadece burada görünür); saldırgan IP panolarda görünür ve offense alır. Sınır: nginx isteği bitince loglar, webshell'den başlatılan reverse shell ya da uzun komut eşleşmez (açık kalan isteği 119987 yakalar) |
| 119968 | Webshell yükleme (13): aynı entegrasyon, web sunucusu kullanıcısının web köküne yazdığı betiği (whodata kullanıcısı `www-data`... olan 119930: formdan yükleme, IP yok) onu taşıyan istekle eşleştirir |
| 119951–119952 | Seviye 0: Wazuh ajanının kendi komutları (gürültü; arşivde kalır) |
| 119954 | Seviye 0: docker'ın veth'i promiscuous modda (her container açılışında 80710); gerçek ağ kartı hâlâ alarm verir |
| 119970 / 119971 | Ajandaki CVE CISA KEV'de (aktif istismar) / fidye yazılımında da kullanılıyor |
| 119972 | Aynısı, `internet-facing` grubundaki bir ajanda (seviye 14). İnternetten erişilen sunucuları gruba ekle: `agent_groups -a -i <id> -g internet-facing` (işletim sistemi grubunun yanına) |
| 119991 / 119992 | Container imajı (Trivy): kritik / yüksek CVE |
| 119993 | Container imajındaki CVE CISA KEV'de (seviye 13) |
| 119980–119986 | Web isteğinin URL'sinde saldırı: reverse shell, komut enjeksiyonu, Log4Shell (User-Agent / Referer'da da), base64 ile gizlenmiş komut, PHP wrapper / dosya dahil etme, bulut metadata SSRF, `/etc/passwd` gibi dosya okuma. Sadece URL: POST gövdesi access log'da yok |
| 119987 / 119988 | 5 dakikadan uzun açık kalan web isteği (HTTP tüneli: suo5, reGeorg) / 10 MB üstü istek. Aşağıdaki nginx log satırı gerekir |
| 119989 | Stok 31103'ün kaçırdığı SQL enjeksiyonu yoklaması (7): parametre değerinden sonra tırnak, boolean/yorum kuyruğu, `sleep()`/`benchmark`/`waitfor delay` |
| 119925 | Gizli / ayar dosyası yoklaması (6): `.env`, `.git/`, `.aws/`, Spring actuator, `phpunit eval-stdin.php`... İnternetteki her tarayıcı gönderir, offense bonusunun altında kalır |

Blok, topluluk kural setleriyle (SOCFortress vb.) çakışmayacak şekilde seçildi.

### Diğer
- **Komut izleme:** `agent-setup/linux-audit.rules` her `execve`/`execveat`'i auditd ile kaydeder; 119950 gibi kurallar buna dayanır.
- **Ajan grupları:** `linux` / `windows` grup ayarları `manager/etc/shared/` altında, repodan dağıtılır.
- **Arşiv:** tüm olaylar `wazuh-archives-*`'e gider; seviye 0 kuralların susturduğu her şey aranabilir kalır.
- **CISA KEV:** `manager/integrations/kev-check` günde bir zafiyet envanterini KEV ile eşleştirir, ajan/CVE başına alarm üretir (4.14 ilk tam taramada alarm üretmiyor).
- **UEBA (basit):** `integrations/ueba-check` (10 dakikada bir) her uzak girişi (kaynak IP'li `authentication_success`, ör. sshd) aynı kullanıcının son 30 günlük girişleriyle karşılaştırır: yeni kaynak IP, o host'a ilk giriş, hiç kullanılmamış saat (±1 sa). Bir kullanıcıyı değerlendirmek için 5 eski giriş (saat için 20) gerekir; tek yeni IP'den gelen giriş seli bir kez alarm üretir. Yerel giriş ve sudo (kaynak IP yok) profillenmez.
- **Karantina (active response):** 119940 (ve açılınca VirusTotal'ın 87105'i) ajanda `agent-setup/quarantine`'i çalıştırır: dosya `/var/ossec/quarantine`'e mod 000 ile taşınır (kanıt olarak kalır, `mv` ile geri konur), asla silinmez. Önce hash'i yeniden hesaplar; symlink'leri, hard link'leri ve sistem dizinlerini (`/usr`, `/etc`, `/boot`…; gerçek üst dizine göre, symlink'li üst dizin oraya yönlendiremez) reddeder (oradaki bir yanlış pozitif sistemi bozar, sadece 119942 alarmı). `/var/www`'ye bırakılan EICAR `.php` ile uçtan uca test edildi. Realtime FIM dizini ajan açılırken var olmalı, yoksa sadece 12 saatlik taramada görülür (dizini oluşturunca ajanı yeniden başlat). **VirusTotal** `wazuh_manager.conf`'ta yorum satırı olarak hazır: API anahtarı gerekir (repoya asla girmez) ve sadece 119930/119933 dosyalarını gönderir (ücretsiz katman: 4/dk, 500/gün).
- **Container imajları (Trivy):** Wazuh'un zafiyet tespiti sadece host'un deb/rpm paketlerini görür. `agent-setup/trivy-scan` (Docker host'larında günlük cron) çalışan container'ların imajlarını, işletim sistemi ve uygulama bağımlılıklarıyla (jar, pip, npm, Go) tarar, HIGH/CRITICAL bulgu başına bir satırı `/var/log/trivy/findings.json`'a yazar; ajan bunu gönderir. CISA KEV'i kendisi indirip eşleşmeleri işaretler (119993). Bunlar duruş bilgisi, olay değil: offense motoruna girmez. Sınırlar: Trivy DB'si ve KEV için internet gerekir; bulgular her gün yeniden raporlanır.
- **nginx istek boyutu/süresi (119987/119988):** combined formatın sonuna iki alan ekleyin: `log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_length $request_time';` ve `access_log /var/log/nginx/access.log main;`. Hazır decoder satırı yine çözer.
- **Load balancer arkasında:** `<istemci IP> - <LB IP> [...]` ile başlayan satır (önce X-Forwarded-For) `srcip` = istemci olarak çözülür (test edildi). X-Forwarded-For zincir taşırsa (`a, b`) decoder ikinci adresi alır; daha sağlamı nginx'te `set_real_ip_from <LB>; real_ip_header X-Forwarded-For;` ile istemciyi `$remote_addr`'a koymak.
- **Web sunucu logları:** Linux ajanları nginx/apache/httpd access ve error loglarını okur (`manager/etc/shared/linux/agent.conf`); hazır web kuralları (SQLi, XSS, traversal, tarayıcılar) çalışır. Web sunucusu Docker'daysa log dizinini host'ta aynı yola bağlayın (ör. `/var/log/nginx`) ya da o dizin için `<localfile>` ekleyin. Web saldırı alarmları (seviye 6) ikinci bir `<integration>` bloğuyla offense motoruna da gider.
- **Anomali tespiti:** `config/anomaly/` altında dört OpenSearch detektörü, bkz. [Panolar, anomali detektörleri ve alerting](#panolar-anomali-detektörleri-ve-alerting). Her detektör her sunucunun kendi normalini öğrenir (`agent.name`'e göre bölünmüş); `manager/integrations/anomaly-check` (10 dakikada bir) sonuçları o sunucuya ait alarma çevirir. Böylece Threat Hunting'de, `SOC Overview` anomali panelinde ve offense motorunda görünürler (seviye 8: ajan üzerinde ek sinyal, tek başına saldırı değil). Yeni detektör ilk sonuç için ~5,5 saat veri ister.
- **Saklama:** `scripts/setup.sh` alarm ve arşiv indekslerine 90 günlük saklama politikası yükler; disk dolmaz. Manager'da `integrations/log-retention` (günlük) `logs/alerts` ve `logs/archives` altında 90 günden eski döndürülmüş dosyaları siler.
- **Yedekleme:** `scripts/backup.sh` (Docker host'unda root, günlük cron) `/var/backups/wazuh`'a yazar (`BACKUP_DIR`, son 7'yi tutar, `KEEP`): manager durumu tar olarak (`etc`: ajan anahtarları ve gruplar, `queue`: wazuh-db, API ayarları; veritabanları tutarlı olsun diye manager birkaç saniye durdurulur) ve indexer snapshot'ı (alarmlar, arşiv, envanter, panolar, detektörler, monitörler) snapshot API ile; canlı veri dizininin tar'ı asla alınmaz. Kendini yeniden kuranlar dışarıda: zafiyet beslemesi (~14 GB), `logs`. Dizini host dışına kopyalayın. Geri yükleme: `sh scripts/backup.sh restore <stamp>` (manager); indexer: geri yüklenecek indeksleri silip/kapatıp `curl -k -u admin:... -X POST https://localhost:9200/_snapshot/backup/<stamp>/_restore -H 'Content-Type: application/json' -d '{"indices":"wazuh-alerts-*","include_global_state":false}'` (ya da `rename_pattern` ile yanına). Test edildi: manager geri yükleme (ajanlar döndü, gruplar korundu), alarm indeksinin yeni adla geri yüklenmesi (belge sayısı aynı).

## Tasarım kararları
- **Resmi imaj + üstüne kopya:** Kendi Wazuh imajımızı derlemek yerine resmi imajın `/wazuh-config-mount/` mekanizması kullanılır. Wazuh sürüm güncellemesi `.env`'de tek satırdır.
- **Build'de doğrulama:** `Dockerfile`'daki `check` aşaması offense self-test ve `wazuh-analysisd -t` çalıştırır. Bozuk kural imajı kırar, sunucuyu değil.
- **Neyin asla susturulmayacağı yazılı:** Gürültü azaltılırken auditd ayar değişikliği, sudo, dosya silme, indirme/tünel komutları (`curl`, `wget`, `nc`, `python`…) ve proje kuralları susturulmaz; bunlar güncel saldırı tekniklerinin izleridir.

## Kurulum (4.14)
Gereken: Docker Engine + Compose eklentisi ([resmi kurulum](https://docs.docker.com/engine/install/ubuntu/)), 4 CPU, 8 GB RAM, ~40 GB disk (zafiyet feed'i ~14 GB). CPU x86-64-v2 desteklemeli: Proxmox/KVM'nin eski varsayılan tipinde (`kvm64`/`qemu64`) sertifika üreticisi "CPU does not support x86-64-v2" ile düşer, VM CPU tipini `host` yap.
```sh
cp .env.example .env     # ilk sefer: sürüm + parolalar (değiştirene kadar varsayılanlar)
docker compose -f generate-indexer-certs.yml run --rm generator   # ilk sefer: sertifikalar
docker compose build      # offense self-test + kural sözdizimi kontrolü dahil
docker compose up -d      # wazuh.setup (tek seferlik) saklama politikası + panoları yükler
sh scripts/test.sh             # kural regresyon testi
```
Panel: `https://<sunucu>` · kullanıcı `admin` · şifre `.env`'deki `INDEXER_PASSWORD` (varsayılan `SecretPassword`).

Parolalar sadece `.env`'de (git'e girmez). Değiştirmek için `.env`'i düzenle, sonra çalışan stack'te `sh scripts/set-passwords.sh`. Betik demo kullanıcıları da siler ve isteğe bağlı kişisel panel kullanıcısı (`SOC_USER`) açar; onun parolasını panelden değiştirirsin (kullanıcı menüsü → Reset password). `admin`'i panelden değiştirme: filebeat, entegrasyonlar ve yedek `admin` ile `.env` parolasıyla bağlanıyor.

Linux ajanı (Ubuntu/Debian; sürüm manager'la aynı olmalı, yenisi reddedilir):
```sh
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
# net-tools: ajanın dinleyen port denetimi (kural 533, yeni port = bind shell / arka kapı) ve
# rootcheck'in port denetimi netstat çağırır; yeni dağıtımlar onu artık kurmuyor
sudo apt-get update && sudo WAZUH_MANAGER=<manager_ip> WAZUH_AGENT_GROUP=linux apt-get install wazuh-agent=4.14.9-1 net-tools
sudo apt-mark hold wazuh-agent && sudo systemctl enable --now wazuh-agent
```
LXC container'larında auditd çalışmaz: komut izleme ve whodata olmaz (ajan "Who-data engine could not start" yazar, FIM real-time'a düşer); log, FIM, SCA, envanter ve zafiyet taraması çalışır.

Linux ajanlarında komut izleme:
```sh
sudo cp agent-setup/linux-audit.rules /etc/audit/rules.d/wazuh.rules && sudo augenrules --load
# varsayılan SUSPEND: disk dolunca denetim kaydı durur, yer açılsa da kendiliğinden devam etmez
sudo sed -i -E 's/^(admin_space_left_action|disk_full_action) *=.*/\1 = ROTATE/' /etc/audit/auditd.conf && sudo auditctl --signal reload
sudo systemctl restart wazuh-agent   # augenrules ajanın whodata izlerini siler
```
Linux ajanlarında karantina active response (119940 → `/var/ossec/quarantine`):
```sh
sudo install -o root -g wazuh -m 750 agent-setup/quarantine /var/ossec/active-response/bin/
```
RHEL/Rocky 9'da FIM whodata (dosyayı kimin değiştirdiği) için ayrıca `sudo dnf install audispd-plugins` gerekir; yoksa ajan "Who-data engine could not start" yazar ve kullanıcı/süreç bilgisi olmadan real-time'a düşer.
Docker host'larında container imaj taraması ([Trivy](https://trivy.dev/latest/getting-started/installation/) gerekir):
```sh
sudo install -m 755 agent-setup/trivy-scan /usr/local/sbin/
echo '30 3 * * * root /usr/local/sbin/trivy-scan' | sudo tee /etc/cron.d/trivy-scan
```
Günlük yedek (repo dizininden):
```sh
echo "15 2 * * * root cd $PWD && sh scripts/backup.sh >>/var/log/wazuh-backup.log 2>&1" | sudo tee /etc/cron.d/wazuh-backup
```
Ajanı gruba ata: `docker compose exec wazuh.manager /var/ossec/bin/agent_groups -a -i <ajan_id> -g linux`

Kural/ayar değişikliği: dosyayı düzenle → `docker compose build && docker compose up -d`.

## Düzen (4.14)
```
manager/          → /var/ossec (rules, lists, shared ajan grupları, integrations/custom-offense)
config/           → resmi single-node config; wazuh_cluster/wazuh_manager.conf = ossec.conf
agent-setup/      → ajanlara kurulacak dosyalar (auditd kuralları, trivy-scan, quarantine)
scripts/          → test.sh (kural regresyonu), dashboards.py (config/dashboards üretir), setup.sh (saklama + panolar + varsayılan dark mode, wazuh.setup çalıştırır), backup.sh
tests/            → örnek loglar + beklenen kural ID'leri
```

## Portlar ve firewall

Ajanlar manager'a **yalnızca giden** bağlantı açar; manager ajana bağlanmaz. Ajan makinelerinde gelen port açmaya gerek yok.

| Port | Yön | Servis | Kim erişmeli |
|---|---|---|---|
| 1514/tcp | ajan → manager | Olay gönderimi (şifreli) | Tüm ajanlar |
| 1515/tcp | ajan → manager | Ajan kaydı (`wazuh-authd`) | Tüm ajanlar, sadece kayıt sırasında |
| 443/tcp | tarayıcı → dashboard | Web panel | Analistler |
| 55000/tcp | → manager API | Wazuh API | Sadece yönetim ağı |
| 9200/tcp | → indexer | OpenSearch API | Sadece yönetim ağı (dışarı açma) |
| 514/udp | cihaz → manager | Syslog | Compose'da yayınlı ama `ossec.conf`'ta syslog dinleyicisi yok; ağ cihazı eklenene kadar kapalı tut |

Manager sunucusunda örnek (ajan ağı `10.0.0.0/24`, yönetim ağı `10.0.1.0/24`):
```sh
# Ubuntu (ufw)
sudo ufw allow from 10.0.0.0/24 to any port 1514,1515 proto tcp
sudo ufw allow from 10.0.1.0/24 to any port 443,55000,9200 proto tcp

# Rocky/RHEL (firewalld)
sudo firewall-cmd --permanent --new-zone=wazuh-agents
sudo firewall-cmd --permanent --zone=wazuh-agents --add-source=10.0.0.0/24 --add-port={1514,1515}/tcp
sudo firewall-cmd --reload
```
> Docker yayınlanan portlarda ufw'yi atlar (iptables'a kendi kuralını yazar). Erişimi gerçekten kısıtlamak için ya `DOCKER-USER` zincirine kural yaz ya da `docker-compose.yml`'de portu belirli IP'ye bağla (`"127.0.0.1:9200:9200"`).

## Panolar, anomali detektörleri ve alerting
Her `docker compose up`'ta tek seferlik `wazuh.setup` servisi yükler (`scripts/setup.sh`). Var olan nesnelerin üzerine yazılmaz, UI'da yapılan değişiklikler korunur. Birini yeniden yüklemek için UI'dan silip `docker compose up -d` çalıştırın.

**Panolar** (Dashboard → Dashboards). `scripts/dashboards.py` üretir, çıktısı `config/dashboards/*.ndjson`. Değiştirmek için betiği düzenleyin, `python3 scripts/dashboards.py` çalıştırın, ikisini de commit edin, sonra UI'dan eski nesneyi silin (var olan nesnelerin üzerine yazılmaz).

| Pano | Zaman aralığı | İçerik |
|---|---|---|
| `SOC Overview` | 24 saat, 30 sn'de bir yenilenir | **Ana ekran** (girişten sonra pano burada açılır, `defaultRoute`). Tüm detay panolara linkler, alan başına sayaç (sıfırdan büyükse kırmızı), zaman içinde alarmlar, MITRE taktikleri, canlı listeler: aşağıdaki tablo |
| `SOC Triage` | 24 saat, 30 sn'de bir yenilenir | Sabah kontrolü tek panoda: sayaçlar (offense, seviye 12+, KEV, SIEM sağlık hatası; sıfırdan büyükse kırmızı), 1. offense'lar, 2. ne oldu (seviye 10+: sunucu, kaynak IP, URL/komut içeren açıklama), 3. kaynak IP'ler ve sunucular (birine tıkla, pano filtrelenir), 4. o IP'nin/sunucunun yaptığı her şey |
| `MITRE ATT&CK` | 24 saat | Taktikler, teknikler, ajan başına taktikler, MITRE etiketli olaylar |
| `Authentication` | 24 saat | Kaynak IP'ye ve kullanıcıya göre başarısız girişler, başarılı girişler (kullanıcı + kaynak IP), giriş olayları |
| `Commands (auditd)` | 24 saat | Proje komut tespitleri (11995x/11996x: webshell, reverse shell, shadow okuma, keşif patlaması, log silme...), ajan başına programlar, kullanıcıya göre komutlar (auid/uid), komut satırları, base64 (119950). Sadece susturulmamış komutlar; gerisi `wazuh-archives-*`'te |
| `File integrity (FIM)` | 24 saat | Olay türleri, değişen yollar, hash'li olaylar |
| `SCA (CIS hardening)` | 24 saat | Geçti/kaldı oranı, CIS politikası başına sonuçlar, ajan başına başarısız kontroller |
| `Web traffic` | 24 saat | Duruma göre zaman içinde istekler, durum kodları, en çok istek yapan istemciler ve URL'ler (tüm istekler, `wazuh-archives-*`'ten); zaman içinde web saldırıları, saldıran IP'ler, saldırılan URL'ler, saldırı olayları |
| `Threat Hunting` | 7 gün | Av başlangıç noktaları: farklı kural sayısına göre kaynak IP'ler, web dışında da görünen IP'ler, web sunucusu kullanıcısının komutları (119953), indirme/tünel/kodlama komutları ve en nadir programlar (`wazuh-archives-*`'ten, susturulanlar dahil), hangi süreç hangi dosyayı değiştirdi (FIM whodata), kullanıcı başına zaman içinde başarılı girişler, proje FIM/kalıcılık/fidye kuralları (11993x/11994x), yayılma / UEBA / yavaş korelasyon (119914, 119918-19, 119922-24). Bir değere tıklamak tüm panoyu filtreler |
| `SIEM Health` | 24 saat, 30 sn'de bir yenilenir | SIEM hâlâ her şeyi görüyor mu: sağlık kontrolü hataları (119916, auditd sustu 119917, ajan sustu 119964), ajan başına zaman içinde olaylar (boşluk = susan ajan), saatlik canary (boşluk = alarm hattı bozuk), ajan başına alarmlar |
| `Vulnerabilities` | 7 gün (KEV) | Önem derecesi, ajan başına CVE, en çok etkilenen paketler, KEV CVE'leri, CVSS'e göre Critical/High listesi, container imajları (Trivy: imaj başına tekil CVE, en çok etkilenen paketler, KEV, kritik listesi). Envanterde zaman alanı yok, her zaman güncel durumu gösterir |

**`SOC Overview` içeriği:**

| Nesne | Tür | Ne gösterir |
|---|---|---|
| `SOC Details` | markdown | Detay panolara linkler. Her pano kendi zaman aralığıyla açılır; filtreyi (ajan, IP) taşımak için sabitleyin (pin) |
| Sayaçlar | metric | Offense, seviye 12+, yayılma/UEBA/webshell (119914, 119918-19, 119922-24, 119953, 119966, 119968), kalıcılık/fidye FIM (11993x/11994x, seviye 7+), şüpheli komut (11995x/11996x, seviye 7+), web saldırısı, KEV (119970-72, 119993), şu anki Critical CVE (envanter), başarısız giriş, SCA başarısız kontrol, SIEM sağlık hatası (119916/17/64), ajan düştü (`wazuh-monitoring-*`, 15 dk'lık kontrolde `active` değil) |
| `SOC Alerts over time (level 7+)` | çubuk | Seviyeye göre yığılmış seviye 7+ alarmlar |
| `SOC MITRE tactics` | pasta | Görülen taktikler |
| `SOC Live` | kayıtlı arama | `rule.level >= 12 or rule.groups:offense`: şu an bakılması gerekenler |
| `SOC Offenses` | kayıtlı arama | Offense'ler: önem, varlık, skor, MITRE taktikleri, ajanlar |
| `SOC Anomalies (per server)` | kayıtlı arama | Anomali detektörü sonuçları (119920/119921) |
| `SOC Agent status` / `Top agents` / `Top source IPs` | tablo | Ajan başına 15 dk'lık durum kontrolleri, en çok seviye 7+ alarm üreten ajanlar, kaynak IP'ler (seviye 5+, tıkla filtrele) |
| `SOC Project rules (1199xx)` | tablo | Proje kurallarının tetiklenme sayısı |
| `wazuh-archives-*` | index pattern | Susturulanlar dahil tüm olaylar (Discover) |

**Anomali detektörleri** (`config/anomaly/`, OpenSearch Anomaly Detection, ajan başına, 10 dakikalık aralık). Her biri kendi normalini öğrenir (Random Cut Forest); ilk sonuç için ~5 saatlik veri gerekir, ilk hafta gürültülü olabilir.

| Detektör | Özellikler | Ne yakalar |
|---|---|---|
| `wazuh-alert-volume` | `alert_count`, `max_level` | Bir ajanın aniden normalden fazla ya da daha yüksek seviyeli alarm üretmesi |
| `wazuh-command-volume` | `command_count`, `distinct_programs` | Komut seli / alışılmadık programlar (webshell, elle çalışan saldırgan); sadece susturulmamış komutlar sayılır |
| `wazuh-failed-logins` | `failed_login_count`, `distinct_source_ips` | Brute force (sayı) ve password spraying (çok sayıda kaynak IP) |
| `wazuh-web-traffic` | `request_count`, `distinct_client_ips`, `distinct_urls` (arşiv) | İstek seli, tarama / crawling (çok sayıda URL), alışılmadık sayıda istemci |

Sonuçlar: Dashboard → OpenSearch Plugins → Anomaly Detection.

`scripts/setup.sh`, `.opendistro-anomaly-checkpoints` indeksini kendisi kurar (`config/anomaly-checkpoints.json`, admin sertifikasıyla). AD 2.19.6 plugin'inin kendi mapping'i cold-start örneği taşıyan her checkpoint'i reddediyordu (`MapperParsingException [samples.value_list]`). Bu yüzden seyrek veride çalışan detektörler (başarısız giriş, komut) hiç INIT %0'dan çıkmıyordu.

**Alerting monitörleri** (`config/alerting/`, Dashboard → OpenSearch Plugins → Alerting). Henüz bildirim kanalı yok: tetiklenen monitör Alerting sayfasında *Active* alarm olarak görünür, koşul ortadan kalkınca kapanır. Bildirim almak için bir kanal (Notifications) ve tetikleyiciye throttle'lı bir action eklenir.

| Monitör | Sıklık | Ne zaman tetiklenir |
|---|---|---|
| `wazuh-critical-alerts` | 1 dk | Son 2 dakikada seviye ≥ 12 alarm (KEV ve offense hariç, onların kendi monitörü var); sonuç ajan ve kurala göre gruplu |
| `wazuh-offenses` | 1 dk | Son 2 dakikada offense açıldı; varlık ve önem derecesine göre gruplu |
| `wazuh-kev` | 60 dk | Bir ajanda ya da container imajlarından birinde aktif istismar edilen CVE var (son 1 günde KEV alarmı) |
| `wazuh-anomalies` | 10 dk | Bir anomali detektörü son 20 dakikada anomaly grade > 0.7 bildirdi |

Faydalı filtreler: offense'ler `rule.groups:offense` · proje kuralları `rule.id:[119900 TO 119999]`.

## Yol haritası
Bildirim kanalı, webshell komut tespiti, Windows/Sysmon.

## Lisans
GPL-2.0. `config/` [wazuh-docker](https://github.com/wazuh/wazuh-docker)'dan alınmıştır.
