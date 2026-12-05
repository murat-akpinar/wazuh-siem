# Wazuh 4.14 kaynağından doğrulananlar (2026-12-05)

## Custom integration sözleşmesi (`src/os_integrator/integrator.c`)
- `<name>` `custom-` ile başlamalı; `/var/ossec/integrations/<name>` doğrudan çalıştırılır (shebang + exec izni).
- `hook_url` / `api_key` custom için zorunlu değil.
- Argümanlar: `argv[1]` alarm JSON dosyası (`/tmp/...alert`), `[2]` api_key, `[3]` hook_url, `[4]` "debug" veya boş, `[5]` options dosyası, `[6]` timeout, `[7]` retries.

## Wazuh'a olay geri yazma (`integrations/virustotal.py`)
- UNIX DGRAM soket: `/var/ossec/queue/sockets/queue`
- Ajansız: `1:<etiket>:{json}`
- Ajana bağlı: `1:[ID] (isim) ip-><etiket>:{json}`, konumda `|`→`||`, `:`→`|:` kaçışı.
- Kural tarafı: `<decoded_as>json</decoded_as>` + `<field name="integration">...`

## Kural ID'leri (ruleset 4.14)
- 5715 sshd başarılı giriş (group `authentication_success`)
- 5763 sshd brute force (`same_source_ip`, frequency 8 / 120 sn)
- 5402 sudo to ROOT (`<regex>` kullanıyor, `<match>` değil)
- 550 değişti (lvl 7), 553 silindi (lvl 7), 554 eklendi (lvl 5)
- FIM kurallarında dosya yolu alanı: `file` (`syscheck.path` değil)

## Vulnerability detection varsayılanı
`<vulnerability-detection><enabled>yes</enabled><index-status>yes</index-status><feed-update-interval>60m</feed-update-interval>`

## Kaynaklar
- https://github.com/wazuh/wazuh/tree/v4.14.0
- https://documentation.wazuh.com/4.14/user-manual/capabilities/file-integrity/creating-custom-fim-rules.html
- https://github.com/socfortress/Wazuh-Rules

## Komut / base64 izleme zinciri (test edildi 2026-12-05)
Varsayilan: ajan audit.log okumaz → komut calistirma Wazuh'a GORUNMEZ.
Zincir: agent.conf localfile(audit) + /etc/audit/rules.d execve(-k audit-wazuh-c) + augenrules --load
→ decoder audit.exe / audit.execve.a0.. → rule 80792 (audit-keys: command) → cocuk kural 119950 (base64).
audit-keys CDB: audit-wazuh-c:command. Komut izleme HER komutu 80792 lvl3 loglar (gurultulu).
