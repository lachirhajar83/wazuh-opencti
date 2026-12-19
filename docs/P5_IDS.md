# Agent IDS de P5 (linux-ids) : règles et décodeurs Wazuh

Fichiers : `wazuh/p5_ids_decoders.xml`, `wazuh/p5_ids_rules.xml`, `install-ids.sh`,
échantillons dans `samples/p5_ids/`. Validé avec `wazuh-logtest` et logcollector
sur un manager Wazuh 4.14.1 (conteneur), règles IOC OpenCTI chargées.

## 1. Installation sur le manager (10.8.0.3)

```bash
cd ~/wazuh-opencti            # dossier dézippé
sudo ./install-ids.sh         # copie, vérifie (analysisd -t), redémarre
```

À la main, c'est équivalent à :

```bash
sudo install -m 660 -o wazuh -g wazuh wazuh/p5_ids_decoders.xml /var/ossec/etc/decoders/
sudo install -m 660 -o wazuh -g wazuh wazuh/p5_ids_rules.xml    /var/ossec/etc/rules/
sudo install -m 660 -o wazuh -g wazuh wazuh/opencti_ioc_rules.xml /var/ossec/etc/rules/zz_opencti_ioc_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

`opencti_ioc_rules.xml` est réinstallé car 100930/100931 regardent maintenant aussi
le groupe `snort` (IP Snort comparées aux IOC OpenCTI).

## 2. Ce qui est détecté (IDs 100500-100699)

| Source | Règle | Niveau | MITRE |
|---|---|---|---|
| Suricata | 100500 signature CTI locale (sid 9100000-9100999) | 12 | T1071 |
| Suricata | 100501/100502 malware / C2 (catégorie ou `ET MALWARE/TROJAN/CNC`) | 13 | T1071 |
| Suricata | 100503/100504 exploitation, élévation de privilèges | 12 | T1190, T1203 |
| Suricata | 100505/100506 attaque web | 10 | T1190 |
| Suricata | 100507/100508 scan ; 100509 = 10 en 2 min depuis la même IP | 5-6 / 10 | T1046, T1595 |
| Suricata | 100510 ping ; 100511 = 5 cibles différentes en 1 min (ping sweep) | 3 / 8 | T1018 |
| Suricata | 100512 anomalies `SURICATA ...` (bruit) ; 100513 = 30 en 1 min | 2 / 6 | T1595.002 |
| Suricata | 100514/100515 reste, sévérité 1 / 2 | 10 / 6 | |
| Snort 3 | 100550 base ; 100551 sid CTI ; 100552 C2 ; 100553 exploit ; 100554 web | 3 / 12 / 13 / 12 / 10 | idem |
| Snort 3 | 100555 scan, 100558 rafale ; 100556 ping, 100557 sweep | 6 / 10 / 3 / 8 | T1046, T1018 |
| Snort 3 | 100559/100560 reste, priorité 1 / 2 | 10 / 6 | |
| ModSecurity (error.log) | 100600 SQLi, 100601 XSS, 100603 LFI, 100604 RFI, 100605 injection de code | 8 | T1190 (+T1059.007, T1083, T1105) |
| ModSecurity (error.log) | 100602 RCE (CRS 932xxx) | 10 | T1190, T1059 |
| ModSecurity (error.log) | 100606 scanner (913xxx) ; 100607 protocole (920/921) ; 100608 autres | 6 / 3 / 4 | T1595.002 |
| ModSecurity (error.log) | 100610 requête bloquée 403 ; 100611 = 15 attaques en 1 min | 10 / 11 | T1190, T1595.002 |
| ModSecurity (error.log) | 100612 SQLi, 100613 XSS, 100614 injection de commande, 100615 LFI bloquées (d'après l'URL) | 10 | T1190 (+T1059.007, T1059, T1083) |
| ModSecurity (audit JSON) | 100620 transaction ; 100621 bloquée ; 100622 attaque NON bloquée | 3 / 7 / 7 | T1190 |
| ModSecurity (audit JSON) | 100623 SQLi, 100624 XSS, 100625 RCE, 100626 LFI bloquées (tags CRS) | 8 | T1190 (+...) |
| nginx access.log | 100650 outil d'attaque dans le User-Agent ; 100654 = 10 en 1 min | 8 / 10 | T1595.002 |
| nginx access.log | 100651 SQLi encodée ; 100652 injection de commande ; 100653 fichier sensible | 7 / 8 / 6 | T1190, T1059, T1083 |
| nginx access.log | 100655 attaque (100651/100652) qui a répondu 200 | 10 | T1190 |

Niveau >= 10 => Incident OpenCTI via custom-opencti. Les descriptions des règles >= 10
ne contiennent que l'IP source, pour un incident par attaquant et non par requête.
Si l'IP est dans les listes CDB OpenCTI, la règle IOC (100920/100921/100930, niveau 12)
remplace l'alerte : sighting seulement, pas d'incident (comportement de custom-opencti).

Résultat des échantillons (`samples/p5_ids/`). Les fichiers `real_*` sont les vraies
lignes de P5 (18/12, CRS 3.3.9) :

```
real_nginx_error    100612 (10) SQLi bloquée x2 | 100613 (10) XSS bloqué   (srcip 10.8.0.4, modsec.score 8/18)
real_nginx_access   100650 (8) Nikto | 100651 (7) SQLi | 31103 (7) SQLi | 31105 (6) XSS | 31101 (5) 404
suricata_eve.json   100500 (12) IoC CTI 10.8.0.6 -> 10.8.0.4 | 100510 (3) ping | 100512 (2) anomalie HTTP
                    100507 (6) ET SCAN | 100505 (10) attaque web | 100501 (13) C2 | 100921 (12) IOC OpenCTI
snort_alert_fast    100556 (3) ping x3 | 100555 (6) scan nmap | 100551 (12) sid CTI | 100930 (12) IOC OpenCTI
nginx_error_modsec  100600 (8) SQLi | 100610 (10) bloquée | 100602 (10) RCE | 100601 (8) XSS | 100606 (6) Nikto
nginx_access.log    100650 (8) sqlmap | 100655 (10) cmd injection en 200 | 100653 (6) /.env | 100650 (8) Nikto
modsec_audit.json   100623 (8) SQLi bloquée
```

Corrélations vérifiées avec des rafales : 100509, 100511, 100557, 100558, 100611, 100654.

## 3. Notes techniques

* **Snort** : le pré-décodeur Wazuh reconnaît le timestamp `12/18-17:31:11.467915`
  mais avale aussi le `[` qui suit ; le décodeur intégré `snort` ne matche donc pas
  les lignes Snort 3. `snort3-fast` les décode (log_format `syslog` ou `snort-fast`,
  les deux testés) : `id`, `snort.sid`, `snort.msg`, `snort.classification`,
  `snort.priority`, `protocol`, `srcip`, `srcport`, `dstip`, `dstport`.
* **Suricata** : pas de décodeur, le json intégré + 86600/86601 suffisent. Les
  corrélations utilisent `same_field src_ip` car le json ne remplit pas `srcip`.
* **Ordre des règles sœurs** : Wazuh teste d'abord le niveau le plus haut, d'où
  les `negate` sur PING / `SURICATA` dans les règles « reste » (100514/100515, 100559/100560).
* **ModSecurity** : chez P5 (CRS 3.3.9), `error.log` ne contient que la ligne de
  blocage 949110 (« Inbound Anomaly Score Exceeded »), pas une ligne par règle CRS.
  Le décodeur récupère donc l'URL complète depuis `request: "GET /?id=..."` (champ
  `url`), le score (`modsec.score`) et le chemin (`modsec.uri`) ; 100612-100615
  classent l'attaque d'après l'URL. Si des lignes « ModSecurity: Warning » arrivent
  un jour, 100600-100608 les prennent. C'est la source principale (IP client).
  `modsec_audit.log` au format natif (sections `--xxxx-A--`...) est multi-lignes et
  inexploitable ligne par ligne. Deux choix :
  1. le plus simple : retirer ce `<localfile>` de l'agent ;
  2. passer l'audit en JSON (`SecAuditLogFormat JSON` dans la conf ModSecurity,
     puis `<log_format>json</log_format>`) : règles 100620-100622.
* **OpenCTI** : pour une alerte sortante (P5 10.8.0.6 -> IP malveillante),
  custom-opencti prend `src_ip` comme côté attaquant. Pour ne pas créer
  d'indicateur sur l'IP de P5, ajouter `10.8.0.6` à `ignore_ips` dans
  `/var/ossec/integrations/opencti.ini`.

## 4. Configuration conseillée côté agent (P5, /var/ossec/etc/ossec.conf)

```xml
<localfile><log_format>json</log_format>  <location>/var/log/suricata/eve.json</location></localfile>
<localfile><log_format>snort-fast</log_format><location>/var/log/snort/alert_fast.txt</location></localfile>
<localfile><log_format>apache</log_format><location>/var/log/nginx/access.log</location></localfile>  <!-- syslog marche aussi -->
<localfile><log_format>syslog</log_format><location>/var/log/nginx/error.log</location></localfile>
<!-- SecAuditLogFormat JSON est en place chez P5 : -->
<localfile><log_format>json</log_format>  <location>/var/log/nginx/modsec_audit.log</location></localfile>
```

C'est la configuration actuelle de P5 (vérifiée le 18/12), rien à changer.

## 4 bis. modsec_audit.log vide ?

Le 18/12, `head` sur ce fichier n'a rien affiché alors que ModSecurity bloquait.
À faire sur la Kali de P5 :

```bash
sudo grep -E '^\s*SecAudit' /etc/nginx/modsecurity.conf      # Engine, Log, LogType, LogParts, Format
grep -rn modsecurity_rules_file /etc/nginx/                     # bon fichier chargé ?
ls -l /var/log/nginx/modsec_audit.log                           # nginx (www-data) peut écrire ?
sudo nginx -t && sudo systemctl reload nginx
curl -s -o /dev/null -w '%{http_code}\n' "http://10.8.0.6/?id=1%27%20OR%20%271%27=%271"   # attendu 403
sudo tail -c 3000 /var/log/nginx/modsec_audit.log
```

Attendu : `SecAuditEngine RelevantOnly` (ou On), `SecAuditLogType Serial`,
`SecAuditLog /var/log/nginx/modsec_audit.log`, `SecAuditLogFormat JSON`, et une
ligne JSON par requête bloquée. Avec `SecAuditLogType Concurrent`, ModSecurity écrit
un fichier par transaction dans `SecAuditLogStorageDir` et rien dans ce fichier.
Si le fichier reste vide, ce n'est pas bloquant : le error.log suffit.

## 5. Vérifier l'agent 003 linux-ids

Sur le manager :

```bash
sudo /var/ossec/bin/agent_control -l        # 003 doit être "Active"
sudo /var/ossec/bin/agent_control -i 003    # dernière connexion, version, IP
```

Sur la Kali de P5 si « Disconnected » / « Never connected » :

```bash
ip -4 addr show tun0                                   # VPN up ? (10.8.0.6)
nc -zv 10.8.0.3 1514                                   # port agent joignable ?
sudo grep -A3 '<server>' /var/ossec/etc/ossec.conf     # <address>10.8.0.3</address>
sudo systemctl status wazuh-agent --no-pager
sudo tail -n 30 /var/ossec/logs/ossec.log              # erreurs de connexion/clé
sudo systemctl restart wazuh-agent
```

Puis, sur le manager, une fois Active :

```bash
sudo tail -f /var/ossec/logs/alerts/alerts.json | grep --line-buffered '"linux-ids"'
```
