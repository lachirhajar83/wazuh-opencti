# Intégration Wazuh → OpenCTI

Script qui prend les alertes Wazuh, en extrait les **IoC** (IP, URL, domaines,
hashes de fichiers, comptes) et les **techniques MITRE ATT&CK**, les convertit
en **STIX 2.1** et les envoie à **OpenCTI** avec `pycti`.

Labo CTI : Wazuh manager `10.8.0.3` → OpenCTI `10.8.0.2:8080`.

## Ce que le script crée dans OpenCTI

Pour chaque alerte (au-dessus du niveau choisi dans `ossec.conf`) :

| Objet STIX | D'où ça vient |
|---|---|
| **Attack Pattern** (T1059.001, T1105...) | `rule.mitre.id` de Wazuh, `RuleName` Sysmon, métadonnées Suricata |
| **Observables** : IPv4, URL, domaine, fichier (hashes), compte | Sysmon (`hashes`, `image`, `targetFilename`, `destinationIp`, `queryName`), Suricata (`src_ip`, `dest_ip`, `http`, `dns`, `tls`), Cowrie (`src_ip`, `url`, `shasum`, `username`), FIM (`syscheck`) |
| **Indicators** (pattern STIX) | Seulement pour ce qui vient de l'attaquant : IP source, IP de C2, URL de téléchargement, hash d'un fichier déposé. Pas pour la victime ni pour `powershell.exe` |
| **Sighting** | « cet indicateur a été vu sur la machine `windows-sysmon` » |
| **Incident** | Une alerte de niveau ≥ `incident_min_level` (10 par défaut), lié aux techniques, observables et à la machine visée |
| **Identity** | `Wazuh SIEM` (auteur) et l'agent (type *system*) |
| **Report** (`threat-report`) | Regroupe tous les objets ci-dessus. **Un Report par agent toutes les 15 minutes** : les alertes suivantes du même quart d'heure s'ajoutent au même Report. Labels `wazuh-confirmed`, `opencti_ioc`, marquage TLP:AMBER, pour l'export automatique OpenCTI → MISP |

Les alertes sans Incident (niveau < `incident_min_level`, ou alertes du flux
retour `opencti_ioc`) : leurs observables sont reliés à la machine de l'agent
(`related-to`), pour que l'onglet *Knowledge* ne soit pas vide.

Pourquoi un Report par quart d'heure et pas par alerte : une attaque CALDERA produit
plus de 100 alertes IOC. Un Report par alerte noierait OpenCTI et MISP. Le
Report d'un quart d'heure a un identifiant fixe (nom + heure de début : :00, :15, :30, :45), et
OpenCTI ajoute les nouveaux objets au Report existant au lieu d'en créer un
autre. Réglable avec `report_window` dans `opencti.ini` : un nombre de minutes (`15`, `30`, `60`...), ou `alert`, `hour`, `day`.

Les identifiants STIX sont calculés comme OpenCTI le fait : renvoyer la même
alerte deux fois ne crée **pas de doublon**, et `T1105` se rattache à la
technique MITRE déjà présente dans OpenCTI.

Si OpenCTI est éteint, le bundle est gardé dans `opencti-spool/` et renvoyé avec
`--flush-spool`.

## Contenu

```
integration/custom-opencti      lanceur appelé par Wazuh
integration/custom-opencti.py   le script (conversion + envoi)
config/opencti.ini.example      configuration (URL, token, options)
wazuh/ossec-integration.xml     bloc à ajouter dans ossec.conf
samples/                        6 alertes d'exemple (Sysmon, Suricata, Cowrie)
docs/exemple_bundle_92213.json  exemple de bundle STIX produit
tests/test_convert.py           tests hors ligne
install.sh                      installation sur le manager

# Flux retour OpenCTI -> Wazuh (listes CDB)
integration/opencti-ioc-sync.py IOC d'OpenCTI -> listes CDB + règles Sysmon (hashes)
wazuh/opencti_ioc_rules.xml     règles qui alertent sur un IOC connu
wazuh/ossec-cdb-lists.xml       les <list> à déclarer dans ossec.conf
systemd/                        timer systemd (30 min) + variante cron
samples/indicators/             indicateurs OpenCTI d'exemple (test hors ligne)
tests/test_cdb.py               tests hors ligne du flux retour
install-cdb.sh                  installation du flux retour

# Détection des kill chains CALDERA (P3) -> docs/CALDERA_COUVERTURE.md
wazuh/caldera_rules.xml         règles 100700-100799 (Sysmon, PowerShell 4104, auditd, sudo, DVWA)
install-caldera.sh              installation sur le manager (test + retour arrière)
agents/linux/                   auditd pour la machine Linux visée (install-agent-linux.sh)
agents/windows/                 enable-logging.ps1 : PowerShell 4104, audit 4698, Sysmon LSASS
samples/caldera/                alertes et événements de test des deux kill chains
tests/caldera/                  rejoue les événements dans un manager Wazuh (inject.py)
```

## 1. Tester sans OpenCTI (n'importe où, Python 3 seul)

```bash
python3 integration/custom-opencti.py --test samples/sysmon_92213_dropped_exe.json --dry-run
python3 tests/test_convert.py
```

`--dry-run` affiche le bundle STIX sans rien envoyer. On peut aussi rejouer les
vraies alertes du manager :

```bash
sudo python3 integration/custom-opencti.py --test /var/ossec/logs/alerts/alerts.json \
     --min-level 10 --limit 5 --dry-run --out /tmp/bundles.json
```

## 2. Installer sur le manager Wazuh

1. Demander à Person 1 la **version d'OpenCTI** (OpenCTI → Paramètres → À propos)
   et le **token** de l'utilisateur `wazuh-integration`. La version de `pycti`
   doit être exactement la même que celle d'OpenCTI.
2. Copier le dossier sur la VM (`scp`, ou `git clone`), puis :

```bash
cd wazuh-opencti
sudo ./install.sh 6.4.5            # <- remplacer par la version d'OpenCTI
sudo nano /var/ossec/integrations/opencti.ini      # url + token
sudo -u wazuh /var/ossec/integrations/custom-opencti --check
```

`--check` doit afficher `OK : connecté à OpenCTI x.y.z en tant que wazuh-integration`.

Envoi d'une alerte d'exemple (install.sh copie les exemples dans `/opt/wazuh-opencti/samples`,
car l'utilisateur `wazuh` ne peut pas lire `/home/...`) :

```bash
sudo -u wazuh /var/ossec/integrations/custom-opencti --test /opt/wazuh-opencti/samples/cowrie_file_download.json
```

3. Ajouter dans `/var/ossec/etc/ossec.conf` (dans `<ossec_config>`) :

```xml
<integration>
  <name>custom-opencti</name>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```

4. Redémarrer et suivre les logs :

```bash
sudo systemctl restart wazuh-manager
sudo tail -f /var/ossec/logs/integrations.log
```

Une ligne `Envoyé à OpenCTI : alerte ... N objets STIX` = ça marche. Dans
OpenCTI : *Événements → Incidents*, *Observations → Indicateurs / Observables*.

## Configuration

Ordre de priorité : variables d'environnement `OPENCTI_URL` / `OPENCTI_TOKEN`
→ `<hook_url>` / `<api_key>` dans `ossec.conf` → `opencti.ini`.
Le token n'est **jamais** dans le code. Options utiles de `opencti.ini` :

- `incident_min_level` : niveau à partir duquel on crée un Incident
- `ignore_ips` : IP à ne jamais remonter (VPN `10.8.0.1`, manager `10.8.0.3`)
- `include_private_ips = true` : obligatoire ici, tout le labo est en `10.8.0.x`
- `tlp` : `white`, `green`, `amber` (défaut) ou `red`
- `create_report`, `report_window`, `report_labels`, `report_types` : le Report
  envoyé à MISP (voir plus haut)

## Commandes

| Commande | Rôle |
|---|---|
| `custom-opencti.py --test FICHIER [--dry-run] [--out F]` | traite un fichier d'alerte(s) (JSON ou alerts.json) |
| `custom-opencti.py --check` | teste la connexion à OpenCTI |
| `custom-opencti.py --flush-spool` | renvoie les bundles en attente |
| `custom-opencti <alerte> [token] [url]` | mode utilisé par Wazuh |

## Dépannage

- `No module named 'pycti'` : le venv n'est pas installé → relancer `install.sh`.
- `OpenCTI API is not reachable` : VPN coupé ou OpenCTI éteint. Les alertes
  sont en attente dans `/var/ossec/integrations/opencti-spool/`, relancer
  `sudo -u wazuh /var/ossec/integrations/custom-opencti --flush-spool` plus tard.
- Rien dans `integrations.log` : vérifier le bloc `<integration>` et que des
  alertes dépassent le `<level>` choisi.

## Flux retour OpenCTI -> Wazuh (listes CDB)

L'autre sens : les **Indicators** d'OpenCTI (ceux créés par l'intégration, par
les connecteurs ou à la main) sont copiés dans des **listes CDB** Wazuh, et des
règles lèvent une alerte dès qu'un IOC connu réapparaît sur une machine.

```
OpenCTI (Indicators STIX)  --pycti, toutes les 30 min-->  opencti-ioc-sync.py
   -> /var/ossec/etc/lists/opencti-ioc-{ipv4,ipv6,domain,url,hash}
   -> /var/ossec/etc/rules/zz_opencti_ioc_sysmon_hashes.xml   (hashes Sysmon)
   -> wazuh-analysisd -t  puis  systemctl restart wazuh-manager  (seulement si ça a changé)
```

### Ce qui est détecté

| Règle | Source | Champ comparé | Liste |
|---|---|---|---|
| 100900 / 100901 | Sysmon EID 3 | `destinationIp` / `sourceIp` | ipv4 |
| 100902 | Sysmon EID 3 | `destinationIp` | ipv6 |
| 100903 / 100904 | Sysmon EID 22 / 3 | `queryName` / `destinationHostname` | domain |
| 100950+ (généré) | Sysmon EID 1, 7, 15, 23... | `hashes` / `hash` | règle regex générée |
| 100910 / 100911 / 100912 | Cowrie | `src_ip` / `url` / `shasum` | ipv4 / url / hash |
| 100920 / 100921 | Suricata | `src_ip` / `dest_ip` | ipv4 |
| 100922 / 100923 / 100924 | Suricata | `dns.rrname` / `http.hostname` / `tls.sni` | domain |
| 100925 | Suricata | `fileinfo.sha256` | hash |
| 100930 / 100931 | sshd, web, ModSecurity, pare-feu | `srcip` / `dstip` | ipv4 |

Niveau 12 (13 pour les hashes). Les alertes ont le groupe `opencti_ioc` : dans
le dashboard, filtrer `rule.groups: opencti_ioc`. Elles repartent aussi vers
OpenCTI par l'intégration, mais seulement comme *Sighting* sur l'indicateur
(pas d'Incident pour chaque réapparition). Pour Cowrie, l'IP n'est vérifiée qu'à
la connexion (`cowrie.session.connect`), donc une alerte par session.

Choix à connaître :

- Seuls les patterns STIX simples sont pris (`[ipv4-addr:value = '...']`, OR
  accepté). Les patterns avec AND / FOLLOWEDBY sont ignorés, ainsi que les
  indicateurs révoqués ou expirés (`valid_until`) et les IP de `ignore_ips`.
- Réseaux IPv4 : `/24`, `/16`, `/8` deviennent des préfixes Wazuh (`203.0.113.`),
  les autres sont découpés en /24.
- Sysmon met tous les hashes dans un seul champ (`SHA1=..,MD5=..,SHA256=..`), ce
  qu'une liste CDB ne sait pas découper : le script génère donc des règles regex
  (250 hashes par règle, 2000 maximum, les plus récents d'abord).
- L'alerte IOC **remplace** l'alerte d'origine pour cet événement (ex. 100900 au
  lieu de 100110 quand le binaire du dossier Public appelle une IP connue). Le
  fichier s'appelle `zz_...` pour être chargé après vos règles.
- IDs 100900-100989 : à changer dans `wazuh/opencti_ioc_rules.xml` et dans
  `SYSMON_RULE_BASE` du script si vous les utilisez déjà.

### Installer (après `install.sh`)

```bash
cd wazuh-opencti
python3 tests/test_cdb.py                                  # tests hors ligne
sudo ./install-cdb.sh                                      # règles, listes, ossec.conf, timer
sudo /opt/wazuh-opencti/venv/bin/python3 /var/ossec/integrations/opencti-ioc-sync.py
```

`install-cdb.sh` sauvegarde `ossec.conf` (`ossec.conf.avant-cdb.<date>`), ajoute
les 5 `<list>` dans `<ruleset>`, vérifie avec `wazuh-analysisd -t` et remet
l'ancien fichier si la vérification échoue. Il ajoute aussi une section `[cdb]`
à `opencti.ini` (score minimum, âge max, commandes...).

La première synchronisation doit afficher par exemple :

```
INFO 42 indicateurs lus, 3 ignorés -> ipv4=12, ipv6=0, domain=4, url=6, hash=17
INFO Fichiers mis à jour : opencti-ioc-ipv4, ...
INFO Wazuh redémarré, nouvelles listes chargées
```

### Vérifier

```bash
systemctl list-timers opencti-ioc-sync.timer      # prochaine exécution
sudo cat /var/ossec/etc/lists/opencti-ioc-ipv4    # contenu des listes
sudo tail /var/ossec/logs/opencti-ioc-sync.log
# Test sans OpenCTI avec les indicateurs d'exemple (n'écrit que dans /tmp) :
python3 integration/opencti-ioc-sync.py --config config/opencti.ini.example \
        --from-file samples/indicators/opencti_indicators.json --out-dir /tmp/cdb-test
```

Test de bout en bout : l'IP de Kali `10.8.0.4` est déjà un indicateur dès que
l'intégration a remonté une attaque Cowrie. Après la synchronisation, depuis
Kali, une nouvelle connexion SSH vers Cowrie (`10.8.0.8`) doit donner une alerte
**100910** (il faut que vos règles Cowrie aient le groupe `cowrie` et que
l'événement `cowrie.session.connect` passe par elles). Sur le Windows, une
connexion vers `10.8.0.4` que Sysmon journalise (EID 3) doit donner **100900**.
La config SwiftOnSecurity ne journalise pas toutes les connexions : le
scénario CALDERA (binaire dans `C:\Users\Public`) est le plus sûr.

Options : `--dry-run` (affiche sans écrire), `--no-restart`, `--force`,
`--from-file`, `--out-dir`. Si OpenCTI ne répond pas, les listes ne sont pas
touchées (code de sortie 2). Sans systemd, `install-cdb.sh` installe
`/etc/cron.d/opencti-ioc-sync` à la place.

## Mettre le projet sur GitHub (livrable)

```bash
cd wazuh-opencti
git init
git add .
git commit -m "Intégration Wazuh -> OpenCTI (STIX 2.1)"
# créer un dépôt vide sur github.com, puis :
git remote add origin https://github.com/<ton-compte>/wazuh-opencti.git
git branch -M main
git push -u origin main
```

Le `.gitignore` empêche d'envoyer `opencti.ini` (qui contient le token).

## Agent IDS de P5 (Suricata, Snort, ModSecurity, nginx)

Décodeurs et règles (IDs 100500-100699) : `wazuh/p5_ids_decoders.xml`,
`wazuh/p5_ids_rules.xml`. Installation sur le manager : `sudo ./install-ids.sh`.
Détails, table des règles, config agent et vérifications : `docs/P5_IDS.md`.
Échantillons : `samples/p5_ids/`.
