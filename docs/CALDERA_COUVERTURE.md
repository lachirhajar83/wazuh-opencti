# Détection des kill chains CALDERA (P3) dans Wazuh et OpenCTI

Liste de référence : les deux adversaires CALDERA envoyés par P3 le 18/12
(`lin-killchain-demo`, 9 étapes, et `win-killchain-demo`, 10 étapes) et les
attaques réseau/web lancées depuis la Kali de P3 (10.8.0.4).

Fichiers ajoutés :

| Fichier | Rôle |
|---|---|
| `wazuh/caldera_rules.xml` | 41 règles, IDs 100700-100799 (manager : `/var/ossec/etc/rules/caldera_rules.xml`) |
| `install-caldera.sh` | installe les règles sur le manager, `wazuh-analysisd -t`, retour arrière si refus, redémarrage |
| `agents/linux/cti-caldera.rules` + `install-agent-linux.sh` | auditd sur la machine Linux visée + lecture d'`audit.log` par l'agent |
| `agents/windows/enable-logging.ps1` | journalisation PowerShell 4104, audit 4698, Sysmon : accès à LSASS |
| `integration/custom-opencti.py` (v1.2.0) | l'URL de téléchargement (`http://10.8.0.4:8000/testfile.sh`) devient un indicateur, aussi pour Linux et le 4104 |
| `samples/caldera/` | 7 alertes réelles produites par le manager de test + les événements bruts rejoués |
| `docs/CALDERA_validation.txt` | sortie brute du test (événement -> règle déclenchée) |

## 1. Installation

### Manager (10.8.0.3)

```bash
cd ~/wazuh-opencti                # dossier dézippé
sudo ./install-caldera.sh
```

Le script refuse de continuer si un autre fichier utilise déjà les IDs 100700-100799,
garde une copie de l'ancien `caldera_rules.xml` et de `custom-opencti.py`, lance
`wazuh-analysisd -t` et remet tout comme avant si la vérification échoue (le manager
n'est alors pas redémarré). Il signale aussi le niveau du bloc `<integration>` :
les alertes de découverte sont au niveau 7, elles n'arrivent dans OpenCTI que si
`<level>` vaut 7 ou moins dans `/var/ossec/etc/ossec.conf`.

### Machine Linux visée par CALDERA

Hypothèse : c'est la machine de l'agent **003 linux-ids** (10.8.0.6). À confirmer avec P3 :
si c'est une autre machine, lancer le même script sur celle-là.

```bash
# copier le dossier agents/linux/ sur la machine, puis :
sudo ./install-agent-linux.sh
```

Il installe `auditd` si besoin, pose `/etc/audit/rules.d/cti-caldera.rules`, ajoute
`/var/log/audit/audit.log` (format `audit`) à l'agent Wazuh et redémarre l'agent.
Test rapide sur la machine : `env`, puis sur le manager :
`sudo grep '"100752"' /var/ossec/logs/alerts/alerts.json | tail -1`.

Important : la règle `execve` ne voit que les commandes d'un utilisateur connecté
(auid >= 1000), même passées par `sudo`. **L'agent CALDERA (sandcat) doit donc être
lancé depuis un terminal ouvert par un utilisateur**, pas comme service systemd.
Les étapes /etc/shadow, cron et historique bash restent détectées dans tous les cas.

### Poste Windows de P4 (agent 002 windows-sysmon)

Dans un PowerShell **administrateur** :

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\enable-logging.ps1 -SysmonConfig C:\chemin\vers\sysmonconfig-export.xml
```

Sans `-SysmonConfig`, seuls le 4104 et l'audit 4698 sont activés. La config
SwiftOnSecurity n'enregistre aucun accès à un processus (événement 10, bloc
`ProcessAccess` vide) : le script y ajoute `lsass.exe`. Les fichiers `.dmp`
(événement 11) sont déjà enregistrés par SwiftOnSecurity.

**Defender** (remarque de P3) : s'il reste actif, il bloquera probablement le dump
LSASS. Ce n'est pas gênant pour la démo : la règle 100707 se déclenche à la
création du processus `rundll32 comsvcs.dll MiniDump`, avant le blocage, et Defender
ajoute sa propre alerte (règle intégrée 62123, niveau 12). Si P3 veut que le dump
réussisse, il faut une exclusion Defender, et il faut le noter dans le rapport.

## 2. Matrice de couverture

Niveau >= 7 : envoyé à OpenCTI (technique ATT&CK + sighting sur la machine).
Niveau >= 10 : un Incident OpenCTI en plus. « Intégrée » = règle livrée avec Wazuh.

### win-killchain-demo (agent 002 windows-sysmon)

| # | Ability CALDERA | MITRE | Source | Règle(s) Wazuh (niveau) | OpenCTI |
|---|---|---|---|---|---|
| 1 | Enumerate all accounts via PowerShell (Local) | T1087.001 | Sysmon 1 | 100700 (7) | sighting |
| 2 | operating system discovery | T1082 | Sysmon 1 | 100701 (7) | sighting |
| 3 | PowerShell Command Execution (`powershell -e`) | T1059.001 | Sysmon 1 | 100702 (10) | incident |
| 4 | Obfuscated Command in PowerShell | T1027 | Sysmon 1, PowerShell 4104 | 100703 (10), 100730 (10) | incident |
| 5 | Bypass UAC using Fodhelper | T1548.002 | Sysmon 13, Sysmon 1 | intégrées 92305/92306 (12), 92056 (14), 92046 (12) | incident |
| 6 | Dump LSASS.exe Memory using comsvcs.dll | T1003.001 | Sysmon 1, 11, 10, Defender | 100707 (15), 100723 (13), 100721 (15)*, intégrée 62123 (12) | incident |
| 7 | PowerShell Registry RunOnce | T1547.001 | Sysmon 1, Sysmon 13 | 100704 (10), 100720 (10) | incident |
| 8 | Scheduled task Local | T1053.005 | Sysmon 1 | 100705 (10) (+ intégrée 4698 après `enable-logging.ps1`) | incident |
| 9 | Malicious User Agents - Powershell | T1071.001 | Sysmon 1, 4104 | 100710 (12), 100732 (12) | incident + IP 10.8.0.4 |
| 10 | Windows - PowerShell Download | T1105 | Sysmon 1, 4104 | 100708 (10), 100733 (10) | incident + indicateurs IP et URL |
| - | Déploiement de l'agent sandcat / balise C2 | T1105, T1071.001 | Sysmon 1, Sysmon 3 | 100711 (12), 100724 (10, 1 fois par 30 min) | incident |

\* 100721 demande l'événement 10 (option `-SysmonConfig` du script Windows).

### lin-killchain-demo (machine Linux visée, auditd)

| # | Ability CALDERA | MITRE | Source | Règle(s) Wazuh (niveau) | OpenCTI |
|---|---|---|---|---|---|
| 1 | Find local users (`cut -d: -f1 /etc/passwd`) | T1087.001 | auditd execve | 100751 (7) | sighting |
| 2 | Environment variables discovery (`env`) | T1082 | auditd execve | 100752 (7) | sighting |
| 3 | Reconnaissance setuid (`find /usr/bin -perm -4000`) | T1548.001 | auditd execve | 100753 (8) | sighting |
| 4 | Access /etc/shadow (`sudo cat /etc/shadow`) | T1003.008 | auditd execve + watch, journald sudo | 100754 (12), 100765 (12), 100770 (12) | incident |
| 5 | Create persistence cron job for current user | T1053.003 | auditd execve + watch, journald cron | 100755 (10), 100766 (10), intégrée 2832 (5) | incident |
| 6 | Clear Bash history (`cat /dev/null > ~/.bash_history`) | T1070.003 | auditd watch | 100767 (10) | incident |
| 7 | Obfuscated command line scripts (`base64 -d \| bash`) | T1059.004 | auditd execve | 100756 (8) puis 100757 (12) | incident |
| 8 | Malicious User Agents - Nix (`curl -A ...`) | T1071.001 | auditd execve | 100759 (12) | incident |
| 9 | Linux Download File and Run (`curl -sO`, `chmod +x`) | T1105 | auditd execve | 100760 (8) puis 100761 (12) | incident + indicateurs IP et URL |
| - | Déploiement de l'agent sandcat | T1105 | auditd execve | 100762 (12) | incident |

Corrélation : **100790** (13), 6 étapes détectées sur la même machine en 10 minutes
= « chaîne d'attaque » (incident). Cette alerte prend la place de la 6e étape dans
le dashboard (les autres alertes de cette étape restent), et elle ne se déclenche
qu'une fois par 10 minutes pour tout le labo.

### Attaques réseau et web depuis la Kali de P3 (cible : agent 003 linux-ids)

Règles de P5 (`docs/P5_IDS.md`), sauf mention contraire.

| Attaque | MITRE | Source | Règle(s) (niveau) |
|---|---|---|---|
| nmap | T1046 | Suricata, Snort | 100507/100508 (5-6), rafale 100509 (10) ; 100555 (6), rafale 100558 (10) |
| hydra SSH | T1110.001 | sshd (journald) | intégrées 5760 (5), puis 5763 (10) au bout de 8 échecs en 2 min (testé) |
| nikto | T1595.002 | nginx, ModSecurity | 100650 (8), 100606 (6), rafales 100654 (10) / 100611 (11) |
| sqlmap (détection, dump) | T1190 | nginx, ModSecurity | 100650 (8), 100600 (8), 100651 (7), 100610 (10) |
| Injection de commande | T1190, T1059 | nginx, ModSecurity | 100602 (10), 100652 (8), 100655 (10) |
| XSS réfléchi | T1190 | ModSecurity | 100601 (8), 100610 (10) |
| hydra sur DVWA brute | T1110.001 | nginx access.log | 100650 (8) + 100654 (10) si User-Agent Hydra ; sinon 100795 (3) puis **100796 (10)** à 10 essais en 1 min (nouveau, testé) |

## 3. Ce qui a été testé, et comment

Manager **Wazuh 4.14.11** (même version que le labo) en conteneur, avec les règles de
P5, les règles IOC OpenCTI et `caldera_rules.xml`. Les événements sont injectés dans
`wazuh-analysisd` comme le ferait un agent (`tests/caldera/inject.py`) :

* Windows : événements Sysmon 1/3/10/11/13 et PowerShell 4104 au format XML envoyé par
  l'agent, avec les commandes exactes des abilities (Atomic Red Team / CALDERA
  stockpile) telles que sandcat les lance (`powershell.exe -ExecutionPolicy Bypass -C "..."`).
* Linux : enregistrements auditd (SYSCALL + EXECVE + CWD + PATH), arguments avec
  espaces en hexadécimal comme le fait auditd. **Écrits à la main, pas capturés sur une
  vraie machine** : le premier essai réel (`env` ci-dessus) est donc à faire.
* Bruit : `ls -la`, `crontab -l`, `curl https://...` sans écriture de fichier,
  lecture de `/etc/shadow` par `sudo` et `sshd`, ajout normal à l'historique par bash :
  aucune alerte.

Résultat : les 10 étapes Windows et les 9 étapes Linux déclenchent au moins une règle
de niveau >= 7 (sortie complète dans `CALDERA_validation.txt`). `install-caldera.sh`
a été testé, y compris le retour arrière sur une règle volontairement cassée. Les 17
tests de `tests/test_convert.py` passent.

## 4. Dans OpenCTI

* Chaque étape crée ou réutilise l'**Attack Pattern** MITRE (T1087.001, T1003.001...)
  et un **sighting** sur la machine (`windows-sysmon`, `linux-ids`).
* Étapes >= 10 : un **Incident** par alerte, avec la ligne de commande.
* **Indicateurs** : `10.8.0.4` (IPv4) et `http://10.8.0.4:8000/testfile.sh` (URL), créés
  par les étapes de téléchargement et de User-Agent. C'est voulu : c'est la machine de
  l'attaquant. Conséquence : au prochain passage du flux retour (timer de 30 min),
  `10.8.0.4` entre dans `opencti-ioc-ipv4`, et le trafic suivant vers ou depuis 10.8.0.4
  (Suricata, Snort, Sysmon 3) sort en règle IOC 1009xx (sighting, pas d'incident).
  Bonne démonstration de la boucle Wazuh -> OpenCTI -> Wazuh pour le rapport, mais les
  balises sandcat (toutes les ~60 s) donneront beaucoup de sightings : prévoir de
  révoquer l'indicateur 10.8.0.4 dans OpenCTI après la démo.

## 5. À vérifier le jour du test

1. `sudo /var/ossec/bin/agent_control -l` : 002 et la machine Linux visée « Active ».
2. Après `install-agent-linux.sh`, sur la machine Linux : `sudo auditctl -l | grep cti_`.
3. Sur le poste Windows : `Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`.
4. Pendant le scénario : `sudo tail -f /var/ossec/logs/alerts/alerts.json | grep --line-buffered caldera_cti`.
5. Dashboard : filtre `rule.groups: caldera_cti` ; OpenCTI : Events > Incidents, source Wazuh.
