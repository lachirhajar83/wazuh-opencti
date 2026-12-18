#!/bin/bash
# Règles + décodeurs de l'agent IDS de P5 (Suricata, Snort 3, ModSecurity, nginx).
# À lancer sur le MANAGER Wazuh, depuis ce dossier :  sudo ./install-ids.sh
# Relançable sans risque. Restaure l'état précédent si wazuh-analysisd -t refuse.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
WAZUH=/var/ossec
[ "$(id -u)" -eq 0 ] || { echo "Lancer avec sudo"; exit 1; }
[ -f "$WAZUH/etc/ossec.conf" ] || { echo "$WAZUH/etc/ossec.conf introuvable : est-ce bien le manager ?"; exit 1; }

# Collision d'ID avec des règles déjà présentes (hors nos propres fichiers) ?
if grep -l -E 'rule id="1005[0-9]{2}"|rule id="1006[0-9]{2}"' "$WAZUH"/etc/rules/*.xml 2>/dev/null \
     | grep -v -E '/p5_ids_rules\.xml$'; then
    echo "ATTENTION : les fichiers ci-dessus utilisent déjà des IDs 100500-100699. Abandon."; exit 1
fi

BK="$(mktemp -d /tmp/wazuh-ids-backup.XXXX)"
for f in decoders/p5_ids_decoders.xml rules/p5_ids_rules.xml rules/zz_opencti_ioc_rules.xml; do
    [ -f "$WAZUH/etc/$f" ] && cp -p "$WAZUH/etc/$f" "$BK/$(basename "$f")"
done

echo "[1/3] Copie des décodeurs et règles"
install -m 660 -o wazuh -g wazuh "$SRC/wazuh/p5_ids_decoders.xml" "$WAZUH/etc/decoders/p5_ids_decoders.xml"
install -m 660 -o wazuh -g wazuh "$SRC/wazuh/p5_ids_rules.xml"    "$WAZUH/etc/rules/p5_ids_rules.xml"
# Règles IOC mises à jour (ajout du groupe snort) si le flux CDB est installé
if [ -f "$WAZUH/etc/rules/zz_opencti_ioc_rules.xml" ]; then
    install -m 660 -o wazuh -g wazuh "$SRC/wazuh/opencti_ioc_rules.xml" "$WAZUH/etc/rules/zz_opencti_ioc_rules.xml"
fi

echo "[2/3] Vérification (wazuh-analysisd -t)"
if ! "$WAZUH/bin/wazuh-analysisd" -t; then
    echo "ERREUR : configuration refusée, retour à l'état précédent ($BK)"
    rm -f "$WAZUH/etc/decoders/p5_ids_decoders.xml" "$WAZUH/etc/rules/p5_ids_rules.xml"
    for f in "$BK"/*; do
        [ -e "$f" ] || continue
        case "$(basename "$f")" in
            *decoders*) cp -p "$f" "$WAZUH/etc/decoders/" ;;
            *)          cp -p "$f" "$WAZUH/etc/rules/" ;;
        esac
    done
    exit 1
fi

echo "[3/3] Redémarrage du manager"
systemctl restart wazuh-manager
echo "OK. Test : sudo $WAZUH/bin/wazuh-logtest  (coller une ligne de samples/p5_ids/)"
