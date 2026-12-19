#!/bin/bash
# Règles de détection des kill chains CALDERA de P3 + mise à jour de custom-opencti (v1.2.0).
# À lancer sur le MANAGER Wazuh, depuis ce dossier :   sudo ./install-caldera.sh
# Relançable sans risque. Si wazuh-analysisd -t refuse la configuration, tout est
# remis comme avant et le manager n'est PAS redémarré.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
WAZUH=/var/ossec
INTEG="$WAZUH/integrations"
RULES="$WAZUH/etc/rules/caldera_rules.xml"
[ "$(id -u)" -eq 0 ] || { echo "Lancer avec sudo"; exit 1; }
[ -f "$WAZUH/etc/ossec.conf" ] || { echo "$WAZUH/etc/ossec.conf introuvable : est-ce bien le manager ?"; exit 1; }

# IDs 100700-100799 déjà pris par un autre fichier ?
if grep -l -E 'rule id="1007[0-9]{2}"' "$WAZUH"/etc/rules/*.xml 2>/dev/null | grep -v -E '/caldera_rules\.xml$'; then
    echo "ATTENTION : les fichiers ci-dessus utilisent déjà des IDs 100700-100799. Abandon, rien n'a changé."; exit 1
fi

BK="$(mktemp -d /tmp/wazuh-caldera-backup.XXXX)"
[ -f "$RULES" ] && cp -p "$RULES" "$BK/"
[ -f "$INTEG/custom-opencti.py" ] && cp -p "$INTEG/custom-opencti.py" "$BK/"

restore() {
    echo "ERREUR : retour à l'état précédent (sauvegarde $BK)"
    rm -f "$RULES"
    [ -f "$BK/caldera_rules.xml" ] && cp -p "$BK/caldera_rules.xml" "$RULES"
    [ -f "$BK/custom-opencti.py" ] && cp -p "$BK/custom-opencti.py" "$INTEG/custom-opencti.py"
    [ "${1:-}" = "restart" ] && systemctl restart wazuh-manager
    exit 1
}

echo "[1/4] Règles -> $RULES"
install -m 660 -o wazuh -g wazuh "$SRC/wazuh/caldera_rules.xml" "$RULES"

echo "[2/4] Vérification (wazuh-analysisd -t)"
OUT="$("$WAZUH/bin/wazuh-analysisd" -t 2>&1)" || { echo "$OUT" | tail -20; restore; }
if echo "$OUT" | grep -i -E "rule '?1007[0-9]{2}|caldera_rules" | grep -i -E 'warn|error'; then
    echo "Avertissement sur nos règles ci-dessus : annulation."; restore
fi
echo "    OK"

echo "[3/4] custom-opencti.py v1.2.0 (URL des commandes Linux/PowerShell -> indicateurs)"
if [ -f "$INTEG/custom-opencti.py" ]; then
    install -m 750 -o root -g wazuh "$SRC/integration/custom-opencti.py" "$INTEG/custom-opencti.py"
    mkdir -p /opt/wazuh-opencti/samples/caldera
    cp "$SRC"/samples/caldera/*.json /opt/wazuh-opencti/samples/caldera/
    chmod -R o+rX /opt/wazuh-opencti/samples
    if sudo -u wazuh "$INTEG/custom-opencti" --test /opt/wazuh-opencti/samples/caldera/win_powershell_download.json --dry-run 2>/dev/null \
         | grep -q "http://10.8.0.4:8000/testfile.sh"; then
        echo "    OK (dry-run : l'URL de 10.8.0.4 devient un indicateur)"
    else
        echo "    le dry-run a échoué"; restore
    fi
else
    echo "    $INTEG/custom-opencti.py absent (install.sh pas encore lancé) : ignoré"
fi

# Niveau de l'intégration : les découvertes (niveau 7) n'arrivent dans OpenCTI que si <level> <= 7
LVL="$(sed -n '/<name>custom-opencti<\/name>/,/<\/integration>/p' "$WAZUH/etc/ossec.conf" | grep -o '<level>[0-9]*' | grep -o '[0-9]*' | head -1 || true)"
if [ -n "$LVL" ] && [ "$LVL" -gt 7 ]; then
    echo "    NOTE : <integration> custom-opencti est au niveau $LVL : les alertes de découverte (7-8) restent dans Wazuh."
    echo "           Pour les voir dans OpenCTI, mettre <level>7</level> dans $WAZUH/etc/ossec.conf."
fi

echo "[4/4] Redémarrage du manager"
systemctl restart wazuh-manager
sleep 5
systemctl is-active --quiet wazuh-manager && echo "OK. Règles chargées : $(grep -c '<rule id="1007' "$RULES")" \
    || { echo "wazuh-manager ne démarre pas"; restore restart; }
