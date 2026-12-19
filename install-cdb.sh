#!/bin/bash
# Flux retour OpenCTI -> Wazuh (listes CDB + règles + timer).
# À lancer sur le manager Wazuh, APRÈS install.sh (il faut le venv et opencti.ini) :
#   sudo ./install-cdb.sh
# Relançable sans risque : il ne duplique rien.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
WAZUH=/var/ossec
INTEG="$WAZUH/integrations"
CONF="$WAZUH/etc/ossec.conf"
INI="$INTEG/opencti.ini"
VENV_PY=/opt/wazuh-opencti/venv/bin/python3
LISTS="opencti-ioc-ipv4 opencti-ioc-ipv6 opencti-ioc-domain opencti-ioc-url opencti-ioc-hash"

[ "$(id -u)" -eq 0 ] || { echo "Lancer avec sudo"; exit 1; }
[ -f "$CONF" ] || { echo "$CONF introuvable : est-ce bien le manager Wazuh ?"; exit 1; }
[ -f "$INTEG/custom-opencti.py" ] || { echo "Lancer d'abord ./install.sh (intégration Wazuh -> OpenCTI)"; exit 1; }
PY="$VENV_PY"; [ -x "$PY" ] || PY="$WAZUH/framework/python/bin/python3"

echo "[1/6] Script de synchronisation"
install -m 750 -o root -g wazuh "$SRC/integration/opencti-ioc-sync.py" "$INTEG/opencti-ioc-sync.py"
# Le script lit custom-opencti.py (même dossier) pour la config : on le met à jour aussi
install -m 750 -o root -g wazuh "$SRC/integration/custom-opencti.py" "$INTEG/custom-opencti.py"
if [ -f "$INI" ] && ! grep -q '^\[cdb\]' "$INI"; then
    sed -n '/^\[cdb\]/,$p' "$SRC/config/opencti.ini.example" | { echo; cat; } >> "$INI"
    echo "   -> section [cdb] ajoutée à $INI"
fi

echo "[2/6] Règles"
install -m 660 -o wazuh -g wazuh "$SRC/wazuh/opencti_ioc_rules.xml" "$WAZUH/etc/rules/zz_opencti_ioc_rules.xml"

echo "[3/6] Listes CDB vides (remplies à la première synchronisation)"
for l in $LISTS; do
    f="$WAZUH/etc/lists/$l"
    if [ ! -f "$f" ]; then
        echo "# OpenCTI -> Wazuh, liste vide en attendant la premiere synchronisation" > "$f"
        chown wazuh:wazuh "$f"; chmod 660 "$f"
    fi
done
SYSMON_RULES="$WAZUH/etc/rules/zz_opencti_ioc_sysmon_hashes.xml"
if [ ! -f "$SYSMON_RULES" ]; then
    TMPD="$(mktemp -d)"; echo '[]' > "$TMPD/empty.json"
    "$PY" "$INTEG/opencti-ioc-sync.py" --from-file "$TMPD/empty.json" --out-dir "$TMPD/out" >/dev/null
    install -m 660 -o wazuh -g wazuh "$TMPD/out/etc/rules/zz_opencti_ioc_sysmon_hashes.xml" "$SYSMON_RULES"
    rm -rf "$TMPD"
fi

echo "[4/6] Déclaration des listes dans ossec.conf"
BACKUP="$CONF.avant-cdb.$(date +%Y%m%d%H%M%S)"
cp -p "$CONF" "$BACKUP"
for l in $LISTS; do
    if ! grep -q "<list>etc/lists/$l</list>" "$CONF"; then
        # insère juste avant le premier </ruleset>
        sed -i "0,/^\([[:space:]]*\)<\/ruleset>/s||\1  <list>etc/lists/$l</list>\n\1</ruleset>|" "$CONF"
        echo "   -> <list>etc/lists/$l</list> ajouté"
    fi
done

echo "[5/6] Vérification de la configuration (wazuh-analysisd -t)"
if ! "$WAZUH/bin/wazuh-analysisd" -t; then
    echo "ERREUR : configuration refusée, ossec.conf restauré depuis $BACKUP"
    cp -p "$BACKUP" "$CONF"
    exit 1
fi
echo "   -> OK (sauvegarde : $BACKUP)"

echo "[6/6] Planification"
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
    install -m 644 "$SRC/systemd/opencti-ioc-sync.service" /etc/systemd/system/
    install -m 644 "$SRC/systemd/opencti-ioc-sync.timer"   /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now opencti-ioc-sync.timer
    echo "   -> timer systemd actif (toutes les 30 min) : systemctl list-timers opencti-ioc-sync.timer"
else
    mkdir -p /etc/cron.d
    install -m 644 "$SRC/systemd/opencti-ioc-sync.cron" /etc/cron.d/opencti-ioc-sync
    echo "   -> cron installé : /etc/cron.d/opencti-ioc-sync (toutes les 30 min)"
fi

cat <<MSG

Terminé. Première synchronisation (télécharge les IOC et redémarre Wazuh si besoin) :
  sudo $PY $INTEG/opencti-ioc-sync.py
Voir les listes :
  sudo head $WAZUH/etc/lists/opencti-ioc-*
Logs :
  sudo tail $WAZUH/logs/opencti-ioc-sync.log
MSG
