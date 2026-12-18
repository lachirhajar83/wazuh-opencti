#!/bin/bash
# Installation sur le manager Wazuh (à lancer en root) :
#   sudo ./install.sh <version_pycti>      ex : sudo ./install.sh 6.4.5
# La version de pycti doit être celle d'OpenCTI (demander à Person 1, ou
# OpenCTI > Paramètres > À propos).
set -euo pipefail

PYCTI_VERSION="${1:-}"
SRC="$(cd "$(dirname "$0")" && pwd)"
WAZUH=/var/ossec
INTEG="$WAZUH/integrations"
VENV=/opt/wazuh-opencti/venv

[ "$(id -u)" -eq 0 ] || { echo "Lancer avec sudo"; exit 1; }
[ -d "$INTEG" ] || { echo "$INTEG introuvable : est-ce bien le manager Wazuh ?"; exit 1; }
if [ -z "$PYCTI_VERSION" ]; then
    echo "Usage : sudo ./install.sh <version_pycti>  (même version qu'OpenCTI, ex 6.4.5)"
    exit 1
fi

echo "[1/4] venv Python + pycti==$PYCTI_VERSION"
if ! python3 -m venv --help >/dev/null 2>&1 || ! python3 -c "import ensurepip" 2>/dev/null; then
    apt-get update -qq && apt-get install -y -qq python3-venv
fi
mkdir -p /opt/wazuh-opencti
[ -x "$VENV/bin/python3" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q "pycti==$PYCTI_VERSION"
chmod -R o+rX /opt/wazuh-opencti

echo "[2/4] Copie du script dans $INTEG"
install -m 750 -o root -g wazuh "$SRC/integration/custom-opencti"    "$INTEG/custom-opencti"
install -m 750 -o root -g wazuh "$SRC/integration/custom-opencti.py" "$INTEG/custom-opencti.py"

echo "[3/4] Configuration"
if [ ! -f "$INTEG/opencti.ini" ]; then
    install -m 640 -o root -g wazuh "$SRC/config/opencti.ini.example" "$INTEG/opencti.ini"
    echo "   -> $INTEG/opencti.ini créé : mets-y l'URL et le token OpenCTI"
else
    echo "   -> $INTEG/opencti.ini existe déjà, pas touché"
fi
install -d -m 770 -o wazuh -g wazuh "$INTEG/opencti-spool"

echo "[4/4] Test hors ligne (dry-run) sur une alerte d'exemple"
# l'utilisateur wazuh ne peut pas lire /home/<user> : on copie les exemples dans /opt
mkdir -p /opt/wazuh-opencti/samples
cp "$SRC"/samples/*.json /opt/wazuh-opencti/samples/
chmod -R o+rX /opt/wazuh-opencti/samples
sudo -u wazuh "$INTEG/custom-opencti" --test /opt/wazuh-opencti/samples/sysmon_92213_dropped_exe.json --dry-run >/dev/null \
    && echo "   -> conversion OK"

cat <<MSG

Terminé. Étapes suivantes :
  1. sudo nano $INTEG/opencti.ini              (url + token)
  2. sudo -u wazuh $INTEG/custom-opencti --check  (teste la connexion à OpenCTI)
  3. Coller le bloc de wazuh/ossec-integration.xml dans $WAZUH/etc/ossec.conf
  4. sudo systemctl restart wazuh-manager
  5. tail -f $WAZUH/logs/integrations.log
MSG
