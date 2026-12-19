#!/bin/bash
# À lancer sur la machine Linux visée par CALDERA (agent Wazuh déjà installé) :
#     sudo ./install-agent-linux.sh
# - installe auditd si besoin, pose /etc/audit/rules.d/cti-caldera.rules
#   (+ une surveillance ~/.bash_history par compte de /home)
# - ajoute /var/log/audit/audit.log à l'agent Wazuh (log_format audit) s'il n'y est pas
# - redémarre auditd et wazuh-agent. Relançable sans risque.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
CONF=/var/ossec/etc/ossec.conf
[ "$(id -u)" -eq 0 ] || { echo "Lancer avec sudo"; exit 1; }
[ -f "$CONF" ] || { echo "$CONF introuvable : l'agent Wazuh est-il installé ?"; exit 1; }

echo "[1/4] auditd"
if ! command -v auditctl >/dev/null 2>&1; then
    if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq auditd
    elif command -v dnf >/dev/null; then dnf install -y -q audit
    else echo "Installer auditd à la main puis relancer"; exit 1; fi
fi
systemctl enable --now auditd >/dev/null 2>&1 || true

echo "[2/4] règles /etc/audit/rules.d/cti-caldera.rules"
RULES=/etc/audit/rules.d/cti-caldera.rules
# on ne garde une surveillance -w que si le fichier ou son dossier existe (sinon auditctl refuse)
: > "$RULES.tmp"
while IFS= read -r l; do
    case "$l" in
        "-w "*) p="$(echo "$l" | awk '{print $2}')"
                if [ -e "$p" ] || [ -d "$(dirname "$p")" ]; then echo "$l" >> "$RULES.tmp"; else echo "    ignoré (absent) : $p"; fi ;;
        *) echo "$l" >> "$RULES.tmp" ;;
    esac
done < "$SRC/cti-caldera.rules"
for h in /home/*; do
    [ -d "$h" ] || continue
    echo "-w $h/.bash_history -p wa -k cti_histclear" >> "$RULES.tmp"
done
mv "$RULES.tmp" "$RULES"; chmod 640 "$RULES"
if command -v augenrules >/dev/null 2>&1; then augenrules --load >/dev/null; else auditctl -R "$RULES" >/dev/null; fi
# -e 2 (règles verrouillées) empêcherait le chargement sans redémarrage
if auditctl -s | grep -q 'enabled 2'; then echo "ATTENTION : auditd est verrouillé (-e 2), redémarrer la machine pour charger les règles"; fi
echo "    $(auditctl -l | grep -c 'cti_') règles cti_* actives"

echo "[3/4] agent Wazuh : /var/log/audit/audit.log"
if grep -q '<location>/var/log/audit/audit.log</location>' "$CONF"; then
    echo "    déjà présent dans $CONF"
else
    cp -p "$CONF" "$CONF.bak-caldera"
    # bloc ajouté juste avant la dernière balise </ossec_config>
    python3 - "$CONF" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
blk = ("  <localfile>\n    <log_format>audit</log_format>\n"
       "    <location>/var/log/audit/audit.log</location>\n  </localfile>\n\n")
i = s.rfind("</ossec_config>")
open(p, "w").write(s[:i] + blk + s[i:])
PY
    echo "    ajouté (sauvegarde $CONF.bak-caldera)"
fi

echo "[4/4] redémarrage de wazuh-agent"
systemctl restart wazuh-agent
sleep 3
if systemctl is-active --quiet wazuh-agent; then
    echo "OK. Test : env ; puis sur le manager : grep '\"100752\"' /var/ossec/logs/alerts/alerts.json"
else
    echo "ERREUR : wazuh-agent ne démarre pas, retour à l'ancienne configuration"
    [ -f "$CONF.bak-caldera" ] && cp -p "$CONF.bak-caldera" "$CONF" && systemctl restart wazuh-agent
    exit 1
fi
