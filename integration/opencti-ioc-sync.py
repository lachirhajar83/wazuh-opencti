#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Flux retour OpenCTI -> Wazuh (listes CDB)
=========================================

Récupère les Indicators d'OpenCTI (patterns STIX), en extrait les IoC et les
écrit dans des listes CDB Wazuh :

    /var/ossec/etc/lists/opencti-ioc-ipv4     IPv4 (et réseaux /8 /16 /24)
    /var/ossec/etc/lists/opencti-ioc-ipv6     IPv6
    /var/ossec/etc/lists/opencti-ioc-domain   domaines / noms d'hôte
    /var/ossec/etc/lists/opencti-ioc-url      URL
    /var/ossec/etc/lists/opencti-ioc-hash     MD5 / SHA-1 / SHA-256 / SHA-512

Sysmon met tous les hashes dans un seul champ ("SHA1=..,MD5=..,SHA256=.."),
qu'une liste CDB ne sait pas découper. Pour Sysmon, le script génère donc aussi
un petit fichier de règles avec les hashes (regex) :

    /var/ossec/etc/rules/zz_opencti_ioc_sysmon_hashes.xml

Si rien n'a changé depuis la dernière fois, il ne fait rien. Sinon il remplace
les fichiers, vérifie la configuration (wazuh-analysisd -t), et redémarre le
manager pour charger les nouvelles listes. Si la vérification échoue, il remet
les anciens fichiers.

Usage :
    opencti-ioc-sync.py                 synchronisation normale (lancé par le timer)
    opencti-ioc-sync.py --dry-run       affiche ce qui serait écrit, ne touche à rien
    opencti-ioc-sync.py --no-restart    écrit les fichiers sans redémarrer Wazuh
    opencti-ioc-sync.py --from-file F   lit les indicateurs dans un JSON (test hors ligne)
    opencti-ioc-sync.py --out-dir D     écrit dans D au lieu de /var/ossec (test)

URL et token : mêmes sources que custom-opencti (opencti.ini, OPENCTI_URL /
OPENCTI_TOKEN). Le token n'est jamais écrit dans les listes ni dans les logs.
"""

import argparse
import configparser
import datetime as dt
import hashlib
import importlib.util
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
VERSION = "1.1.0"

CDB_DEFAULTS = {
    "lists_dir": "/var/ossec/etc/lists",
    "list_prefix": "opencti-ioc",
    "sysmon_rules_file": "/var/ossec/etc/rules/zz_opencti_ioc_sysmon_hashes.xml",
    # score OpenCTI minimum (0-100) pour qu'un indicateur parte dans les listes
    "min_score": "0",
    # ignorer les indicateurs dont valid_until est dépassé
    "skip_expired": "true",
    # ignorer les indicateurs révoqués
    "skip_revoked": "true",
    # 0 = tous ; sinon seulement les indicateurs modifiés depuis N jours
    "max_age_days": "0",
    # nombre max de hashes dans les règles Sysmon (les plus récents d'abord)
    "max_sysmon_hashes": "2000",
    "test_cmd": "/var/ossec/bin/wazuh-analysisd -t",
    "restart_cmd": "systemctl restart wazuh-manager",
    "log_file": "/var/ossec/logs/opencti-ioc-sync.log",
    "owner": "wazuh",
    "group": "wazuh",
}

LIST_TYPES = ("ipv4", "ipv6", "domain", "url", "hash")
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

# Règles Sysmon générées : IDs 100950-100989 (voir wazuh/opencti_ioc_rules.xml)
SYSMON_RULE_BASE = 100950
SYSMON_RULE_MAX = 40
HASHES_PER_RULE = 250  # une balise XML Wazuh est limitée à 20480 caractères

log = logging.getLogger("opencti-ioc-sync")


# --------------------------------------------------------------------------
# Configuration (on réutilise load_config de custom-opencti.py)
# --------------------------------------------------------------------------
def _load_integration_module():
    for name in ("custom-opencti.py",):
        path = os.path.join(SCRIPT_DIR, name)
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("custom_opencti", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


def load_config(path=None):
    mod = _load_integration_module()
    if mod is None:
        raise RuntimeError("custom-opencti.py introuvable à côté de ce script")
    cfg = mod.load_config(path)
    cp = configparser.ConfigParser()
    cp.read_dict({"cdb": CDB_DEFAULTS})
    if os.path.isfile(cfg["config_path"]):
        cp.read(cfg["config_path"], encoding="utf-8")
    c = cp["cdb"]
    cfg["cdb"] = {
        "lists_dir": c.get("lists_dir"),
        "list_prefix": c.get("list_prefix"),
        "sysmon_rules_file": c.get("sysmon_rules_file"),
        "min_score": c.getint("min_score"),
        "skip_expired": c.getboolean("skip_expired"),
        "skip_revoked": c.getboolean("skip_revoked"),
        "max_age_days": c.getint("max_age_days"),
        "max_sysmon_hashes": min(c.getint("max_sysmon_hashes"), SYSMON_RULE_MAX * HASHES_PER_RULE),
        "test_cmd": c.get("test_cmd"),
        "restart_cmd": c.get("restart_cmd"),
        "log_file": c.get("log_file"),
        "owner": c.get("owner"),
        "group": c.get("group"),
    }
    cfg["_module"] = mod
    return cfg


def setup_logging(cfg, debug=False):
    fmt = logging.Formatter("%(asctime)s opencti-ioc-sync: %(levelname)s %(message)s")
    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(logging.FileHandler(cfg["cdb"]["log_file"], encoding="utf-8"))
    except OSError:
        pass
    for h in handlers:
        h.setFormatter(fmt)
        log.addHandler(h)
    log.setLevel(logging.DEBUG if debug else logging.INFO)
    log.propagate = False


# --------------------------------------------------------------------------
# Récupération des indicateurs
# --------------------------------------------------------------------------
def fetch_indicators(cfg):
    mod = cfg["_module"]
    client = mod.connect(cfg)  # message clair si token refusé / OpenCTI éteint
    attrs = """
        id standard_id name pattern pattern_type x_opencti_score
        valid_from valid_until revoked updated_at x_opencti_main_observable_type
    """
    try:
        data = client.indicator.list(getAll=True, customAttributes=attrs)
    except Exception as e:  # autre version d'OpenCTI : on demande tous les champs
        log.debug("customAttributes refusés (%s), requête complète", e)
        data = client.indicator.list(getAll=True)
    return data or []


def read_indicators_file(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and data.get("type") == "bundle":
        data = [o for o in data.get("objects", []) if o.get("type") == "indicator"]
    elif isinstance(data, dict):
        data = data.get("indicators") or data.get("data") or [data]
    return data


# --------------------------------------------------------------------------
# Patterns STIX -> IoC
# --------------------------------------------------------------------------
# [ipv4-addr:value = '1.2.3.4'], [file:hashes.'SHA-256' = '...'], [url:value = '...']
COMPARISON = re.compile(
    r"([a-z0-9\-]+):([a-z0-9_\.\-']+)\s*(=|IN)\s*('(?:[^'\\]|\\.)*'|\((?:[^)]*)\))",
    re.I,
)
QUOTED = re.compile(r"'((?:[^'\\]|\\.)*)'")


def _unquote(s):
    return s.replace("\\'", "'").replace("\\\\", "\\")


def parse_pattern(pattern):
    """Renvoie [(type_stix, propriété, valeur), ...] pour un pattern STIX simple.

    Les patterns avec AND / FOLLOWEDBY / qualificatifs (WITHIN, REPEATS...)
    décrivent une combinaison : un seul morceau ne suffit pas à dire
    « c'est malveillant », donc on les ignore. Les OR sont gardés.
    """
    if not pattern or not isinstance(pattern, str):
        return []
    upper = re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern).upper()
    if re.search(r"\b(AND|FOLLOWEDBY|WITHIN|REPEATS|START|STOP|LIKE|MATCHES|NOT)\b|[<>!]", upper):
        return []
    out = []
    for obj, prop, op, val in COMPARISON.findall(pattern):
        values = QUOTED.findall(val) if op.upper() == "IN" else [val[1:-1]]
        for v in values:
            out.append((obj.lower(), prop.lower().replace("'", ""), _unquote(v)))
    return out


def _parse_time(s):
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


class IocSet:
    def __init__(self):
        self.items = {t: {} for t in LIST_TYPES}   # type -> {clé: score}
        self.recent_hashes = []                     # (date, hash) pour Sysmon
        self.skipped = 0

    def add(self, kind, key, score):
        cur = self.items[kind].get(key)
        if cur is None or score > cur:
            self.items[kind][key] = score

    def count(self):
        return {t: len(v) for t, v in self.items.items()}


def _ipv4_keys(value):
    """IPv4 ou réseau -> clés CDB pour lookup="address_match_key".

    Wazuh ne gère que les préfixes /8 /16 /24 (« 10.8. ») : les autres réseaux
    sont découpés en /24 (ou en adresses si plus petit que /24).
    """
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return []
    if net.version != 4:
        return []
    p = net.prefixlen
    if p == 32:
        return [str(net.network_address)]
    if p in (8, 16, 24):
        return [".".join(str(net.network_address).split(".")[: p // 8]) + "."]
    if p > 24:
        return [str(h) for h in net] if net.num_addresses <= 256 else []
    if p > 16:
        return [".".join(str(s.network_address).split(".")[:3]) + "." for s in net.subnets(new_prefix=24)]
    if p > 8:
        return [".".join(str(s.network_address).split(".")[:2]) + "." for s in net.subnets(new_prefix=16)]
    return []  # plus large qu'un /8 : on ne bloque pas un dixième d'Internet


def add_ioc(ioc, cfg, obj, prop, value, score):
    value = value.strip()
    if not value or '"' in value or "\n" in value:
        return
    ignore = cfg.get("ignore_ips", set())
    if obj == "ipv4-addr" and prop == "value":
        if value.split("/")[0] in ignore:
            return
        for k in _ipv4_keys(value):
            ioc.add("ipv4", k, score)
    elif obj == "ipv6-addr" and prop == "value":
        try:
            ip = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return
        if ip.prefixlen == 128 and str(ip.network_address) not in ignore:
            ioc.add("ipv6", ip.network_address.compressed, score)
    elif obj in ("domain-name", "hostname", "x-opencti-hostname") and prop == "value":
        ioc.add("domain", value.lower().rstrip("."), score)
    elif obj == "url" and prop == "value":
        ioc.add("url", value, score)
    elif obj in ("file", "artifact") and prop.startswith("hashes"):
        h = value.lower()
        if re.fullmatch(r"[0-9a-f]+", h) and len(h) in HASH_LEN:
            ioc.add("hash", h, score)


def build_iocs(indicators, cfg):
    c = cfg["cdb"]
    now = dt.datetime.now(dt.timezone.utc)
    min_updated = now - dt.timedelta(days=c["max_age_days"]) if c["max_age_days"] > 0 else None
    ioc = IocSet()
    hash_dates = {}
    for ind in indicators:
        if (ind.get("pattern_type") or "stix").lower() != "stix":
            ioc.skipped += 1
            continue
        if c["skip_revoked"] and ind.get("revoked"):
            ioc.skipped += 1
            continue
        vu = _parse_time(ind.get("valid_until"))
        if c["skip_expired"] and vu and vu.tzinfo and vu < now:
            ioc.skipped += 1
            continue
        upd = _parse_time(ind.get("updated_at") or ind.get("modified") or ind.get("created"))
        if min_updated and upd and upd.tzinfo and upd < min_updated:
            ioc.skipped += 1
            continue
        try:
            score = int(ind.get("x_opencti_score") if ind.get("x_opencti_score") is not None else 50)
        except (TypeError, ValueError):
            score = 50
        if score < c["min_score"]:
            ioc.skipped += 1
            continue
        parts = parse_pattern(ind.get("pattern"))
        if not parts:
            ioc.skipped += 1
            continue
        for obj, prop, value in parts:
            add_ioc(ioc, cfg, obj, prop, value, score)
            if obj in ("file", "artifact") and prop.startswith("hashes"):
                h = value.lower().strip()
                if h in ioc.items["hash"]:
                    d = upd.isoformat() if upd else ""
                    hash_dates[h] = max(hash_dates.get(h, ""), d)
    ioc.recent_hashes = sorted(ioc.items["hash"], key=lambda h: (hash_dates.get(h, ""), h), reverse=True)
    return ioc


# --------------------------------------------------------------------------
# Écriture des fichiers
# --------------------------------------------------------------------------
def _cdb_key(key):
    # Une clé qui contient « : » (URL, IPv6) doit être entre guillemets
    return '"%s"' % key if ":" in key else key


def render_list(kind, entries):
    # Pas de « : » dans l'en-tête : Wazuh prendrait la ligne pour une clé
    lines = ["# OpenCTI -> Wazuh, liste %s, %d entrées. Fichier généré par opencti-ioc-sync, ne pas modifier."
             % (kind, len(entries))]
    for key in sorted(entries):
        lines.append("%s:score=%d" % (_cdb_key(key), entries[key]))
    return "\n".join(lines) + "\n"


def render_sysmon_rules(hashes):
    out = [
        "<!-- Généré par opencti-ioc-sync : NE PAS MODIFIER (réécrit à chaque synchronisation).",
        "     Hashes des indicateurs OpenCTI, cherchés dans les champs Sysmon",
        "     win.eventdata.hashes (EID 1, 6, 7, 23, 26...) et win.eventdata.hash (EID 15).",
        "     %d hash(es). -->" % len(hashes),
        '<group name="opencti_ioc,ioc_hash,">',
    ]
    chunks = [hashes[i:i + HASHES_PER_RULE] for i in range(0, len(hashes), HASHES_PER_RULE)] or [[]]
    rid = SYSMON_RULE_BASE
    for chunk in chunks:
        alt = "|".join(chunk) if chunk else "aucun_hash_opencti"
        for field in ("hashes", "hash"):
            out += [
                '  <rule id="%d" level="13">' % rid,
                "    <if_group>sysmon</if_group>",
                '    <field name="win.eventdata.%s" type="pcre2">(?i)(?:^|[=,\\s])(?:%s)(?:,|\\s|$)</field>' % (field, alt),
                "    <description>OpenCTI IOC : hash de fichier connu sur $(win.eventdata.image)</description>",
                "  </rule>",
            ]
            rid += 1
    out.append("</group>")
    return "\n".join(out) + "\n"


def render_all(ioc, cfg):
    c = cfg["cdb"]
    files = {}
    for kind in LIST_TYPES:
        files[os.path.join(c["lists_dir"], "%s-%s" % (c["list_prefix"], kind))] = render_list(kind, ioc.items[kind])
    hashes = ioc.recent_hashes[: c["max_sysmon_hashes"]]
    if len(ioc.recent_hashes) > len(hashes):
        log.warning("%d hashes, seuls les %d plus récents vont dans les règles Sysmon",
                    len(ioc.recent_hashes), len(hashes))
    files[c["sysmon_rules_file"]] = render_sysmon_rules(hashes)
    return files


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def _body(text):
    # Compare sans les lignes de commentaire (en-tête avec le nombre d'entrées)
    if text is None:
        return None
    return "\n".join(l for l in text.splitlines() if not l.startswith("#") and not l.startswith("<!--"))


def _chown(path, owner, group):
    try:
        shutil.chown(path, owner, group)
    except (LookupError, PermissionError, OSError):
        pass


def write_files(files, cfg, force=False):
    """Écrit les fichiers modifiés. Renvoie (liste modifiée, sauvegardes)."""
    c = cfg["cdb"]
    changed, backups = [], {}
    for path, text in files.items():
        old = _read(path)
        if not force and old is not None and _body(old) == _body(text):
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        backups[path] = old
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o660)
        _chown(tmp, c["owner"], c["group"])
        os.replace(tmp, path)
        changed.append(path)
    return changed, backups


def restore(backups, cfg):
    for path, old in backups.items():
        if old is None:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(old)
            _chown(path, cfg["cdb"]["owner"], cfg["cdb"]["group"])


def run(cmd):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return r.returncode, (r.stdout or "").strip()


# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="OpenCTI -> listes CDB Wazuh")
    ap.add_argument("--config", help="chemin de opencti.ini")
    ap.add_argument("--from-file", help="JSON d'indicateurs (liste, ou bundle STIX) au lieu d'OpenCTI")
    ap.add_argument("--out-dir", help="écrire sous ce dossier au lieu de /var/ossec (test)")
    ap.add_argument("--dry-run", action="store_true", help="affiche le résultat sans rien écrire")
    ap.add_argument("--no-restart", action="store_true", help="ne pas redémarrer wazuh-manager")
    ap.add_argument("--force", action="store_true", help="réécrire et redémarrer même sans changement")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.out_dir:
        base = os.path.abspath(args.out_dir)
        cfg["cdb"]["lists_dir"] = os.path.join(base, "etc/lists")
        cfg["cdb"]["sysmon_rules_file"] = os.path.join(base, "etc/rules", os.path.basename(cfg["cdb"]["sysmon_rules_file"]))
        cfg["cdb"]["log_file"] = os.path.join(base, "opencti-ioc-sync.log")
        args.no_restart = True
    setup_logging(cfg, args.debug)

    try:
        if args.from_file:
            indicators = read_indicators_file(args.from_file)
        else:
            indicators = fetch_indicators(cfg)
    except Exception as e:  # OpenCTI injoignable : on garde les anciennes listes
        log.error("Récupération des indicateurs impossible, listes inchangées : %s", e)
        return 2

    ioc = build_iocs(indicators, cfg)
    counts = ioc.count()
    log.info("%d indicateurs lus, %d ignorés -> %s", len(indicators), ioc.skipped,
             ", ".join("%s=%d" % kv for kv in counts.items()))
    files = render_all(ioc, cfg)

    if args.dry_run:
        for path, text in files.items():
            print("===== %s =====" % path)
            print(text if len(text) < 4000 else text[:4000] + "\n[...]")
        return 0

    changed, backups = write_files(files, cfg, force=args.force)
    if not changed:
        log.info("Aucun changement, Wazuh n'est pas redémarré")
        return 0
    log.info("Fichiers mis à jour : %s", ", ".join(os.path.basename(p) for p in changed) or "aucun")
    if args.no_restart:
        return 0

    rc, out = run(cfg["cdb"]["test_cmd"])
    if rc != 0:
        log.error("wazuh-analysisd -t a échoué, retour aux anciens fichiers :\n%s", out[-2000:])
        restore(backups, cfg)
        return 3
    rc, out = run(cfg["cdb"]["restart_cmd"])
    if rc != 0:
        log.error("Redémarrage de Wazuh échoué (%s) : %s", cfg["cdb"]["restart_cmd"], out[-1000:])
        return 4
    log.info("Wazuh redémarré, nouvelles listes chargées")
    return 0


if __name__ == "__main__":
    sys.exit(main())
