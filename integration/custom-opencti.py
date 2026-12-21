#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Intégration Wazuh -> OpenCTI
============================

Prend une alerte Wazuh (JSON), en extrait les IoC (IP, domaines, URL, hashes,
comptes) et les techniques MITRE ATT&CK, construit un bundle STIX 2.1 et
l'envoie à OpenCTI avec pycti.

Deux façons de l'utiliser :

1) Appelé par Wazuh (bloc <integration> dans ossec.conf) :
       custom-opencti <fichier_alerte> [api_key] [hook_url] ...

2) À la main, pour tester :
       custom-opencti.py --test samples/sysmon_92213_dropped_exe.json --dry-run
       custom-opencti.py --test /var/ossec/logs/alerts/alerts.json --min-level 10 --dry-run
       custom-opencti.py --flush-spool          # renvoie les bundles en attente

La configuration (URL + token OpenCTI) vient, dans cet ordre de priorité :
  variables d'environnement OPENCTI_URL / OPENCTI_TOKEN
  > <hook_url> / <api_key> du bloc <integration> d'ossec.conf
  > fichier opencti.ini (à côté du script ou chemin dans WAZUH_OPENCTI_CONFIG)
Rien n'est écrit en dur dans le code.

La conversion n'a besoin que de la bibliothèque standard Python. pycti n'est
nécessaire que pour l'envoi réel (et, s'il est installé, il sert aussi à
générer les identifiants STIX exactement comme OpenCTI).
"""

import argparse
import configparser
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import sys
import uuid

__version__ = "1.3.1"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OPENCTI_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

# Marquages TLP standard (identifiants officiels STIX 2.1, reconnus par OpenCTI)
TLP = {
    "white": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "TLP:WHITE"),
    "clear": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "TLP:WHITE"),
    "green": ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "TLP:GREEN"),
    "amber": ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "TLP:AMBER"),
    "red": ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "TLP:RED"),
}

DEFAULTS = {
    "opencti": {
        "url": "",
        "token": "",
        "ssl_verify": "false",
    },
    "integration": {
        # niveau minimum d'alerte pour créer un Incident dans OpenCTI
        "incident_min_level": "10",
        "create_incident": "true",
        "create_indicators": "true",
        "create_sightings": "true",
        # le labo utilise des IP privées (10.8.0.x) : il faut les garder
        "include_private_ips": "true",
        # IP à ne jamais remonter comme IoC (manager, passerelle VPN, ...)
        "ignore_ips": "127.0.0.1, 0.0.0.0, 10.8.0.1, 10.8.0.3",
        # fichiers légitimes (powershell.exe, cmd.exe...) : observable oui, indicateur non
        "trusted_paths": "c:\\windows\\system32\\, c:\\windows\\syswow64\\, c:\\program files\\, "
                         "c:\\program files (x86)\\, /usr/bin/, /usr/sbin/, /bin/, /sbin/",
        # Report STIX 2.1 qui regroupe les objets envoyés (pour l'export OpenCTI -> MISP)
        "create_report": "true",
        # durée d'un Report, par agent : un nombre de minutes (15, 30, 60...), ou alert | hour | day
        "report_window": "15",
        "report_labels": "wazuh-confirmed, opencti_ioc",
        "report_types": "threat-report",
        # alerte sans Incident : relie quand même chaque observable à la machine (onglet Knowledge)
        "link_observables_to_agent": "true",
        "tlp": "amber",
        "author_name": "Wazuh SIEM",
        "dashboard_url": "",
        "spool_dir": "/var/ossec/integrations/opencti-spool",
        "log_file": "/var/ossec/logs/integrations.log",
    },
}

log = logging.getLogger("wazuh-opencti")


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def load_config(path=None, api_key=None, hook_url=None):
    cp = configparser.ConfigParser()
    cp.read_dict(DEFAULTS)
    path = path or os.environ.get("WAZUH_OPENCTI_CONFIG") or os.path.join(SCRIPT_DIR, "opencti.ini")
    if os.path.isfile(path):
        cp.read(path, encoding="utf-8")

    cfg = {
        "url": cp.get("opencti", "url"),
        "token": cp.get("opencti", "token"),
        "ssl_verify": cp.getboolean("opencti", "ssl_verify"),
        "incident_min_level": cp.getint("integration", "incident_min_level"),
        "create_incident": cp.getboolean("integration", "create_incident"),
        "create_indicators": cp.getboolean("integration", "create_indicators"),
        "create_sightings": cp.getboolean("integration", "create_sightings"),
        "include_private_ips": cp.getboolean("integration", "include_private_ips"),
        "ignore_ips": {i.strip() for i in cp.get("integration", "ignore_ips").split(",") if i.strip()},
        "trusted_paths": tuple(i.strip().lower() for i in cp.get("integration", "trusted_paths").split(",") if i.strip()),
        "create_report": cp.getboolean("integration", "create_report"),
        "report_window": cp.get("integration", "report_window").strip().lower(),
        "report_labels": [i.strip() for i in cp.get("integration", "report_labels").split(",") if i.strip()],
        "report_types": [i.strip() for i in cp.get("integration", "report_types").split(",") if i.strip()],
        "link_observables_to_agent": cp.getboolean("integration", "link_observables_to_agent"),
        "tlp": cp.get("integration", "tlp").lower().strip(),
        "author_name": cp.get("integration", "author_name"),
        "dashboard_url": cp.get("integration", "dashboard_url").rstrip("/"),
        "spool_dir": cp.get("integration", "spool_dir"),
        "log_file": cp.get("integration", "log_file"),
        "config_path": path,
    }
    if hook_url:
        cfg["url"] = hook_url
    if api_key:
        cfg["token"] = api_key
    cfg["url"] = os.environ.get("OPENCTI_URL", cfg["url"]).rstrip("/")
    cfg["token"] = os.environ.get("OPENCTI_TOKEN", cfg["token"])
    if cfg["tlp"] not in TLP:
        cfg["tlp"] = "amber"
    return cfg


def setup_logging(cfg, debug=False, to_stderr=False):
    level = logging.DEBUG if debug else logging.INFO
    fmt = logging.Formatter("%(asctime)s custom-opencti: %(levelname)s %(message)s")
    handlers = []
    if not to_stderr:
        try:
            handlers.append(logging.FileHandler(cfg["log_file"], encoding="utf-8"))
        except OSError:
            pass
    if to_stderr or not handlers:
        handlers.append(logging.StreamHandler(sys.stderr))
    for h in handlers:
        h.setFormatter(fmt)
        log.addHandler(h)
    log.setLevel(level)
    log.propagate = False  # pycti configure aussi logging : évite les doublons


# --------------------------------------------------------------------------
# Identifiants STIX (mêmes règles qu'OpenCTI => pas de doublons)
# --------------------------------------------------------------------------
def _canon(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _uuid5(data):
    return str(uuid.uuid5(OPENCTI_NAMESPACE, _canon(data)))


try:  # si pycti est là, on prend ses fonctions (identiques à la version d'OpenCTI)
    from pycti import (AttackPattern, Identity, Incident, Indicator, Report,
                       StixCoreRelationship, StixSightingRelationship)
    HAVE_PYCTI = True
except Exception:  # pragma: no cover - dépend de l'installation
    HAVE_PYCTI = False


def id_identity(name, identity_class):
    if HAVE_PYCTI:
        return Identity.generate_id(name, identity_class)
    return "identity--" + _uuid5({"name": name.lower().strip(), "identity_class": identity_class.lower()})


def id_attack_pattern(name, mitre_id):
    if HAVE_PYCTI:
        return AttackPattern.generate_id(name, mitre_id)
    return "attack-pattern--" + _uuid5({"x_mitre_id": mitre_id.lower().strip()})


def id_indicator(pattern):
    if HAVE_PYCTI:
        return Indicator.generate_id(pattern)
    return "indicator--" + _uuid5({"pattern": pattern.strip()})


def id_incident(name, created):
    if HAVE_PYCTI:
        return Incident.generate_id(name, created)
    return "incident--" + _uuid5({"name": name.lower().strip(), "created": created})


def id_report(name, published):
    if HAVE_PYCTI:
        return Report.generate_id(name, published)
    return "report--" + _uuid5({"name": name.lower().strip(), "published": published})


def id_relationship(rel_type, src, dst):
    if HAVE_PYCTI:
        return StixCoreRelationship.generate_id(rel_type, src, dst)
    return "relationship--" + _uuid5({"relationship_type": rel_type, "source_ref": src, "target_ref": dst})


def id_sighting(of_ref, where_refs, first_seen, last_seen):
    if HAVE_PYCTI:
        return StixSightingRelationship.generate_id(of_ref, where_refs, first_seen, last_seen)
    return "sighting--" + _uuid5({"sighting_of_ref": of_ref, "where_sighted_refs": where_refs,
                                  "first_seen": first_seen, "last_seen": last_seen})


def id_sco(sco_type, contrib):
    """ID déterministe d'un observable (règle STIX 2.1, section 2.9)."""
    return "%s--%s" % (sco_type, _uuid5(contrib))


# --------------------------------------------------------------------------
# Petits utilitaires
# --------------------------------------------------------------------------
def get(d, path, default=None):
    """get(alert, 'data.win.eventdata.image') sans planter si une clé manque."""
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def as_list(v):
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def stix_time(ts=None):
    """'2026-12-15T22:41:03.123+0000' -> '2026-12-15T22:41:03.123Z'"""
    if ts:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                t = dt.datetime.strptime(ts, fmt)
                if t.tzinfo is None:
                    t = t.replace(tzinfo=dt.timezone.utc)
                t = t.astimezone(dt.timezone.utc)
                return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)
            except ValueError:
                continue
    t = dt.datetime.now(dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def basename_any(path):
    return re.split(r"[\\/]", path)[-1] if path else path


def severity_from_level(level):
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


def score_from_level(level):
    return max(10, min(100, int(level) * 6 + 10))


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
HASH_KEYS = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA-1": "SHA-1", "SHA-256": "SHA-256"}
HASH_LEN = {"MD5": 32, "SHA-1": 40, "SHA-256": 64}
MAIN_OBS_TYPE = {"ipv4-addr": "IPv4-Addr", "ipv6-addr": "IPv6-Addr", "domain-name": "Domain-Name",
                 "url": "Url", "file": "StixFile"}


def parse_sysmon_hashes(value):
    """'SHA1=..,MD5=..,SHA256=..,IMPHASH=..' -> {'MD5': .., 'SHA-256': ..}"""
    out = {}
    for part in (value or "").split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = HASH_KEYS.get(k.strip().upper())
        v = v.strip().lower()
        if k and re.fullmatch(r"[0-9a-f]{%d}" % HASH_LEN[k], v):
            out[k] = v
    return out


def clean_hashes(h):
    out = {}
    for k, v in (h or {}).items():
        k2 = HASH_KEYS.get(str(k).upper(), k)
        v = str(v or "").strip().lower()
        if k2 in HASH_LEN and re.fullmatch(r"[0-9a-f]{%d}" % HASH_LEN[k2], v):
            out[k2] = v
    return out


# --------------------------------------------------------------------------
# 1) Extraction des IoC et des techniques ATT&CK
# --------------------------------------------------------------------------
class Extracted:
    def __init__(self):
        self.ips = {}        # ip -> "remote" (attaquant / C2 => indicateur) ou "local"
        self.domains = set()
        self.urls = {}       # url -> "remote" (indicateur) ou "local" (observable seul)
        self.files = []      # [{"name":..., "hashes":{...}}]
        self.users = set()
        self.techniques = {}  # T1059.001 -> {"name":..., "tactics":[...]}

    def is_empty(self):
        return not (self.ips or self.domains or self.urls or self.files or self.users or self.techniques)


def _add_ip(ex, cfg, alert, value, role):
    if not value:
        return
    value = str(value).strip()
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return
    if value in cfg["ignore_ips"] or value == get(alert, "agent.ip"):
        return
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return
    if ip.is_private and not cfg["include_private_ips"]:
        return
    if ex.ips.get(value) != "remote":  # "remote" gagne toujours
        ex.ips[value] = role


def _add_domain(ex, value):
    value = (value or "").strip().strip(".").lower()
    if value and DOMAIN_RE.match(value) and not value.endswith((".local", ".lan", ".arpa")):
        ex.domains.add(value)


def _add_url(ex, value, cfg=None, alert=None, role="remote"):
    value = (value or "").strip()
    if re.match(r"^(https?|ftp)://", value, re.I):
        if ex.urls.get(value) != "remote":
            ex.urls[value] = role
        if role != "remote":
            return
        # l'hôte de l'URL : IP => IP distante (serveur de l'attaquant), sinon domaine
        host = re.sub(r"^[a-z]+://", "", value, flags=re.I).split("/")[0].split("@")[-1]
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host.strip("[]")
        if cfg is not None:
            _add_ip(ex, cfg, alert, host, "remote")
        _add_domain(ex, host)


def _add_file(ex, name=None, hashes=None):
    hashes = clean_hashes(hashes)
    # Wazuh double les antislashs des champs Windows (C:\\Windows) : on remet un seul \
    name = re.sub(r"\\+", lambda m: "\\", name) if name else name
    path = name
    name = basename_any(name) if name else None
    if not hashes and not name:
        return
    for f in ex.files:  # fusion si même hash ou même nom sans hash
        if (hashes and set(hashes.items()) & set(f["hashes"].items())) or (not hashes and not f["hashes"] and f["name"] == name):
            f["hashes"].update(hashes)
            f["name"] = f["name"] or name
            f["path"] = f["path"] or path
            return
    ex.files.append({"name": name, "path": path, "hashes": hashes})


def _add_technique(ex, tid, name=None, tactics=None):
    tid = tid.strip().upper()
    if not TECH_RE.fullmatch(tid):
        return
    t = ex.techniques.setdefault(tid, {"name": None, "tactics": []})
    if name and not t["name"]:
        t["name"] = name
    for ta in tactics or []:
        if ta not in t["tactics"]:
            t["tactics"].append(ta)


URL_RE = re.compile(r"(https?://[^\s'\"\)\\`]+)")


def extract(alert, cfg):
    ex = Extracted()
    data = alert.get("data", {}) or {}

    # --- MITRE ATT&CK depuis la règle Wazuh -------------------------------
    ids = as_list(get(alert, "rule.mitre.id"))
    names = as_list(get(alert, "rule.mitre.technique"))
    tactics = as_list(get(alert, "rule.mitre.tactic"))
    for i, tid in enumerate(ids):
        _add_technique(ex, tid, names[i] if i < len(names) and len(names) == len(ids) else None, tactics)

    # --- Sysmon (Windows) --------------------------------------------------
    ev = get(alert, "data.win.eventdata", {}) or {}
    if ev:
        eid = str(get(alert, "data.win.system.eventID", ""))
        hashes = parse_sysmon_hashes(ev.get("hashes") or ev.get("hash"))
        if ev.get("image") or hashes:
            _add_file(ex, ev.get("image"), hashes)
        if ev.get("targetFilename"):
            _add_file(ex, ev.get("targetFilename"))
        # Event 3 = connexion réseau : la destination est la machine distante (C2)
        if eid == "3":
            remote_is_dst = str(ev.get("initiated", "true")).lower() == "true"
            _add_ip(ex, cfg, alert, ev.get("destinationIp"), "remote" if remote_is_dst else "local")
            _add_ip(ex, cfg, alert, ev.get("sourceIp"), "local" if remote_is_dst else "remote")
            _add_domain(ex, ev.get("destinationHostname"))
        if ev.get("queryName"):  # Event 22 = requête DNS
            _add_domain(ex, ev.get("queryName"))
        user = ev.get("user") or ev.get("targetUserName")
        user = re.sub(r"\\+", lambda m: "\\", user) if user else user
        if user and user not in ("-", "SYSTEM", "NT AUTHORITY\\SYSTEM"):
            ex.users.add(user)
        # SwiftOnSecurity : RuleName "technique_id=T1059.001,technique_name=PowerShell"
        rn = ev.get("ruleName") or ""
        m = re.search(r"technique_id=(T\d{4}(?:\.\d{3})?)", rn)
        if m:
            n = re.search(r"technique_name=([^,]+)", rn)
            _add_technique(ex, m.group(1), n.group(1).strip() if n else None)
        # URL éventuelle dans la ligne de commande ou le script PowerShell (4104)
        # (ex : DownloadFile("http://...")). Wazuh garde les \" de l'événement : on coupe aussi sur \ et `
        for txt in (ev.get("commandLine"), ev.get("scriptBlockText")):
            for u in URL_RE.findall(txt or ""):
                _add_url(ex, u, cfg, alert)

    # --- auditd (Linux) : URL dans les arguments (curl -sO http://...) ------
    if get(alert, "data.audit"):
        for u in re.findall(r'a\d+="(https?://[^"\s]+)"', alert.get("full_log") or ""):
            _add_url(ex, u, cfg, alert)

    # --- Suricata (eve.json) / Snort / champs génériques -------------------
    for k in ("src_ip", "srcip"):
        _add_ip(ex, cfg, alert, data.get(k), "remote")
    for k in ("dest_ip", "dst_ip", "dstip"):
        _add_ip(ex, cfg, alert, data.get(k), "local")
    _add_domain(ex, get(alert, "data.tls.sni"))
    _add_domain(ex, get(alert, "data.dns.rrname"))
    for q in as_list(get(alert, "data.dns.query")):
        if isinstance(q, dict):
            _add_domain(ex, q.get("rrname"))
    host, path = get(alert, "data.http.hostname"), get(alert, "data.http.url")
    if path:
        # URL demandée SUR la machine surveillée (victime) : observable, pas indicateur
        _add_url(ex, path if "://" in path else ("http://%s%s" % (host, path) if host else ""), cfg, alert, "local")
    for tid in as_list(get(alert, "data.alert.metadata.mitre_technique_id")):
        _add_technique(ex, tid, None, as_list(get(alert, "data.alert.metadata.mitre_tactic_name")))

    # --- Cowrie (honeypot) --------------------------------------------------
    if str(data.get("eventid", "")).startswith("cowrie."):
        if data.get("username"):
            ex.users.add(str(data["username"]))
        if data.get("shasum"):
            _add_file(ex, data.get("outfile") or data.get("filename") or basename_any(data.get("url", "")),
                      {"SHA-256": data["shasum"]})
    _add_url(ex, data.get("url"), cfg, alert)
    if data.get("hostname") and not ev:
        _add_domain(ex, data.get("hostname"))

    # --- FIM (syscheck) -----------------------------------------------------
    sc = alert.get("syscheck") or {}
    if sc.get("sha256_after") or sc.get("md5_after"):
        _add_file(ex, sc.get("path"), {"SHA-256": sc.get("sha256_after"), "MD5": sc.get("md5_after"),
                                       "SHA-1": sc.get("sha1_after")})

    # --- techniques citées en clair dans la description ---------------------
    for tid in TECH_RE.findall(get(alert, "rule.description", "") or ""):
        _add_technique(ex, tid)

    return ex


# --------------------------------------------------------------------------
# 2) Construction du bundle STIX 2.1
# --------------------------------------------------------------------------
def build_bundle(alert, cfg, ex=None):
    ex = ex or extract(alert, cfg)
    level = int(get(alert, "rule.level", 0) or 0)
    rule_id = str(get(alert, "rule.id", "?"))
    rule_desc = get(alert, "rule.description", "Alerte Wazuh")
    agent_name = get(alert, "agent.name", "inconnu")
    alert_id = str(alert.get("id") or uuid.uuid4())
    ts = stix_time(alert.get("timestamp"))
    groups = [g for g in as_list(get(alert, "rule.groups")) if isinstance(g, str)]
    labels = sorted({"wazuh", "wazuh-rule-%s" % rule_id} | set(groups[:5]))
    score = score_from_level(level)
    marking_id, marking_name = TLP[cfg["tlp"]]

    objects, seen = [], set()

    def add(obj):
        if obj["id"] not in seen:
            seen.add(obj["id"])
            objects.append(obj)
        return obj["id"]

    def rel(rtype, src, dst, desc=None):
        o = {"type": "relationship", "spec_version": "2.1", "id": id_relationship(rtype, src, dst),
             "created": ts, "modified": ts, "relationship_type": rtype, "source_ref": src, "target_ref": dst,
             "created_by_ref": author_id, "object_marking_refs": [marking_id], "confidence": 50}
        if desc:
            o["description"] = desc
        return add(o)

    # Marquage TLP + auteur (Wazuh) + la machine qui a levé l'alerte
    add({"type": "marking-definition", "spec_version": "2.1", "id": marking_id,
         "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": marking_name,
         "definition": {"tlp": marking_name.split(":")[1].lower()}})
    author_id = add({"type": "identity", "spec_version": "2.1", "id": id_identity(cfg["author_name"], "organization"),
                     "created": ts, "modified": ts, "name": cfg["author_name"], "identity_class": "organization",
                     "description": "SIEM Wazuh du labo CTI (alertes envoyées automatiquement)."})
    system_id = add({"type": "identity", "spec_version": "2.1", "id": id_identity(agent_name, "system"),
                     "created": ts, "modified": ts, "name": agent_name, "identity_class": "system",
                     "description": "Agent Wazuh %s (%s)" % (get(alert, "agent.id", "?"), get(alert, "agent.ip", "?")),
                     "created_by_ref": author_id, "object_marking_refs": [marking_id]})

    common = {"created_by_ref": author_id, "object_marking_refs": [marking_id]}

    # Techniques ATT&CK
    ap_ids = []
    for tid, t in sorted(ex.techniques.items()):
        name = t["name"] or tid
        ap = {"type": "attack-pattern", "spec_version": "2.1", "id": id_attack_pattern(name, tid),
              "created": ts, "modified": ts, "name": name, "x_mitre_id": tid,
              "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                       "url": "https://attack.mitre.org/techniques/%s/" % tid.replace(".", "/")}]}
        if t["tactics"]:
            ap["kill_chain_phases"] = [{"kill_chain_name": "mitre-attack",
                                        "phase_name": ta.lower().replace(" ", "-")} for ta in t["tactics"]]
        ap_ids.append(add(dict(ap, **common)))

    # Observables (+ indicateurs)
    obs = []  # (sco_id, pattern ou None, nom lisible)

    def sco(o, pattern, label):
        o.update({"spec_version": "2.1", "x_opencti_score": score, "x_opencti_labels": labels,
                  "x_opencti_created_by_ref": author_id, "object_marking_refs": [marking_id]})
        obs.append((add(o), pattern, label))

    for ip, role in sorted(ex.ips.items()):
        t = "ipv6-addr" if ":" in ip else "ipv4-addr"
        sco({"type": t, "id": id_sco(t, {"value": ip}), "value": ip},
            "[%s:value = '%s']" % (t, ip) if role == "remote" else None, ip)
    for d in sorted(ex.domains):
        sco({"type": "domain-name", "id": id_sco("domain-name", {"value": d}), "value": d},
            "[domain-name:value = '%s']" % d, d)
    for u, role in sorted(ex.urls.items()):
        esc = u.replace("\\", "\\\\").replace("'", "\\'")
        sco({"type": "url", "id": id_sco("url", {"value": u}), "value": u},
            "[url:value = '%s']" % esc if role == "remote" else None, u)
    for f in ex.files:
        o = {"type": "file"}
        if f["hashes"]:
            o["hashes"] = dict(sorted(f["hashes"].items()))
            o["id"] = id_sco("file", {"hashes": o["hashes"]})
        else:
            o["id"] = id_sco("file", {"name": f["name"]})
        if f["name"]:
            o["name"] = f["name"]
        pattern = None
        trusted = (f.get("path") or "").lower().startswith(cfg["trusted_paths"])
        for algo in ("SHA-256", "SHA-1", "MD5") if not trusted else ():
            if algo in f["hashes"]:
                pattern = "[file:hashes.'%s' = '%s']" % (algo, f["hashes"][algo])
                break
        sco(o, pattern, f["name"] or next(iter(f["hashes"].values())))
    for u in sorted(ex.users):
        sco({"type": "user-account", "id": id_sco("user-account", {"account_login": u}), "account_login": u},
            None, u)

    indicator_ids = []
    if cfg["create_indicators"]:
        for sco_id, pattern, label in obs:
            if not pattern:
                continue
            ind_id = add(dict({
                "type": "indicator", "spec_version": "2.1", "id": id_indicator(pattern),
                "created": ts, "modified": ts, "valid_from": ts, "name": label,
                "description": "Vu par Wazuh : règle %s (niveau %d) « %s » sur %s." % (rule_id, level, rule_desc, agent_name),
                "pattern": pattern, "pattern_type": "stix", "indicator_types": ["malicious-activity"],
                "labels": labels, "confidence": 50, "x_opencti_score": score,
                "x_opencti_main_observable_type": MAIN_OBS_TYPE[sco_id.split("--")[0]],
            }, **common))
            indicator_ids.append(ind_id)
            rel("based-on", ind_id, sco_id)
            for ap in ap_ids:
                rel("indicates", ind_id, ap)
            if cfg["create_sightings"]:
                add(dict({"type": "sighting", "spec_version": "2.1",
                          "id": id_sighting(ind_id, [system_id], ts, ts),
                          "created": ts, "modified": ts, "first_seen": ts, "last_seen": ts, "count": 1,
                          "sighting_of_ref": ind_id, "where_sighted_refs": [system_id],
                          "description": "Alerte Wazuh %s" % alert_id, "confidence": 50}, **common))

    # Incident (une alerte = un incident) si le niveau est suffisant.
    # Pas pour les alertes du flux retour (groupe opencti_ioc) : l'indicateur
    # existe déjà dans OpenCTI, la Sighting ci-dessus suffit.
    is_ioc_hit = "opencti_ioc" in groups
    if cfg["create_incident"] and level >= cfg["incident_min_level"] and not is_ioc_hit:
        name = "Wazuh %s - %s - %s" % (rule_id, rule_desc, agent_name)
        name = "%s [%s]" % (name[:200], alert_id)
        refs = [{"source_name": "wazuh", "external_id": alert_id,
                 "description": "Règle %s, niveau %d, agent %s" % (rule_id, level, agent_name)}]
        if cfg["dashboard_url"]:
            refs[0]["url"] = "%s/app/threat-hunting" % cfg["dashboard_url"]
        desc = ["**Règle** %s (niveau %d) : %s" % (rule_id, level, rule_desc),
                "**Agent** %s (%s)" % (agent_name, get(alert, "agent.ip", "?")),
                "**Groupes** %s" % ", ".join(groups)]
        full_log = alert.get("full_log") or get(alert, "data.win.system.message") or ""
        if full_log:
            desc.append("```\n%s\n```" % str(full_log)[:3000])
        cmd = get(alert, "data.win.eventdata.commandLine") or data_get_input(alert)
        if cmd:
            desc.append("**Commande** `%s`" % str(cmd)[:1000])
        inc_id = add(dict({
            "type": "incident", "spec_version": "2.1", "id": id_incident(name, ts), "created": ts, "modified": ts,
            "name": name, "description": "\n\n".join(desc), "first_seen": ts, "last_seen": ts,
            "labels": labels, "confidence": 50, "severity": severity_from_level(level),
            "incident_type": "alert", "source": "Wazuh", "external_references": refs,
        }, **common))
        rel("targets", inc_id, system_id)
        for ap in ap_ids:
            rel("uses", inc_id, ap)
        for sco_id, _, _ in obs:
            rel("related-to", sco_id, inc_id)
        for ind in indicator_ids:
            rel("indicates", ind, inc_id)
    elif cfg["link_observables_to_agent"]:
        # pas d'Incident : on relie quand même les observables à la machine qui les a vus
        for sco_id, _, _ in obs:
            rel("related-to", sco_id, system_id, "Vu par Wazuh sur %s (règle %s)" % (agent_name, rule_id))

    # Report : regroupe tous les objets de l'envoi (exporté ensuite vers MISP par OpenCTI)
    if cfg["create_report"] and obs:
        name, published, period = report_window(cfg["report_window"], ts, agent_name, alert_id)
        refs = [o["id"] for o in objects if o["type"] != "marking-definition" and o["id"] != author_id]
        add(dict({
            "type": "report", "spec_version": "2.1", "id": id_report(name, published),
            "created": published, "modified": ts, "name": name, "published": published,
            "description": "IoC et techniques détectés par Wazuh sur l'agent %s (%s). "
                           "Généré automatiquement par l'intégration Wazuh -> OpenCTI." % (agent_name, period),
            "report_types": cfg["report_types"], "labels": cfg["report_labels"],
            "confidence": 50, "object_refs": refs,
        }, **common))

    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objects}


def report_window(window, ts, agent_name, alert_id):
    """Nom + date du Report. Même fenêtre => même ID => OpenCTI ajoute les objets au Report existant."""
    t = dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    if window == "alert":
        return ("Wazuh Alert — %s — %s [%s]" % (agent_name, t.strftime("%Y-%m-%d %H:%M:%S UTC"), alert_id),
                ts, "alerte %s" % alert_id)
    if window == "day":
        start = t.replace(hour=0, minute=0, second=0, microsecond=0)
        label, period = start.strftime("%Y-%m-%d"), "journée du %s UTC" % start.strftime("%Y-%m-%d")
    else:
        # fenêtre en minutes, alignée sur l'heure (15 => :00, :15, :30, :45)
        minutes = 60 if window == "hour" else (int(window) if window.isdigit() and int(window) > 0 else 15)
        minutes = min(minutes, 1440)
        day = t.replace(hour=0, minute=0, second=0, microsecond=0)
        slot = ((t.hour * 60 + t.minute) // minutes) * minutes
        start = day + dt.timedelta(minutes=slot)
        end = start + dt.timedelta(minutes=minutes) - dt.timedelta(seconds=1)
        label = start.strftime("%Y-%m-%d %H:%M UTC")
        period = "de %s à %s UTC" % (start.strftime("%Y-%m-%d %H:%M"), end.strftime("%H:%M:%S"))
    return ("Wazuh Alert Batch — %s — %s" % (agent_name, label),
            start.strftime("%Y-%m-%dT%H:%M:%S.000Z"), period)


def data_get_input(alert):
    return get(alert, "data.input") if str(get(alert, "data.eventid", "")).startswith("cowrie.") else None


# --------------------------------------------------------------------------
# 3) Envoi vers OpenCTI (avec file d'attente si OpenCTI est injoignable)
# --------------------------------------------------------------------------
def diagnose(cfg):
    """pycti dit toujours « not reachable » : on précise si c'est le réseau ou le token."""
    import ssl
    import urllib.error
    import urllib.request
    req = urllib.request.Request(cfg["url"] + "/graphql", data=b'{"query":"{ me { name } }"}', headers={
        "Authorization": "Bearer " + cfg["token"], "Content-Type": "application/json"})
    ctx = None if cfg["ssl_verify"] else ssl._create_unverified_context()
    try:
        body = urllib.request.urlopen(req, timeout=10, context=ctx).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
    except Exception as e:
        return "OpenCTI injoignable (%s) : VPN coupé ou OpenCTI éteint ?" % e
    if "AUTH_REQUIRED" in body:
        return "token refusé par OpenCTI (401 AUTH_REQUIRED) : token faux, régénéré ou compte désactivé"
    return "réponse inattendue d'OpenCTI : %s" % body[:200]


def connect(cfg):
    if not cfg["url"] or not cfg["token"]:
        raise RuntimeError("URL ou token OpenCTI manquant (voir opencti.ini / ossec.conf)")
    from pycti import OpenCTIApiClient  # import ici : inutile en dry-run
    try:
        return OpenCTIApiClient(cfg["url"], cfg["token"], log_level="error", ssl_verify=cfg["ssl_verify"])
    except ValueError:
        raise RuntimeError(diagnose(cfg))


def push(bundle, cfg):
    client = connect(cfg)
    client.stix2.import_bundle_from_json(json.dumps(bundle), update=True)


def spool(bundle, cfg, alert_id):
    os.makedirs(cfg["spool_dir"], exist_ok=True)
    name = "%s_%s.json" % (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f"),
                           re.sub(r"[^0-9A-Za-z.]", "_", alert_id))
    path = os.path.join(cfg["spool_dir"], name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh)
    return path


def flush_spool(cfg):
    if not os.path.isdir(cfg["spool_dir"]):
        print("Rien en attente (%s n'existe pas)." % cfg["spool_dir"])
        return 0
    files = sorted(f for f in os.listdir(cfg["spool_dir"]) if f.endswith(".json"))
    ok = 0
    for f in files:
        p = os.path.join(cfg["spool_dir"], f)
        try:
            with open(p, encoding="utf-8") as fh:
                push(json.load(fh), cfg)
            os.remove(p)
            ok += 1
        except Exception as e:
            log.error("Échec renvoi %s : %s", f, e)
            print("Échec : %s (%s)" % (f, e))
            break  # OpenCTI toujours HS : on arrête
    print("%d/%d bundle(s) renvoyé(s)." % (ok, len(files)))
    return 0 if ok == len(files) else 1


def process_alert(alert, cfg, dry_run=False, out=None):
    ex = extract(alert, cfg)
    bundle = build_bundle(alert, cfg, ex)
    alert_id = str(alert.get("id", "sans-id"))
    summary = "alerte %s règle %s niv %s : %d IP, %d domaine(s), %d URL, %d fichier(s), %d technique(s), %d objets STIX" % (
        alert_id, get(alert, "rule.id"), get(alert, "rule.level"), len(ex.ips), len(ex.domains),
        len(ex.urls), len(ex.files), len(ex.techniques), len(bundle["objects"]))
    if dry_run:
        if out:
            out.write(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n")
        log.info("[dry-run] %s", summary)
        return True
    try:
        push(bundle, cfg)
        log.info("Envoyé à OpenCTI : %s", summary)
        return True
    except Exception as e:
        path = spool(bundle, cfg, alert_id)
        log.error("Envoi OpenCTI impossible (%s). Bundle mis en attente : %s", e, path)
        return False


def read_alerts(path):
    """Accepte un fichier contenant une alerte JSON, une liste, ou du JSON lines (alerts.json)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, list) else [obj]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


# --------------------------------------------------------------------------
# Point d'entrée
# --------------------------------------------------------------------------
def main(argv):
    # Mode Wazuh : integratord appelle "custom-opencti <alert_file> <api_key> <hook_url> ..."
    if len(argv) > 1 and not argv[1].startswith("-"):
        # Les arguments vides peuvent disparaître : on reconnaît chacun par sa forme
        api_key = hook_url = None
        for a in argv[2:]:
            if not a or a in ("debug", "None", "null") or os.path.isfile(a):
                continue  # vide, mot-clé debug, ou fichier <options> de Wazuh
            if re.match(r"^https?://", a, re.I):
                hook_url = hook_url or a
            else:
                api_key = api_key or a
        cfg = load_config(api_key=api_key, hook_url=hook_url)
        setup_logging(cfg, debug="debug" in argv)
        try:
            alerts = read_alerts(argv[1])
        except Exception as e:
            log.error("Lecture de l'alerte impossible (%s) : %s", argv[1], e)
            return 1
        for a in alerts:
            process_alert(a, cfg)
        return 0

    p = argparse.ArgumentParser(description="Intégration Wazuh -> OpenCTI (STIX 2.1)")
    p.add_argument("--test", metavar="FICHIER", help="fichier d'alerte(s) JSON à traiter")
    p.add_argument("--dry-run", action="store_true", help="affiche le bundle STIX sans rien envoyer")
    p.add_argument("--out", metavar="FICHIER", help="écrit le(s) bundle(s) dans ce fichier (avec --dry-run)")
    p.add_argument("--min-level", type=int, default=0, help="ignore les alertes sous ce niveau")
    p.add_argument("--limit", type=int, default=0, help="nombre max d'alertes traitées")
    p.add_argument("--config", help="chemin du fichier opencti.ini")
    p.add_argument("--flush-spool", action="store_true", help="renvoie les bundles en attente")
    p.add_argument("--check", action="store_true", help="teste la connexion à OpenCTI")
    p.add_argument("--debug", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv[1:])

    cfg = load_config(args.config)
    setup_logging(cfg, debug=args.debug, to_stderr=True)

    if args.check:
        try:
            c = connect(cfg)
            me = c.query("query { me { name } about { version } }")["data"]
            print("OK : connecté à OpenCTI %s en tant que %s" % (me["about"]["version"], me["me"]["name"]))
            return 0
        except Exception as e:
            print("ÉCHEC connexion OpenCTI %s : %s" % (cfg["url"], e))
            return 1
    if args.flush_spool:
        return flush_spool(cfg)
    if not args.test:
        p.print_help()
        return 1

    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    n = ok = 0
    for a in read_alerts(args.test):
        if int(get(a, "rule.level", 0) or 0) < args.min_level:
            continue
        n += 1
        ok += process_alert(a, cfg, dry_run=args.dry_run, out=out)
        if args.limit and n >= args.limit:
            break
    if args.out:
        out.close()
    log.info("%d alerte(s) traitée(s), %d OK", n, ok)
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
