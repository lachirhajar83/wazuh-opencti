# Usage (dans un conteneur wazuh/wazuh-manager:4.14.11 avec les règles copiées) :
#   python3 toxml.py ../../samples/caldera/events/windows_killchain.jsonl  (déjà fait pour les .jsonl fournis)
#   /var/ossec/framework/python/bin/python3 inject.py <fichier.jsonl>
import json, socket, sys, time
# Injecte les événements un par un dans analysisd (comme un agent) et affiche les alertes produites
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.connect("/var/ossec/queue/sockets/queue")
AL = "/var/ossec/logs/alerts/alerts.json"
f = open(AL); f.seek(0, 2)
def drain(wait):
    time.sleep(wait); out = []
    for l in f.readlines():
        try: out.append(json.loads(l))
        except Exception: pass
    return [a for a in out if a.get("location") not in ("sca", "rootcheck", "syscheck") and a["rule"]["id"] not in ("502","503","19003","19004","19007","510")]
drain(0.5)
for line in open(sys.argv[1]):
    line = line.strip()
    if not line or line.startswith("#"): continue
    e = json.loads(line)
    ev = e["event"] if isinstance(e["event"], str) else json.dumps(e["event"])
    q = "f" if e.get("log_format") == "eventchannel" else "1"
    loc = e.get("location", "test")
    agent = e.get("agent")
    if agent: loc = "[%s] (%s) any->%s" % (agent[0], agent[1], loc)
    s.send(("%s:%s:%s" % (q, loc, ev)).encode())
    al = drain(float(e.get("sleep", 2.0)))
    if not al: print("%-34s -> (rien)" % e["name"][:34])
    for a in al:
        r = a["rule"]
        print("%-34s -> %-7s niv %-3s %-80s %s" % (e["name"][:34], r["id"], r["level"], r["description"][:80], ",".join(r.get("mitre", {}).get("id", []))))
