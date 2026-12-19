import json, sys
from xml.sax.saxutils import escape
# Convertit {"win":{system,eventdata}} en message agent eventchannel {"Message":..,"Event":"<Event>..."}
# (l'agent Wazuh envoie le XML brut ; attributs entre apostrophes car analysisd re-sérialise la chaîne JSON)
def up(k): return k[0].upper() + k[1:]
for line in open(sys.argv[1]):
    e = json.loads(line)
    if e.get("log_format") != "eventchannel":
        print(line.strip()); continue
    w = e["event"]["win"]; s = w["system"]
    x = ["<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>",
         "<Provider Name='%s' Guid='%s'/>" % (s["providerName"], s.get("providerGuid", "")),
         "<EventID>%s</EventID><Version>%s</Version><Level>%s</Level><Task>%s</Task><Opcode>%s</Opcode><Keywords>%s</Keywords>" % (
             s["eventID"], s.get("version", "0"), s.get("level", "4"), s.get("task", "0"), s.get("opcode", "0"), s.get("keywords", "0x0")),
         "<TimeCreated SystemTime='%s'/><EventRecordID>%s</EventRecordID><Correlation/>" % (s.get("systemTime"), s.get("eventRecordID", "1")),
         "<Execution ProcessID='%s' ThreadID='%s'/><Channel>%s</Channel><Computer>%s</Computer><Security UserID='S-1-5-18'/></System><EventData>" % (
             s.get("processID", "1"), s.get("threadID", "1"), s["channel"], s["computer"])]
    for k, v in w["eventdata"].items():
        x.append("<Data Name='%s'>%s</Data>" % (up(k), escape(v)))
    x.append("</EventData></Event>")
    e["event"] = {"Message": s.get("message", "").strip('"'), "Event": "".join(x)}
    print(json.dumps(e))
