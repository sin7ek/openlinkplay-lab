"""Bounded event-driven read-only polling of configured owner devices.

The live observer records an explicit vendor OTA connection, not a DNS guess.
The existing monitor executes local status reads; there are no update commands,
new external requests, raw payloads or credentials in the event history.
"""
import json
import uuid
import ota_capture as cap
import ota_auto

DURATION = 120
INTERVAL = 5
MAX_POLLS = DURATION // INTERVAL
COOLDOWN = 180
MAX_SIGNAL_AGE = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS ota_reactive_windows(
 id TEXT PRIMARY KEY, ip TEXT NOT NULL, host TEXT NOT NULL, signal INTEGER NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL,
 next_due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 completed INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ota_reactive_ip_time ON ota_reactive_windows(ip,created);
CREATE TABLE IF NOT EXISTS ota_reactive_samples(
 id INTEGER PRIMARY KEY, window_id TEXT NOT NULL, started INTEGER NOT NULL,
 finished INTEGER NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ota_reactive_sample_window ON ota_reactive_samples(window_id);
"""


def enabled(c):
    row=c.execute("SELECT value FROM meta WHERE key='reactive_enabled'").fetchone()
    return row is None or row[0]=="1"


def toggle(c, on):
    c.execute("INSERT INTO meta VALUES('reactive_enabled',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              ("1" if on else "0",))
    if not on:
        c.execute("UPDATE ota_reactive_windows SET state='cancelled' WHERE state='active'")


def signal(c, ip, host, packet_time, now):
    """Deduplicate even after a process restart. No extension on retries."""
    if (ip not in cap.IPS or not ota_auto.vendor_host(host) or
            not -5 <= now-packet_time <= MAX_SIGNAL_AGE or not enabled(c)):
        return None
    ident=uuid.uuid4().hex
    # Single atomic write: two observers cannot schedule overlapping windows.
    cur=c.execute("""INSERT INTO ota_reactive_windows(id,ip,host,signal,created,expires,state,next_due)
        SELECT ?,?,?,?,?,?,'active',?
        WHERE NOT EXISTS(SELECT 1 FROM ota_reactive_windows WHERE ip=? AND created>?)
        AND COALESCE((SELECT value FROM meta WHERE key='reactive_enabled'),'1')='1'""",
        (ident,ip,host,packet_time,now,now+DURATION,now,ip,now-COOLDOWN))
    return ident if cur.rowcount else None


def due(c, now):
    if not enabled(c):
        return []
    return [dict(r) for r in c.execute("""SELECT * FROM ota_reactive_windows
        WHERE state='active' AND expires>? AND next_due<=? AND attempts<?
        ORDER BY next_due,created,ip""",(now,now,MAX_POLLS))]


def claim(c, window, now):
    # Recheck state/expiry/disable at dispatch, not just during a dashboard read.
    cur=c.execute("""UPDATE ota_reactive_windows SET attempts=attempts+1,next_due=?
        WHERE id=? AND ip=? AND state='active' AND expires>? AND next_due<=? AND attempts<?
        AND COALESCE((SELECT value FROM meta WHERE key='reactive_enabled'),'1')='1'""",
        (now+INTERVAL,window["id"],window["ip"],now,now,MAX_POLLS))
    return bool(cur.rowcount)


FIELDS=("firmware","ota_firmware","ota_status_code","VersionUpdate","NewVer",
        "update_check_count","wmrm_version","wmrm_sub_ver","ota_schema_version","api_backend")


def complete(c, window, row, started, finished):
    actual=c.execute("SELECT ip FROM ota_reactive_windows WHERE id=?",(window["id"],)).fetchone()
    if not actual or actual[0]!=row["ip"] or row["ip"] not in cap.IPS:
        raise ValueError("outside active device scope")
    raw=row["data"]
    def safe(v):
        return v if isinstance(v,str) and len(v)<=128 and all(x.isprintable() for x in v) else None
    # Keep only explicit status/version/image fields, not complete responses.
    data={k:safe(raw.get(k)) for k in FIELDS if raw.get(k) is not None}
    if isinstance(raw.get("ota_images"),list):
        data["ota_images"]=[{"name":safe(x.get("name")),"version":safe(x.get("version"))}
                            for x in raw["ota_images"][:32] if isinstance(x,dict)]
    data["url_count"]=len({u for u in row.get("url_candidates",[]) if isinstance(u,str) and cap.safe_url(u)==u})
    data["api_attempts"]=[{"port":x.get("port"),"result":safe(x.get("result"))}
                          for x in raw.get("api_attempts",[])[:5] if isinstance(x,dict)]
    c.execute("INSERT INTO ota_reactive_samples(window_id,started,finished,status,data) VALUES(?,?,?,?,?)",
              (window["id"],started,finished,row["status"],json.dumps(data,ensure_ascii=True)))
    c.execute("UPDATE ota_reactive_windows SET completed=completed+1,errors=errors+? WHERE id=?",
              (int(row["status"]!="online"),window["id"]))


def expire(c, now):
    c.execute("UPDATE ota_reactive_windows SET state='finished' WHERE state='active' AND expires<=?",(now,))


def prune(c, now):
    c.execute("DELETE FROM ota_reactive_windows WHERE state!='active' AND created<?",(now-90*86400,))
    c.execute("""DELETE FROM ota_reactive_windows WHERE id IN
        (SELECT id FROM ota_reactive_windows WHERE state!='active' ORDER BY created DESC,id LIMIT -1 OFFSET 500)""")
    c.execute("DELETE FROM ota_reactive_samples WHERE window_id NOT IN (SELECT id FROM ota_reactive_windows)")
    c.execute("""DELETE FROM ota_reactive_samples WHERE id IN
        (SELECT id FROM ota_reactive_samples ORDER BY id DESC LIMIT -1 OFFSET 5000)""")


def report(c, now):
    result={"enabled":enabled(c),"duration_seconds":DURATION,"interval_seconds":INTERVAL,
            "max_polls":MAX_POLLS,"active":0,"windows":[],"samples":[]}
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ota_reactive_windows'").fetchone():
        return result
    result["active"]=c.execute("SELECT count(*) FROM ota_reactive_windows WHERE state='active' AND expires>?",(now,)).fetchone()[0]
    for r in c.execute("SELECT * FROM ota_reactive_windows ORDER BY created DESC,id LIMIT 100"):
        d=dict(r)
        if d["state"]=="active" and d["expires"]<=now:d["state"]="finished"
        result["windows"].append(d)
    for r in c.execute("""SELECT s.*,w.ip,w.host FROM ota_reactive_samples s
        JOIN ota_reactive_windows w ON w.id=s.window_id ORDER BY s.id DESC LIMIT 200"""):
        item=dict(r); item["data"]=json.loads(item["data"]);result["samples"].append(item)
    return result
