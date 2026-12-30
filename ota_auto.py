"""Opt-in automatic selective OTA evidence from the existing live observer.

No new network requests. Classifies observed TCP HTTP Host/TLS SNI, never guesses
an IP-to-host association. Pending data is private and discarded unless the
incoming transfer crosses the threshold. HTTPS remains encrypted.
"""
import argparse
from collections import OrderedDict, Counter
import json
import ipaddress
import os
from pathlib import Path
import struct
import time
import uuid

import ota_capture as cap

MIB = 1024**2
VENDOR_THRESHOLD = 5 * MIB
CDN_THRESHOLD = 10 * MIB
FILE_THRESHOLD = 256 * 1024
PER_FLOW = 512 * MIB
QUOTA = 2 * 1024**3
PENDING_LIMIT = 24 * MIB
MAX_ACTIVE = 8
MAX_PRE = 128
PRE_LIMIT = 64 * 1024
PRE_TTL = 20
IDLE = 90
MAX_AGE = 30 * 60
CORRELATION = 300
PORTS = (80, 443, 4443, 8020)
SCHEMA = """
CREATE TABLE IF NOT EXISTS ota_auto_captures(
  id TEXT PRIMARY KEY, ip TEXT NOT NULL, host TEXT NOT NULL, reason TEXT NOT NULL,
  started INTEGER NOT NULL, updated INTEGER NOT NULL, state TEXT NOT NULL,
  bytes INTEGER NOT NULL, incoming INTEGER NOT NULL, packets INTEGER NOT NULL,
  truncated INTEGER NOT NULL, start_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ota_auto_flows(
  id TEXT PRIMARY KEY, ip TEXT NOT NULL, host TEXT NOT NULL, reason TEXT NOT NULL,
  started INTEGER NOT NULL, ended INTEGER NOT NULL, incoming INTEGER NOT NULL,
  outgoing INTEGER NOT NULL, packets INTEGER NOT NULL, state TEXT NOT NULL);
"""


def root_for(db):
    return db.parent / "ota-auto"


def set_meta(c, key, value):
    c.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              ("auto_"+key, str(value)))


def get_meta(c, key, default=""):
    r = c.execute("SELECT value FROM meta WHERE key=?", ("auto_"+key,)).fetchone()
    return r[0] if r else default


def vendor_host(host):
    return cap.capture_host(host) and host.endswith(
        (".linkplay.com", ".linkplay.co", ".wiimhome.com", ".rakoit.com", ".uyesee.com"))


def filename(db, ident, ext=".pcap"):
    if not cap.ID_RE.fullmatch(ident):
        raise ValueError("Invalid capture ID")
    return root_for(db) / (ident + ext)


def ensure_root(db):
    root = root_for(db)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise OSError("Unsafe automatic capture directory")
    os.chmod(root, 0o700)
    return root


def open_private(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb")


def report(c, db):
    table = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ota_auto_captures'").fetchone()
    result = {"enabled": get_meta(c, "enabled") == "1", "active": int(get_meta(c, "active", "0")),
              "pending": int(get_meta(c, "pending", "0")), "retained": int(get_meta(c, "retained", "0")),
              "discarded": int(get_meta(c, "discarded", "0")), "limited": int(get_meta(c, "limited", "0")),
              "used_bytes": int(get_meta(c, "used_bytes", "0")), "quota_bytes": QUOTA,
              "last_sync": int(get_meta(c, "last_sync", "0")), "error": get_meta(c, "error"), "captures": [], "flows": []}
    if table:
        for record in c.execute("SELECT * FROM ota_auto_captures WHERE state!='purged' ORDER BY updated DESC LIMIT 200"):
            d = dict(record)
            p = filename(db, d["id"])
            d["file_present"] = p.is_file() and not p.is_symlink()
            result["captures"].append(d)
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ota_auto_flows'").fetchone():
        result["flows"]=[dict(r) for r in c.execute("SELECT * FROM ota_auto_flows ORDER BY ended DESC LIMIT 200")]
    return result


class AutoCapture:
    def __init__(self, db):
        self.db = db
        self.enabled = False
        self.started = False
        self.last_sync = 0
        self.error = ""
        self.pre = OrderedDict()  # flow -> [records, size, last, started, seen_syn]
        self.active = {}
        self.recent_ota = {}
        self.dirty = {}
        self.summaries = []
        self.counts = Counter()
        self.used = 0
        self.file_count=0
        self.blocked = OrderedDict()

    def recover(self, c, now):
        root = root_for(self.db)
        if root.exists():
            ensure_root(self.db)
            # One live observer is managed by the host watchdog. Unpromoted
            # scratch is disposable; promoted evidence is never auto-deleted.
            for p in root.glob("*.part"):
                if cap.ID_RE.fullmatch(p.stem) and not p.is_symlink():
                    p.unlink()
            interrupted={r[0] for r in c.execute("SELECT id FROM ota_auto_captures WHERE state='capturing'")}
            c.execute("UPDATE ota_auto_captures SET state='interrupted',updated=? WHERE state='capturing'", (now,))
            for p in root.glob("*.pcap"):
                if not cap.ID_RE.fullmatch(p.stem) or not p.is_file() or p.is_symlink():
                    continue
                cur = c.execute("SELECT id,state FROM ota_auto_captures WHERE id=?", (p.stem,)).fetchone()
                if cur and p.stem not in interrupted:
                    continue
                try:
                    size, packets, truncated = cap.inspect_pcap(p)
                except OSError:
                    size, packets, truncated = p.stat().st_size, 0, 0
                if not cur:
                    c.execute("INSERT INTO ota_auto_captures VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                              (p.stem, "", "", "recovered", now, now, "interrupted", size, 0, packets, truncated, 0))
                elif cur["state"] == "interrupted":
                    c.execute("UPDATE ota_auto_captures SET bytes=?,packets=?,truncated=? WHERE id=?",
                              (size, packets, truncated, p.stem))
        else:
            c.execute("UPDATE ota_auto_captures SET state='interrupted',updated=? WHERE state='capturing'", (now,))
        self.started = True

    def close_flow(self, flow, state, now):
        record = self.active.pop(flow, None)
        if not record:
            return
        d, f = record
        try:
            f.close()
        finally:
            if d["kept"]:
                d["state"] = state
                d["updated"] = now
                self.dirty[d["id"]] = d
            else:
                filename(self.db, d["id"], ".part").unlink(missing_ok=True)
                self.used = max(0, self.used - d["bytes"])
                self.file_count=max(0,self.file_count-1)
                self.counts["discarded"] += 1
            self.summaries.append((d["id"],d["ip"],d["host"],d["reason"],d["started"],now,
                                   d["incoming"],d["outgoing"],d["packets"],state if d["kept"] else "discarded-"+state))
            if state == "limit":
                self.counts["limited"] += 1

    def finish(self, now):
        for flow in list(self.active):
            self.close_flow(flow, "interrupted", now)
        self.pre.clear()
        self.blocked.clear()
        self.recent_ota.clear()

    def fail(self, reason):
        self.error = reason
        self.enabled = False
        for flow, (d, f) in list(self.active.items()):
            try:
                self.close_flow(flow, "error", int(time.time()))
            except OSError:
                self.active.pop(flow,None)
        self.pre.clear()
        self.blocked.clear()
        self.recent_ota.clear()

    def sync(self, c, now, elapsed, finished=False):
        if self.error:
            # Stop on storage errors, leave metadata monitoring running. An
            # observer restart is required to retry.
            set_meta(c,"enabled",0)
            set_meta(c,"error",self.error)
            set_meta(c,"active",0)
            set_meta(c,"pending",0)
            set_meta(c,"last_sync",now)
            self.last_sync=elapsed
            return
        if not self.started:
            self.recover(c, now)
        desired = get_meta(c, "enabled") == "1"
        if desired and not self.enabled:
            ensure_root(self.db)
        if finished or not desired:
            self.finish(now)
        else:
            for flow, (d, _) in list(self.active.items()):
                if elapsed - d["last"] >= IDLE:
                    self.close_flow(flow, "idle", now)
                elif elapsed - d["begin"] >= MAX_AGE:
                    self.close_flow(flow, "limit", now)
            self.expire_pre(elapsed)
        self.enabled = desired and not finished
        for d in self.dirty.values():
            c.execute("""INSERT INTO ota_auto_captures VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,state=excluded.state,
                         bytes=excluded.bytes,incoming=excluded.incoming,packets=excluded.packets,truncated=excluded.truncated""",
                      tuple(d[k] for k in ("id","ip","host","reason","started","updated","state","bytes",
                                           "incoming","packets","truncated","start_seen")))
        self.dirty.clear()
        if self.summaries:
            c.executemany("INSERT OR REPLACE INTO ota_auto_flows VALUES(?,?,?,?,?,?,?,?,?,?)",self.summaries)
            self.summaries.clear()
            c.execute("DELETE FROM ota_auto_flows WHERE id IN (SELECT id FROM ota_auto_flows ORDER BY ended DESC,id LIMIT -1 OFFSET 2000)")
        for d, f in self.active.values():
            f.flush()
        # Flush before measuring actual filesystem usage, including pending files.
        root = root_for(self.db)
        self.used = 0
        self.file_count=0
        if root.is_dir():
            for p in root.iterdir():
                if p.suffix in (".pcap",".part") and not p.is_symlink():
                    try:
                        self.used += p.stat().st_size
                        self.file_count+=1
                    except FileNotFoundError:
                        pass
        for key in ("retained","discarded","limited"):
            if self.counts[key]:
                set_meta(c, key, int(get_meta(c, key, "0")) + self.counts[key])
        self.counts.clear()
        for key, value in (("active", sum(d["kept"] for d,_ in self.active.values())),
                           ("pending", sum(not d["kept"] for d,_ in self.active.values())),
                           ("used_bytes", self.used), ("error", self.error), ("last_sync", now)):
            set_meta(c, key, value)
        self.last_sync = elapsed

    def expire_pre(self, elapsed):
        while self.pre and next(iter(self.pre.values()))[2] < elapsed - PRE_TTL:
            self.pre.popitem(last=False)
        while self.blocked and (next(iter(self.blocked.values())) < elapsed - MAX_AGE or len(self.blocked)>8192):
            self.blocked.popitem(last=False)

    def ignore(self, flow, elapsed):
        self.pre.pop(flow, None)
        self.blocked[flow] = elapsed
        self.blocked.move_to_end(flow)
        self.expire_pre(elapsed)

    def accept(self, flow, explicit, candidate, elapsed):
        if not explicit or not cap.capture_host(explicit):
            return None
        # Plain HTTP: only an explicit, credential-free package GET. Generic
        # HTTP request/response data (including tokens/cookies) is not retained.
        if vendor_host(explicit):
            self.recent_ota[flow[0]] = elapsed
        if flow[3] in (80,8020):
            return ("explicit-file", FILE_THRESHOLD) if candidate and cap.safe_url(candidate)==candidate else None
        if vendor_host(explicit):
            return "vendor-ota", VENDOR_THRESHOLD
        prior = self.recent_ota.get(flow[0])
        if prior is not None and 0 <= elapsed - prior <= CORRELATION:
            return "cdn-after-ota", CDN_THRESHOLD
        return None

    def record(self, flow, direction, total, explicit, candidate, flags, ts, usec, frame, wire, elapsed):
        if not self.enabled or not flow or flow[0] not in cap.IPS or flow[3] not in PORTS or not ipaddress.ip_address(flow[1]).is_global:
            return
        now = int(time.time())
        if abs(now-ts)>300:
            return
        fresh = direction=="out" and flags&2 and not flags&16
        if fresh:
            self.close_flow(flow, "reused", now)
            self.pre.pop(flow, None)
            self.blocked.pop(flow, None)
        self.expire_pre(elapsed)
        raw = struct.pack("<IIII", ts,usec,len(frame),wire) + frame
        incoming = total if direction=="in" else 0
        outgoing = total if direction=="out" else 0
        closed = bool(flags&4 or (flags&1 and direction=="in"))
        if explicit and flow in self.active:
            d,_ = self.active[flow]
            if d["host"] != explicit or (flow[3] in (80,8020) and not candidate):
                self.close_flow(flow, "host-changed", now)
                self.ignore(flow, elapsed)
                return
        if flow in self.active:
            self.append(flow, raw, incoming, outgoing, len(frame)<wire, now, elapsed)
        elif explicit:
            chosen = self.accept(flow, explicit, candidate, elapsed)
            if chosen and flow not in self.blocked:
                pre = self.pre.pop(flow, None)
                buffered = pre[0] if pre else []
                need = 24 + sum(len(p[0]) for p in buffered) + len(raw)
                if len(self.active)>=MAX_ACTIVE or self.used+need>QUOTA or self.file_count>=256:
                    self.counts["limited"] += 1
                    self.ignore(flow,elapsed)
                else:
                    ident = uuid.uuid4().hex
                    path = filename(self.db,ident,".part")
                    f = open_private(path)
                    d = dict(id=ident,ip=flow[0],host=explicit,reason=chosen[0],
                             threshold=chosen[1],started=pre[3] if pre else ts,updated=now,
                             state="capturing", bytes=24,incoming=0,outgoing=0,packets=0,truncated=0,
                             start_seen=int(bool(pre and pre[4])),kept=False,begin=elapsed,last=elapsed)
                    self.active[flow] = (d,f)
                    f.write(cap.PCAP_HEADER)
                    self.used += 24
                    self.file_count+=1
                    for data, n, out, trunc in buffered:
                        self.append(flow,data,n,out,trunc,now,elapsed)
                        if flow not in self.active: break
                    if flow in self.active:
                        self.append(flow,raw,incoming,outgoing,len(frame)<wire,now,elapsed)
            else:
                self.ignore(flow,elapsed)
        elif flow not in self.blocked and (fresh or flow in self.pre):
            data = self.pre.pop(flow, None) or [[],0,elapsed,ts,fresh]
            if data[1]+len(raw)<=PRE_LIMIT and len(data[0])<128:
                data[0].append((raw,incoming,outgoing,len(frame)<wire))
                data[1]+=len(raw);data[2]=elapsed
                self.pre[flow]=data
                while len(self.pre)>MAX_PRE:self.pre.popitem(last=False)
            else:
                self.ignore(flow,elapsed)
        if closed:
            self.close_flow(flow,"complete",now)
            self.pre.pop(flow,None)
            self.blocked.pop(flow,None)

    def append(self, flow, raw, incoming, outgoing, truncated, now, elapsed):
        d,f = self.active[flow]
        if (d["bytes"]+len(raw)>PER_FLOW or self.used+len(raw)>QUOTA or
            d["packets"]>=cap.MAX_PACKETS or elapsed-d["begin"]>=MAX_AGE or
            (not d["kept"] and d["bytes"]+len(raw)>PENDING_LIMIT)):
            self.close_flow(flow,"limit",now)
            self.ignore(flow,elapsed)
            return
        f.write(raw)
        d["bytes"]+=len(raw);self.used+=len(raw);d["incoming"]+=incoming;d["outgoing"]+=outgoing
        d["packets"]+=1;d["truncated"]+=int(truncated);d["updated"]=now;d["last"]=elapsed
        if not d["kept"] and d["incoming"]>=d["threshold"]:
            f.flush()
            os.replace(filename(self.db,d["id"],".part"), filename(self.db,d["id"]))
            d["kept"]=True
            self.counts["retained"]+=1
        if d["kept"]:
            self.dirty[d["id"]]=d


def main():
    import ota_monitor as monitor
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("enable","disable","status","purge"))
    p.add_argument("id",nargs="?")
    args=p.parse_args()
    with monitor.connect() as c:
        if args.action=="enable":
            ensure_root(monitor.DB)
            set_meta(c,"enabled",1)
        elif args.action=="disable":
            set_meta(c,"enabled",0)
        elif args.action=="purge":
            if not args.id: p.error("purge requires an ID")
            path = filename(monitor.DB,args.id)
            r=c.execute("SELECT state FROM ota_auto_captures WHERE id=?",(args.id,)).fetchone()
            if not r or r[0] in ("capturing","purged"):
                p.error("Only completed captures can be purged")
            path.unlink(missing_ok=True)
            c.execute("UPDATE ota_auto_captures SET state='purged' WHERE id=?",(args.id,))
        result=report(c,monitor.DB)
        values=dict(c.execute("SELECT key,value FROM meta"))
        result["observer"]=monitor.capture_health(values)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
