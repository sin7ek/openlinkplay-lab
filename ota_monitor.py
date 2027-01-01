"""Read-only local OTA inventory and passive classic Ethernet PCAP metadata.

No firmware install, arbitrary HTTP command or TLS interception. Raw PCAP only in
explicitly armed, time/size-bounded windows; default is metadata only.
The observer consumes an owner-supplied router stream, not the Docker bridge.
"""
import argparse
import concurrent.futures
from contextlib import closing
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import struct
import sys
import time
import threading
import uuid
from collections import Counter, OrderedDict
from urllib.error import HTTPError, URLError
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPSHandler, Request
from ota import NoRedirect
import ota_pywiim
import ota_capture
import ota_auto
import ota_reactive

DB = Path(os.environ.get("LAB_OTA_DB", "/db/ota-monitor.sqlite"))
IPS = tuple("192.168.1." + str(i) for i in range(130, 138))
INTERVAL = max(60, min(3600, int(os.environ.get("LAB_OTA_POLL_SECONDS", "300"))))
MAX_REPLY = 65536
MAX_FRAME = 262144
RETENTION = 90 * 86400
FIELDS = ("DeviceName", "project", "priv_prj", "project_build_name", "branch",
          "hardware", "firmware", "Release", "wmrm_version", "wmrm_sub_ver",
          "wmrm_capability", "ota_api_ver", "ota_interface_ver", "VersionUpdate",
          "NewVer", "update_check_count", "uart_pass_port", "communication_port",
          "mcu_ver", "dsp_ver", "FW_Release_version", "cast_ver", "security", "security_version")
COMMANDS = ("getStatusEx", "getMvRemoteUpdateDeviceOtaInfo",
            "getMvRemoteUpdateStatus", "GetUpdateServer")
VENDOR = ("linkplay.com", "linkplay.co", "wiimhome.com", "rakoit.com", "uyesee.com")
CLOUD = ("cloudfront.net", "cloudfront.cn", "amazonaws.com", "amazonaws.com.cn")
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
PORTS = {53, 80, 443, 4443, 8020}
API_PORTS = (443, 80, 4443, 8443, 8080)
HEARTBEAT_SECONDS = 15
HEARTBEAT_TIMEOUT = 75
FLOW_TTL = 1800
MAX_FLOWS = 8192
TRANSFER_THRESHOLD = 10 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(ip TEXT PRIMARY KEY, checked INTEGER NOT NULL,
  last_seen INTEGER, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, time INTEGER NOT NULL,
  ip TEXT NOT NULL, field TEXT NOT NULL, old TEXT, new TEXT);
CREATE TABLE IF NOT EXISTS hosts(hour INTEGER, ip TEXT, host TEXT, method TEXT,
  count INTEGER NOT NULL, PRIMARY KEY(hour,ip,host,method));
CREATE TABLE IF NOT EXISTS traffic(hour INTEGER, ip TEXT, direction TEXT,
  packets INTEGER NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(hour,ip,direction));
CREATE TABLE IF NOT EXISTS server_traffic(hour INTEGER, ip TEXT, host TEXT, direction TEXT,
  packets INTEGER NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(hour,ip,host,direction));
CREATE TABLE IF NOT EXISTS probes(id TEXT PRIMARY KEY, time INTEGER NOT NULL, data TEXT NOT NULL);
"""

def connect(write=True):
    if write:
        DB.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DB, timeout=15)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript(SCHEMA + ota_capture.SCHEMA + ota_auto.SCHEMA + ota_reactive.SCHEMA)
    else:
        c = sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def meta(c, key, value):
    c.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, str(value)))

def clean(value):
    if type(value) not in (str,int): return None
    s = str(value).strip()
    return s if 0 < len(s) <= 128 and all(ch.isprintable() for ch in s) else None

def hostname(raw):
    try:
        h = raw.decode("ascii").lower().rstrip(".") if isinstance(raw,bytes) else raw.lower().rstrip(".")
    except (UnicodeError, AttributeError): return None
    if len(h)>253 or not HOST_RE.fullmatch(h): return None
    if not any(h==s or h.endswith("."+s) for s in VENDOR+CLOUD): return None
    if ".iot." in h and h.endswith(".amazonaws.com"):
        return "*.iot."+h.split(".iot.",1)[1]
    parts = h.split(".")
    # Keep ordinary fixed vendor/CDN names, mask apparent unique identifiers.
    for i, p in enumerate(parts):
        if len(p)>24 or re.fullmatch(r"[a-f0-9]{12,}",p): parts[i]="*"
    return ".".join(parts)

def classification(host):
    return "OTA candidate" if "ota" in host or host.startswith("rlsd.") else "Vendor/cloud; purpose unknown"

def status_request(ip, port, command):
    if ip not in IPS or port not in API_PORTS or command not in COMMANDS:
        raise ValueError("outside fixed read-only device scope")
    # Local Linkplay certificates may be self-signed; no credentials, no redirects.
    ctx = ssl._create_unverified_context()
    client = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ctx))
    scheme = "http" if port in (80,8080) else "https"
    with client.open(Request(f"{scheme}://{ip}:{port}/httpapi.asp?command={command}",
                             headers={"Accept":"application/json, text/plain","Connection":"close"}), timeout=3) as r:
        body = r.read(MAX_REPLY+1)
        if len(body)>MAX_REPLY: raise ValueError("oversized local reply")
    text = body.decode("utf-8").strip()
    try: return json.loads(text)
    except ValueError: return text

def probe_error(exc):
    if isinstance(exc, HTTPError): return "HTTP " + str(exc.code)
    if isinstance(exc, URLError): return type(exc.reason).__name__
    return type(exc).__name__

def valid_device(d):
    return isinstance(d,dict) and bool(clean(d.get("firmware"))) and any(
        clean(d.get(k)) for k in ("project","priv_prj","hardware","wmrm_version"))

def poll_device(ip, route=None):
    if ip not in IPS:raise ValueError("outside monitor scope")
    result = {"ip":ip,"status":"unreachable / unsupported","data":{}}
    attempts=[]
    result["data"]["api_attempts"]=attempts
    # Fast event polls stay on the last known working API, rather than
    # repeating port discovery or unauthenticated probes every five seconds.
    if route is not None:
        port, backend=route
        if port not in API_PORTS or backend not in ("native","pywiim") or (backend=="pywiim" and (ip not in ota_pywiim.AUDIO_PRO_IPS or port!=4443)):
            raise ValueError("outside fixed read-only route")
        ports=(port,) if backend=="native" else ()
    else:ports=API_PORTS
    for port in ports:
        try:
            d=status_request(ip,port,"getStatusEx")
            if not valid_device(d):
                attempts.append({"port":port,"result":"unrecognized response"})
                continue
        except (OSError,ValueError) as exc:
            attempts.append({"port":port,"result":probe_error(exc)})
            continue
        attempts.append({"port":port,"result":"OK"})
        result["status"]="online"
        data={k:clean(d.get(k)) for k in FIELDS}
        data["api_port"]=port
        data["api_backend"]="native"
        data["api_attempts"]=attempts
        for cmd in COMMANDS[1:]:
            try:
                reply=status_request(ip,port,cmd)
                if cmd=="GetUpdateServer":
                    if isinstance(reply,str):
                        p=urlsplit(reply)
                        if p.scheme in ("http","https") and p.hostname and not p.username and not p.password:
                            data["update_server"]=hostname(p.hostname)
                elif cmd=="getMvRemoteUpdateStatus":
                    if type(reply) in (str,int) and re.fullmatch(r"[0-9]{1,4}",str(reply)):
                        data["ota_status_code"]=str(reply)
                elif isinstance(reply,dict):
                    result["url_candidates"]=ota_capture.device_urls(reply)
                    data["ota_firmware"]=clean(reply.get("fwVersion"))
                    data["ota_schema_version"]=clean(reply.get("version"))
                    images=reply.get("imgList")
                    if isinstance(images,list):
                        data["ota_images"]=[{"name":clean(x.get("imgName")),"version":clean(x.get("imgVersion"))}
                                            for x in images[:32] if isinstance(x,dict)]
            except (OSError,ValueError): pass
        result["data"]=data
        return result
    # The two configured MkII speakers previously required mTLS on 4443.
    # Only try the authenticated library when the ordinary probe actually
    # reached a TLS service; do not slow down polling a powered-off device.
    if ip in ota_pywiim.AUDIO_PRO_IPS and (
        (route is not None and route==(4443,"pywiim")) or
        (route is None and any(a["port"]==4443 and a["result"].startswith(("SSL","TLS")) for a in attempts))
    ):
        result["status"]="reachable / TLS authentication required"
        attempt={"port":4443,"backend":"pywiim"}
        attempts.append(attempt)
        try:
            d=ota_pywiim.read_status(ip)
            if not valid_device(d):
                attempt["result"]="unrecognized response"
            else:
                attempt["result"]="OK"
                data={k:clean(d.get(k)) for k in FIELDS}
                data.update(api_port=4443,api_backend="pywiim",api_attempts=attempts)
                result.update(status="online",data=data)
        except Exception as exc:
            # No exception message/body: may contain private device information.
            attempt["result"]=type(exc).__name__
        return result
    if any(a["result"].startswith("HTTP ") or a["result"]=="unrecognized response" for a in attempts):
        result["status"]="reachable / unsupported"
    return result

def store_device(c, row, stamp):
    ip=row["ip"]
    if ip not in IPS: raise ValueError("outside monitor scope")
    old=c.execute("SELECT * FROM devices WHERE ip=?",(ip,)).fetchone()
    data=row["data"]
    if row["status"]=="online":
        for url in row.get("url_candidates",[]):ota_capture.remember(c,ip,url,"device-ota-info",stamp)
        previous=json.loads(old["data"]) if old else {}
        for field in ("firmware","project","priv_prj","project_build_name","wmrm_version",
                      "wmrm_sub_ver","wmrm_capability","ota_firmware","update_server","uart_pass_port","FW_Release_version","mcu_ver","ota_status_code","VersionUpdate","NewVer"):
            new=data.get(field)
            if new is not None and new!=previous.get(field):
                c.execute("INSERT INTO changes(time,ip,field,old,new) VALUES (?,?,?,?,?)",
                          (stamp,ip,field,previous.get(field),new))
        seen=stamp
    else:
        # Keep last known inventory and explicitly distinguish stale/offline.
        data=json.loads(old["data"]) if old else {}
        data["api_attempts"]=row["data"].get("api_attempts",[])
        seen=old["last_seen"] if old else None
    c.execute("INSERT INTO devices VALUES(?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET checked=excluded.checked,last_seen=excluded.last_seen,status=excluded.status,data=excluded.data",
              (ip,stamp,seen,row["status"],json.dumps(data,ensure_ascii=True)))

def prune(c, now):
    c.execute("DELETE FROM hosts WHERE hour<?",(now-RETENTION,))
    c.execute("DELETE FROM traffic WHERE hour<?",(now-RETENTION,))
    c.execute("DELETE FROM server_traffic WHERE hour<?",(now-RETENTION,))
    c.execute("DELETE FROM server_traffic WHERE rowid IN (SELECT rowid FROM server_traffic ORDER BY hour DESC,rowid DESC LIMIT -1 OFFSET 50000)")
    # Bound evidence and device-change history even under unexpected noisy traffic.
    c.execute("DELETE FROM hosts WHERE rowid IN (SELECT rowid FROM hosts ORDER BY hour DESC,rowid DESC LIMIT -1 OFFSET 50000)")
    c.execute("DELETE FROM changes WHERE id IN (SELECT id FROM changes ORDER BY id DESC LIMIT -1 OFFSET 10000)")
    c.execute("DELETE FROM ota_events WHERE id IN (SELECT id FROM ota_events ORDER BY id DESC LIMIT -1 OFFSET 5000)")
    c.execute("DELETE FROM ota_events WHERE time<?",(now-RETENTION,))
    c.execute("DELETE FROM ota_urls WHERE last_seen<?",(now-RETENTION,))
    ota_reactive.prune(c,now)

def reactive_route(c,ip):
    """Reuse only an allowlisted local endpoint; fixed defaults if never polled."""
    row=c.execute("SELECT data FROM devices WHERE ip=?",(ip,)).fetchone()
    if row:
        data=json.loads(row[0]);port=data.get("api_port");backend=data.get("api_backend")
        if backend=="native" and port in API_PORTS:return port,backend
        if backend=="pywiim" and ip in ota_pywiim.AUDIO_PRO_IPS and port==4443:return port,backend
    if ip in ota_pywiim.AUDIO_PRO_IPS:return 4443,"pywiim"
    return (80 if ip==IPS[-1] else 443),"native"


class PollScheduler:
    """One bounded pool for regular, manual and event-driven status reads.

    Jobs never overlap on the same device. Keep one slot free for urgent
    reads when scheduling regular inventory, and give reactive jobs priority.
    """
    def __init__(self, c, pool):
        self.c=c;self.pool=pool
        self.running={}
        self.pending=set()
        self.regular_results=[]
        self.regular_cycle=False
        self.next_regular=0
        self.last_arm=None;self.next_burst=0

    def submit(self, ip, kind, now, window=None):
        route=reactive_route(self.c,ip) if kind=="reactive" else None
        self.running[ip]=(self.pool.submit(poll_device,ip,route) if route else self.pool.submit(poll_device,ip),kind,now,window)

    def tick(self, stamp, elapsed):
        c=self.c
        for ip,(future,kind,started,window) in list(self.running.items()):
            if not future.done():continue
            self.running.pop(ip)
            try:row=future.result()
            except Exception as exc:
                row={"ip":ip,"status":"unreachable / unsupported","data":{"api_attempts":[{"result":type(exc).__name__}]}}
            with c:
                store_device(c,row,stamp)
                if kind=="reactive":
                    ota_reactive.complete(c,window,row,started,stamp)
                    meta(c,"reactive_poll_last",stamp)
                elif kind=="burst":meta(c,"burst_poll_last",stamp)
            if kind=="regular":self.regular_results.append(row["status"]=="online")
        if self.regular_cycle and not self.pending and not any(item[1]=="regular" for item in self.running.values()):
            with c:
                meta(c,"poll_last",stamp);meta(c,"pywiim_version",ota_pywiim.installed_version() or "not installed")
                prune(c,stamp)
            print(f"OTA poll: {sum(self.regular_results)}/{len(self.regular_results)} reachable",flush=True)
            self.regular_cycle=False;self.next_regular=elapsed+INTERVAL
        if not self.regular_cycle and elapsed>=self.next_regular:
            self.pending=set(IPS);self.regular_results=[];self.regular_cycle=True
        if c.execute("SELECT 1 FROM ota_reactive_windows WHERE state='active' AND expires<=? LIMIT 1",(stamp,)).fetchone():
            with c:ota_reactive.expire(c,stamp)
        for window in ota_reactive.due(c,stamp):
            ip=window["ip"]
            if len(self.running)>=4:break
            if ip not in IPS or ip in self.running:continue
            with c:claimed=ota_reactive.claim(c,window,stamp)
            if claimed:self.submit(ip,"reactive",stamp,window)
        arm=c.execute("SELECT id,ip FROM ota_bursts WHERE state='armed' AND expires>? ORDER BY created DESC LIMIT 1",(stamp,)).fetchone()
        if arm and arm["ip"] in IPS and arm["ip"] not in self.running and len(self.running)<4 and (arm["id"]!=self.last_arm or elapsed>=self.next_burst):
            self.submit(arm["ip"],"burst",stamp);self.last_arm=arm["id"];self.next_burst=elapsed+20
        for ip in sorted(self.pending):
            if len(self.running)>=3:break
            if ip in self.running:continue
            self.pending.remove(ip)
            self.submit(ip,"regular",stamp)


def monitor(once=False):
    if once:
        stamp=int(time.time())
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            result=list(pool.map(poll_device,IPS))
        with closing(connect()) as c,c:
            for row in result:store_device(c,row,stamp)
            meta(c,"poll_last",stamp);meta(c,"pywiim_version",ota_pywiim.installed_version() or "not installed")
            prune(c,stamp)
        return
    with closing(connect()) as c, concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        scheduler=PollScheduler(c,pool)
        while True:
            scheduler.tick(int(time.time()),time.monotonic())
            time.sleep(0.5)

def dns_names(data):
    if len(data)<12:return []
    _,flags,qd,_,_,_=struct.unpack_from("!6H",data)
    if flags&0x8000 or not 1<=qd<=16:return []
    pos=12;names=[]
    for _ in range(qd):
        labels=[]
        while pos<len(data):
            size=data[pos];pos+=1
            if size==0:break
            if size>63 or pos+size>len(data) or len(labels)>=32:return names
            labels.append(data[pos:pos+size]);pos+=size
        else:return names
        if pos+4>len(data):return names
        pos+=4
        host=hostname(b".".join(labels))
        if host:names.append(host)
    return names

def tls_names(data):
    if len(data)<44 or data[0]!=22 or data[1]!=3 or data[5]!=1:return []
    record_len=int.from_bytes(data[3:5],"big")
    end=9+int.from_bytes(data[6:9],"big")
    if end>5+record_len or end>len(data) or record_len>18432 or end<44:return []
    pos=43;pos+=1+data[pos]
    if pos+2>end:return []
    pos+=2+int.from_bytes(data[pos:pos+2],"big")
    if pos>=end:return []
    pos+=1+data[pos]
    if pos+2>end:return []
    ext_end=pos+2+int.from_bytes(data[pos:pos+2],"big");pos+=2
    if ext_end!=end:return []
    names=[]
    while pos+4<=ext_end:
        kind,length=struct.unpack_from("!HH",data,pos);pos+=4;stop=pos+length
        if stop>ext_end:return []
        if kind==0 and length>=2:
            if pos+2+int.from_bytes(data[pos:pos+2],"big")!=stop:return []
            cursor=pos+2
            while cursor+3<=stop:
                typ=data[cursor];n=int.from_bytes(data[cursor+1:cursor+3],"big");cursor+=3
                if cursor+n>stop:return []
                if typ==0:
                    host=hostname(data[cursor:cursor+n])
                    if host:names.append(host)
                cursor+=n
        pos=stop
    return names

def frame_info(frame):
    if len(frame)<14:return None
    typ=int.from_bytes(frame[12:14],"big");pos=14
    for _ in range(2):
        if typ not in (0x8100,0x88a8):break
        if len(frame)<pos+4:return None
        typ=int.from_bytes(frame[pos+2:pos+4],"big");pos+=4
    if typ!=0x0800 or len(frame)<pos+20:return None
    v=frame[pos];ihl=(v&15)*4
    if v>>4!=4 or ihl<20 or len(frame)<pos+ihl:return None
    total=int.from_bytes(frame[pos+2:pos+4],"big")
    if total<ihl or int.from_bytes(frame[pos+6:pos+8],"big")&0x3fff:return None
    src=str(ipaddress.IPv4Address(frame[pos+12:pos+16]))
    dst=str(ipaddress.IPv4Address(frame[pos+16:pos+20]))
    # Observe external flows and device DNS to local resolver; don't report other LAN traffic.
    if src in IPS: ip,other,direction=src,dst,"out"
    elif dst in IPS: ip,other,direction=dst,src,"in"
    else:return None
    proto=frame[pos+9];data=frame[pos+ihl:pos+total]
    if proto not in (6,17) or len(data)<8:return None
    sport,dport=struct.unpack_from("!HH",data)
    if not ({sport,dport}&PORTS):return None
    if 53 not in (sport,dport) and ipaddress.IPv4Address(other).is_private:return None
    names=[];candidate=None;prefix=None
    if direction=="out":
        if proto==17 and dport==53:
            names=[(h,"dns") for h in dns_names(data[8:])]
        elif proto==6 and len(data)>=20:
            offset=(data[12]>>4)*4
            if 20<=offset<=len(data):
                payload=data[offset:]
                if payload and dport in (80,8020,443,4443):prefix=(int.from_bytes(data[4:8],"big"),payload,dport)
                if dport in (443,4443): names=[(h,"tls-sni") for h in tls_names(payload)]
                elif dport in (80,8020) and payload.startswith((b"GET ",b"HEAD ",b"POST ")) and b"\r\n\r\n" in payload[:16384]:
                    # Only exact firmware-like unauthenticated GET URLs are retained;
                    # never persist full headers, cookies, query strings or credentials.
                    head=payload[:8192].split(b"\r\n\r\n",1)[0].split(b"\r\n")
                    for line in head[1:]:
                        if line.lower().startswith(b"host:"):
                            h=hostname(line[5:].strip().split(b":",1)[0])
                            if h:names.append((h,"http-host"))
                            break
                    if names:candidate=ota_capture.http_url(payload,dport)
    flow=None; flags=0
    if proto==6 and len(data)>=20 and 53 not in (sport,dport):
        local,remote=(sport,dport) if direction=="out" else (dport,sport)
        flow=(ip,other,local,remote)
        flags=data[13]
    return ip,direction,total,names,flow,flags,candidate,prefix

class Prefixes:
    """Bounded, in-order TCP header assembly, no full stream or arbitrary payload storage."""
    LIMIT=18437
    MAX=256
    TTL=20
    def __init__(self):self.pending=OrderedDict()
    def feed(self,flow,prefix,elapsed):
        while self.pending and next(iter(self.pending.values()))[2]<elapsed-self.TTL:
            self.pending.popitem(last=False)
        if not prefix:return None
        seq,payload,port=prefix
        prior=self.pending.pop(flow,None)
        tls=port in (443,4443)
        begins=payload.startswith(b"\x16\x03") if tls else payload.startswith((b"GET ",b"HEAD ",b"POST "))
        if prior:
            data,next_seq,_=prior
            if seq==next_seq:
                data+=payload;next_seq=(seq+len(payload))&0xffffffff
            elif (seq-next_seq)&0xffffffff>=0x80000000:
                overlap=(next_seq-seq)&0xffffffff
                if overlap<len(payload):
                    data+=payload[overlap:];next_seq=(seq+len(payload))&0xffffffff
            elif begins:data=payload;next_seq=(seq+len(payload))&0xffffffff
            else:return None
        elif begins:data=payload;next_seq=(seq+len(payload))&0xffffffff
        else:return None
        if len(data)>self.LIMIT:return None
        if tls:
            if len(data)>=5 and 5+int.from_bytes(data[3:5],"big")<=len(data):
                return [(h,"tls-sni") for h in tls_names(data)],None
        elif b"\r\n\r\n" in data:
            names=[]
            for line in data.split(b"\r\n\r\n",1)[0].split(b"\r\n")[1:]:
                if line.lower().startswith(b"host:"):
                    h=hostname(line[5:].strip().split(b":",1)[0])
                    if h:names.append((h,"http-host"))
                    break
            return names,ota_capture.http_url(data,port)
        self.pending[flow]=(data,next_seq,elapsed)
        while len(self.pending)>self.MAX:self.pending.popitem(last=False)
        return None


def packets(stream,on_header=None,with_record=False):
    header=stream.read(24)
    if len(header)!=24:raise ValueError("missing classic PCAP global header")
    orders={b"\xd4\xc3\xb2\xa1":"<",b"\xa1\xb2\xc3\xd4":">",b"\x4d\x3c\xb2\xa1":"<",b"\xa1\xb2\x3c\x4d":">"}
    order=orders.get(header[:4])
    if not order:raise ValueError("classic PCAP required (not pcapng)")
    major,minor,_,_,snap,link=struct.unpack(order+"HHIIII",header[4:])
    if (major,minor)!=(2,4) or link!=1 or not 0<snap<=MAX_FRAME:
        raise ValueError("Ethernet PCAP with snaplen <=262144 required")
    if on_header:on_header(snap) if with_record else on_header()
    while True:
        h=stream.read(16)
        if not h:return
        if len(h)!=16:raise ValueError("truncated packet header")
        ts,subsec,size,wire=struct.unpack(order+"IIII",h)
        if size>snap or size>wire:raise ValueError("invalid packet length")
        data=stream.read(size)
        if len(data)!=size:raise ValueError("truncated packet")
        if with_record:
            usec=subsec//1000 if header[:4] in (b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d") else subsec
            yield ts,min(usec,999999),data,wire
        else:yield ts,data

def observe(stream,live=False,session=None):
    hosts=Counter();traffic=Counter();server_traffic=Counter();flows=OrderedDict()
    latest=None;n=0;last_flush=time.monotonic()
    leads={};events=[];prefixes=Prefixes();burst=ota_capture.Burst(DB) if live else None
    auto=ota_auto.AutoCapture(DB) if live else None
    next_signal={}
    def sync_burst(c,now):
        if burst:
            try:burst.sync(c,now)
            except OSError:
                if burst.row:c.execute("UPDATE ota_bursts SET state='error' WHERE id=? AND state='armed'",(burst.row["id"],))
                burst.close();burst.row=None;burst.dirty=False;burst.last_sync=time.monotonic();meta(c,"burst_active","")
    def sync_auto(c,now,finished=False):
        if auto:
            try: auto.sync(c,now,time.monotonic(),finished)
            except OSError as exc:
                auto.fail(type(exc).__name__)
                auto.sync(c,now,time.monotonic(),finished)
    stop=threading.Event();lock=threading.Lock();thread=None
    session=session or uuid.uuid4().hex
    def flush(heartbeat=False,finished=False):
        nonlocal last_flush
        if not traffic and not heartbeat and not finished:return
        now=int(time.time())
        with connect() as c:
            c.executemany("INSERT INTO hosts VALUES(?,?,?,?,?) ON CONFLICT(hour,ip,host,method) DO UPDATE SET count=count+excluded.count",
                          [(*k,v) for k,v in hosts.items()])
            c.executemany("INSERT INTO traffic VALUES(?,?,?,?,?) ON CONFLICT(hour,ip,direction) DO UPDATE SET packets=packets+excluded.packets,bytes=bytes+excluded.bytes",
                          [(*k,v[0],v[1]) for k,v in traffic.items()])
            c.executemany("INSERT INTO server_traffic VALUES(?,?,?,?,?,?) ON CONFLICT(hour,ip,host,direction) DO UPDATE SET packets=packets+excluded.packets,bytes=bytes+excluded.bytes",
                          [(*k,v[0],v[1]) for k,v in server_traffic.items()])
            for (ip,url),stamp in leads.items():ota_capture.remember(c,ip,url,"http-get",stamp)
            c.executemany("INSERT INTO ota_events(time,ip,host,event,bytes) VALUES(?,?,?,?,?)",events)
            sync_burst(c,now)
            sync_auto(c,now,finished)
            if traffic:
                prev=c.execute("SELECT value FROM meta WHERE key='capture_last'").fetchone()
                meta(c,"capture_last",max(latest,int(prev[0]) if prev else 0))
                meta(c,"ingest_last",now)
                prune(c,now)
            if live:
                owner=c.execute("SELECT value FROM meta WHERE key='observer_session'").fetchone()
                if owner and owner[0]==session:
                    if traffic:meta(c,"observer_packet_last",now)
                    if heartbeat or finished:meta(c,"observer_heartbeat",now)
                    if finished:meta(c,"observer_state","stopped");meta(c,"burst_active","")
        hosts.clear();traffic.clear();server_traffic.clear();leads.clear();events.clear();last_flush=time.monotonic()

    def heartbeat_loop():
        while not stop.wait(HEARTBEAT_SECONDS):
            with lock:flush(heartbeat=True)

    def start(snap):
        nonlocal thread
        if not live:return
        with connect() as c:
            now=int(time.time())
            meta(c,"observer_session",session);meta(c,"observer_started",now)
            meta(c,"observer_heartbeat",now);meta(c,"observer_packet_last",0)
            meta(c,"observer_state","running");meta(c,"observer_snaplen",snap)
            sync_burst(c,now)
            sync_auto(c,now)
        thread=threading.Thread(target=heartbeat_loop,daemon=True)
        thread.start()

    def add(counter,key,total):
        packets_count,byte_count=counter.get(key,(0,0))
        counter[key]=(packets_count+1,byte_count+total)

    try:
        for ts,usec,frame,wire in packets(stream,start,with_record=True):
            info=frame_info(frame)
            now=time.time()
            if not info or ts>now+300 or ts<now-RETENTION:continue
            ip,direction,total,names,flow,flags,candidate,prefix=info;hour=ts//3600*3600
            elapsed=time.monotonic()
            with lock:
                latest=max(latest or ts,ts);n+=1
                add(traffic,(hour,ip,direction),total)
                if flow:
                    if flags&2 and not flags&16:prefixes.pending.pop(flow,None)
                    if prefix:
                        complete=prefixes.feed(flow,prefix,elapsed)
                        if complete:names,candidate=complete
                    if flags&5:prefixes.pending.pop(flow,None)
                for host,method in names:hosts[hour,ip,host,method]+=1
                if candidate and len(leads)<500:leads[ip,candidate]=ts
                if (burst and elapsed-burst.last_sync>=3) or (auto and elapsed-auto.last_sync>=3):
                    with connect() as c:
                        sync_burst(c,int(now))
                        sync_auto(c,int(now))
                # Attribute only connections with observed HTTP Host / TLS SNI.
                # No DNS-to-IP guess; raw payload only in opt-in capture modes.
                while flows and next(iter(flows.values()))[1]<elapsed-FLOW_TTL:
                    flows.popitem(last=False)
                if flow:
                    if flags&2 and not flags&16:flows.pop(flow,None)
                    explicit=next((h for h,method in names if method in ("http-host","tls-sni")),None)
                    if auto:
                        try:
                            auto.record(flow,direction,total,explicit,candidate,flags,ts,usec,frame,wire,elapsed)
                        except OSError as exc:
                            auto.fail(type(exc).__name__)
                    previous=flows.get(flow)
                    if explicit and (not previous or previous[0]!=explicit):
                        flows[flow]=(explicit,elapsed,0)
                        if ota_capture.capture_host(explicit):
                            events.append((ts,ip,explicit,"OTA/CDN connection observed",0))
                        # Persist a fresh explicit OTA host immediately, rather
                        # than waiting for the normal 15s metadata batch.
                        if (live and direction=="out" and ota_auto.vendor_host(explicit)
                            and -5<=now-ts<=ota_reactive.MAX_SIGNAL_AGE and elapsed>=next_signal.get(ip,0)):
                            with closing(connect()) as c,c:
                                ident=ota_reactive.signal(c,ip,explicit,ts,int(now))
                            next_signal[ip]=elapsed+(ota_reactive.COOLDOWN if ident else 5)
                    match=flows.get(flow)
                    if match:
                        add(server_traffic,(hour,ip,match[0],direction),total)
                        incoming=match[2]+(total if direction=="in" else 0)
                        if match[2]<TRANSFER_THRESHOLD<=incoming and ota_capture.capture_host(match[0]):
                            events.append((ts,ip,match[0],"10 MiB flow threshold reached",incoming))
                        flows[flow]=(match[0],elapsed,incoming);flows.move_to_end(flow)
                        if burst:
                            try:burst.record(ts,usec,frame,wire,ip,match[0],now)
                            except OSError:
                                with connect() as c:
                                    if burst.row:c.execute("UPDATE ota_bursts SET state='error' WHERE id=? AND state='armed'",(burst.row["id"],))
                                    meta(c,"burst_active","")
                                burst.close();burst.row=None;burst.dirty=False
                    if flags&5:flows.pop(flow,None)
                    while len(flows)>MAX_FLOWS:flows.popitem(last=False)
                if n==1 or n%1000==0 or elapsed-last_flush>=15:flush()
    finally:
        stop.set()
        if thread:thread.join()
        with lock:flush(finished=bool(thread))
        if burst:burst.close()
    return n

def capture_health(meta_values,now=None):
    now=int(time.time()) if now is None else now
    def number(key):
        try:return int(meta_values.get(key,0))
        except (TypeError,ValueError):return 0
    beat=number("observer_heartbeat");packet=number("observer_packet_last")
    state=meta_values.get("observer_state")
    if not beat: status="not_started"
    elif state!="running":status="stopped"
    elif now-beat>HEARTBEAT_TIMEOUT or beat>now+10:status="stale"
    elif not packet or now-packet>300:status="quiet"
    else:status="live"
    poll=number("poll_last")
    return {"status":status,"heartbeat_age":max(0,now-beat) if beat else None,
            "packet_age":max(0,now-packet) if packet else None,
            "poll_stale":not poll or now-poll>2*INTERVAL+60}

def capture_check(session=None):
    if not DB.exists():return False
    try:
        with connect(False) as c:
            values=dict(c.execute("SELECT key,value FROM meta"))
    except sqlite3.Error:
        return False
    return (not session or values.get("observer_session")==session) and capture_health(values)["status"] in ("quiet","live")

def source_leads(c):
    from ota_sources import ARCHIVES
    known={urlsplit(x["url"]).hostname for x in ARCHIVES}
    return [dict(r,known=r["host"] in known) for r in c.execute(
        "SELECT host,group_concat(DISTINCT ip) AS devices,group_concat(DISTINCT method) AS methods,"
        "sum(count) AS count,min(hour) AS first_hour,max(hour) AS last_hour FROM hosts "
        "GROUP BY host ORDER BY last_hour DESC,host LIMIT 500")
        if classification(r["host"])=="OTA candidate" and "*" not in r["host"]
        and any(r["host"]==s or r["host"].endswith("."+s) for s in VENDOR)]

def report():
    result={"scope":list(IPS),"poll_interval":INTERVAL,"meta":{},"devices":[],"changes":[],"hosts":[],"traffic":[],"probes":[],"server_traffic":[],"transfer_candidates":[],"discovered_sources":[],"capture_health":capture_health({}),"capture_windows":[],"url_candidates":[],"timeline":[],"cdn_transfers":[]}
    if not DB.exists():return result
    with connect(False) as c:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='probes'").fetchone():return result
        result["meta"]=dict(c.execute("SELECT key,value FROM meta"))
        for r in c.execute("SELECT * FROM devices ORDER BY ip"):
            item=dict(r);item["data"]=json.loads(item["data"]);result["devices"].append(item)
        result["changes"]=[dict(r) for r in c.execute("SELECT * FROM changes ORDER BY id DESC LIMIT 200")]
        result["hosts"]=[dict(r,classification=classification(r["host"])) for r in c.execute("SELECT ip,host,method,sum(count) AS count,min(hour) AS first_hour,max(hour) AS last_hour FROM hosts GROUP BY ip,host,method ORDER BY last_hour DESC LIMIT 500")]
        result["traffic"]=[dict(r) for r in c.execute("SELECT * FROM traffic WHERE hour>=? ORDER BY hour DESC LIMIT 784",(int(time.time())-48*3600,))]
        result["capture_health"]=capture_health(result["meta"])
        result["discovered_sources"]=source_leads(c)
        # Web may start before the upgraded monitor has added the new table.
        if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='server_traffic'").fetchone():
            since=int(time.time())-48*3600
            result["server_traffic"]=[dict(r) for r in c.execute("SELECT * FROM server_traffic WHERE hour>=? ORDER BY hour DESC,bytes DESC LIMIT 2000",(since,))]
            result["transfer_candidates"]=[dict(r) for r in c.execute(
                "SELECT hour,ip,host,packets,bytes FROM server_traffic WHERE hour>=? AND direction='in' AND bytes>=? ORDER BY hour DESC,bytes DESC LIMIT 500",
                (since,TRANSFER_THRESHOLD)) if classification(r["host"])=="OTA candidate"]
        result.update(ota_capture.report(c,DB))
        result["automatic_capture"]=ota_auto.report(c,DB)
        result["reactive_polling"]=ota_reactive.report(c,int(time.time()))
        result["cdn_transfers"]=[r for r in result["server_traffic"] if r["direction"]=="in" and r["bytes"]>=TRANSFER_THRESHOLD
                                 and ota_capture.capture_host(r["host"]) and classification(r["host"])!="OTA candidate"]
        for r in result["changes"]:
            if r["old"] is not None and r["field"] in ("firmware","wmrm_version","wmrm_sub_ver","ota_status_code","NewVer","VersionUpdate","ota_firmware"):
                result["timeline"].append(dict(time=r["time"],ip=r["ip"],event=r["field"],detail=f'{r["old"]} → {r["new"]}'))
        for r in result["transfer_candidates"]+result["cdn_transfers"]:
            result["timeline"].append(dict(time=r["hour"],ip=r["ip"],event="Hourly transfer candidate",detail=f'{r["host"]} · {r["bytes"]/1048576:.1f} MiB'))
        result["timeline"]=sorted(result["timeline"],key=lambda r:r["time"],reverse=True)[:500]
        for window in result["capture_windows"]:
            window["observer_ready"]=window["observer_ready"] and result["capture_health"]["status"] in ("quiet","live")
        result["probes"]=[dict(json.loads(r["data"]),time=r["time"]) for r in c.execute("SELECT * FROM probes ORDER BY time DESC,id")]
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("monitor","observe","report","probe-sources","capture-check","reactive-enable","reactive-disable"));p.add_argument("--once",action="store_true")
    p.add_argument("--live",action="store_true",help="mark stdin as a live router stream")
    p.add_argument("--session",help="host watchdog session identifier")
    args=p.parse_args()
    if args.action=="monitor":monitor(args.once)
    elif args.action=="observe":print(f"Observed packets: {observe(sys.stdin.buffer,args.live,args.session)}",flush=True)
    elif args.action=="capture-check":sys.exit(0 if capture_check(args.session) else 1)
    elif args.action=="report":print(json.dumps(report(),indent=2))
    elif args.action in ("reactive-enable","reactive-disable"):
        with closing(connect()) as c,c:
            ota_reactive.toggle(c,args.action=="reactive-enable")
        print("Reactive polling "+("enabled" if args.action=="reactive-enable" else "disabled"))
    else:
        from ota_sources import probe_all
        probe_all()
if __name__=="__main__":main()
