"""Opt-in bounded OTA PCAP, sanitized URL leads, and explicit public-file import.

No TLS decryption, credentials, device commands, automatic URL fetching or redirects.
The web service exposes only metadata; raw capture stays in the local database directory.
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

MAX_CAPTURE = 256 * 1024**2
MAX_PACKETS = 1000000
TOTAL_CAPTURE = 1024**3
MAX_DOWNLOAD = 768 * 1024**2
MAX_LOG = 16 * 1024**2
MAX_LEADS = 2000
WINDOW = 30 * 60
IPS = tuple("192.168.1." + str(i) for i in range(130, 138))
SCHEMA = """
CREATE TABLE IF NOT EXISTS ota_bursts(id TEXT PRIMARY KEY, ip TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0,
  truncated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS ota_events(id INTEGER PRIMARY KEY, time INTEGER NOT NULL,
  ip TEXT NOT NULL, host TEXT NOT NULL, event TEXT NOT NULL, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ota_urls(id TEXT PRIMARY KEY, ip TEXT NOT NULL,
  url TEXT NOT NULL, evidence TEXT NOT NULL, first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 1);
"""
PCAP_HEADER = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
ID_RE = re.compile(r"[a-f0-9]{32}")
HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
URL_RE = re.compile(rb'https?://[^\s<>"\'\\]+', re.I)
PATH_RE = re.compile(r"/[A-Za-z0-9._~+/-]{1,700}")
EXT_RE = re.compile(r"\.(?:zip|img|bin|fw|ota|uimage|ubi|ubifs|tgz|tar|gz|xz|swu|rar)$|(?:_new)?_uImage_[0-9]{8}$", re.I)
SECRET_RE = re.compile(r"(?:^|[/._-])(?:token|secret|password|credential|signature|authorization|apikey|session|bearer)(?:[/._=-]|$)", re.I)


def capture_host(host):
    """Known OTA and plausible binary CDN flows, NOT generic AWS/telemetry."""
    if not host or "*" in host or not HOST_RE.fullmatch(host):
        return False
    vendor = any(host.endswith("." + suffix) for suffix in
                 ("linkplay.com", "linkplay.co", "wiimhome.com", "rakoit.com", "uyesee.com"))
    storage=bool(re.fullmatch(r"(?:[a-z0-9.-]+\.)?s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?",host))
    return (vendor and ("ota" in host or host.startswith(
        ("rlsd.","s000.","s001.","s011.","fw.","firmware.","download.","cdn.")))) or (
        host.endswith((".cloudfront.net", ".cloudfront.cn")) or storage
    )



def safe_url(raw):
    """Recognize exact, credential-free candidate file URLs, never strip signatures."""
    try:
        if isinstance(raw, bytes): raw = raw.decode("ascii")
        if not isinstance(raw, str) or len(raw)>1024 or any(ord(ch)<33 or ord(ch)>126 for ch in raw):
            return None
        p = urlsplit(raw)
        host = p.hostname
        if p.scheme not in ("http", "https") or not capture_host(host):
            return None
        if p.username or p.password or p.query or p.fragment or "?" in raw or "#" in raw:
            return None
        if p.port not in ((None,443) if p.scheme=="https" else (None,80,8020)):
            return None
        if p.netloc.lower() not in (host, f"{host}:{p.port}"):
            return None
        if not PATH_RE.fullmatch(p.path) or not EXT_RE.search(p.path) or SECRET_RE.search(p.path):
            return None
        if any(s in ("", ".", "..") or len(s)>160 for s in p.path[1:].split("/")):
            return None
        # Reject long opaque credential-like path segments. Historical package
        # directory IDs (around 22 characters) are allowed but never guessed.
        if any(re.fullmatch(r"[A-Za-z0-9_-]{48,}",s) for s in p.path.split("/")):
            return None
        return raw
    except (ValueError, UnicodeError, TypeError):
        return None


def log_urls(raw):
    return sorted({url for m in URL_RE.finditer(raw)
                   if (url := safe_url(m.group().rstrip(b"),;]")))})


def device_urls(value):
    """Only explicit URL fields from the already read-only OTA info response."""
    found=set()
    todo=[(value,0)]
    visited=0
    while todo and visited<256:
        item,depth=todo.pop();visited+=1
        if depth>5:continue
        if isinstance(item,dict):
            for key,child in list(item.items())[:64]:
                if isinstance(child,str) and key.lower().replace("_","").replace("-","") in (
                        "url","downloadurl","firmwareurl","fwurl","imgurl","imageurl","packageurl"):
                    url=safe_url(child)
                    if url:found.add(url)
                elif isinstance(child,(dict,list)):todo.append((child,depth+1))
        elif isinstance(item,list):todo.extend((child,depth+1) for child in item[:32])
    return sorted(found)[:32]


def http_url(payload, remote_port):
    """Complete plaintext HTTP GET only, no headers or body retained."""
    if not payload.startswith(b"GET ") or b"\r\n\r\n" not in payload[:16384]: return None
    lines = payload.split(b"\r\n\r\n",1)[0].split(b"\r\n")
    try:
        method,path,version = lines[0].decode("ascii").split(" ")
        if method!="GET" or version not in ("HTTP/1.0", "HTTP/1.1") or not path.startswith("/"):
            return None
        hosts = [l[5:].strip().decode("ascii") for l in lines[1:] if l.lower().startswith(b"host:")]
        if len(hosts)!=1 or any(l.lower().startswith((b"authorization:",b"proxy-authorization:",b"cookie:")) for l in lines[1:]):
            return None
        p = urlsplit("http://" + hosts[0])
        if p.port not in (None, remote_port) or p.path or p.query or p.fragment:
            return None
        authority = hosts[0] if p.port or remote_port==80 else hosts[0]+":"+str(remote_port)
        return safe_url("http://"+authority+path)
    except (ValueError, UnicodeError):
        return None


def remember(c, ip, url, evidence, stamp):
    if ip not in IPS or evidence not in ("http-get", "owner-log", "device-ota-info") or not url or safe_url(url)!=url:
        return
    ident=hashlib.sha256((ip+"\0"+url+"\0"+evidence).encode()).hexdigest()[:32]
    c.execute("""INSERT INTO ota_urls VALUES(?,?,?,?,?,?,1)
        ON CONFLICT(id) DO UPDATE SET last_seen=max(last_seen,excluded.last_seen),
        first_seen=min(first_seen,excluded.first_seen),count=count+1""",
        (ident,ip,url,evidence,stamp,stamp))
    c.execute("DELETE FROM ota_urls WHERE id IN (SELECT id FROM ota_urls ORDER BY last_seen DESC,id LIMIT -1 OFFSET ?)",(MAX_LEADS,))


def directory(db):
    return db.parent / "ota-captures"


def pcap_path(db, ident):
    if not ID_RE.fullmatch(ident): raise ValueError("Invalid capture ID")
    return directory(db) / (ident+".pcap")


def arm(c, db, ip, minutes=30, now=None):
    if ip not in IPS or not 1<=minutes<=30: raise ValueError("Choose one configured IP and 1–30 minutes")
    now=int(time.time()) if now is None else now
    root=directory(db)
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink() or not root.is_dir():raise ValueError("Unsafe capture directory")
    os.chmod(root,0o700)
    # Serialize arm/cancel across CLI invocations.
    c.execute("BEGIN IMMEDIATE")
    c.execute("UPDATE ota_bursts SET state='expired' WHERE state='armed' AND expires<=?",(now,))
    if c.execute("SELECT 1 FROM ota_bursts WHERE state='armed'").fetchone():
        raise ValueError("A capture is already armed; stop it first")
    used=sum(p.stat().st_size for p in root.glob("*.pcap") if p.is_file() and not p.is_symlink())
    if used+MAX_CAPTURE>TOTAL_CAPTURE:
        raise ValueError("Capture quota reserved; export/remove a finished capture first")
    ident=uuid.uuid4().hex
    c.execute("INSERT INTO ota_bursts(id,ip,created,expires,state) VALUES(?,?,?,?,?)",
              (ident,ip,now,now+minutes*60,"armed"))
    return ident


def stop(c):
    c.execute("UPDATE ota_bursts SET state='stopped' WHERE state='armed'")


def purge(c, db, ident):
    if not ID_RE.fullmatch(ident): raise ValueError("Invalid capture ID")
    row=c.execute("SELECT state FROM ota_bursts WHERE id=?",(ident,)).fetchone()
    active=c.execute("SELECT value FROM meta WHERE key='burst_active'").fetchone()
    if not row or row[0]=="armed" or (active and active[0]==ident):raise ValueError("Only a finished capture acknowledged by observer may be removed")
    pcap_path(db,ident).unlink(missing_ok=True)
    c.execute("UPDATE ota_bursts SET state='purged' WHERE id=?",(ident,))


def inspect_pcap(path):
    """Recover exact counts after restart; do not append to a corrupt tail."""
    size=path.stat().st_size
    if not size:return 0,0,0
    count=truncated=0
    with path.open("rb") as f:
        if f.read(24)!=PCAP_HEADER:raise OSError("Unexpected PCAP header")
        while f.tell()<size:
            h=f.read(16)
            if len(h)!=16:raise OSError("Truncated PCAP record")
            _,_,n,wire=struct.unpack("<IIII",h)
            if n>262144 or n>wire or f.tell()+n>size:raise OSError("Invalid PCAP record")
            f.seek(n,os.SEEK_CUR);count+=1;truncated+=int(n<wire)
            if count>MAX_PACKETS:raise OSError("Capture packet bound exceeded")
    return size,count,truncated


class Burst:
    """Single live observer; files are append-only until a hard byte limit.

    A restart resumes the same explicitly armed window. Original capture length,
    IP packet bytes and timestamp are preserved; no raw captures on offline import.
    """
    def __init__(self,db):
        self.db=db;self.row=None;self.handle=None;self.dirty=False
        self.bytes=0;self.count=0;self.truncated=0;self.full=False
        self.last_sync=0

    def close(self):
        if self.handle:
            try:self.handle.close()
            finally:self.handle=None

    def sync(self,c,now):
        if self.row and self.dirty:
            if self.handle:self.handle.flush()
            c.execute("""UPDATE ota_bursts SET bytes=?,packets=?,truncated=?,
                state=CASE WHEN state='armed' AND ? THEN 'limit' ELSE state END WHERE id=?""",
                (self.bytes,self.count,self.truncated,int(self.full),self.row["id"]))
            self.dirty=False
        c.execute("UPDATE ota_bursts SET state='expired' WHERE state='armed' AND expires<=?",(now,))
        row=c.execute("SELECT * FROM ota_bursts WHERE state='armed' AND expires>? ORDER BY created DESC LIMIT 1",(now,)).fetchone()
        if (row and self.row and row["id"]==self.row["id"]):
            self.row=dict(row)
        else:
            self.close()
            self.row=dict(row) if row else None
            self.bytes=self.count=self.truncated=0;self.full=False
            if row:
                p=pcap_path(self.db,row["id"])
                if p.is_symlink():raise OSError("Unsafe capture file")
                if p.exists():self.bytes,self.count,self.truncated=inspect_pcap(p)
                self.dirty=True
                if self.bytes>=MAX_CAPTURE or self.count>=MAX_PACKETS:
                    self.full=True;self.dirty=True
        c.execute("INSERT INTO meta VALUES ('burst_active',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(self.row["id"] if self.row and not self.full else "",))
        self.last_sync=time.monotonic()

    def record(self,ts,usec,frame,wire,ip,host,now):
        if not self.row or self.full or ip!=self.row["ip"] or not capture_host(host):
            return
        if not self.row["created"]<=ts<self.row["expires"] or now>=self.row["expires"]:
            return
        record=struct.pack("<IIII",ts,usec,len(frame),wire)+frame
        extra=len(record)+(0 if self.bytes else len(PCAP_HEADER))
        if self.bytes+extra>MAX_CAPTURE or self.count>=MAX_PACKETS:
            self.full=True;self.dirty=True;return
        if not self.handle:
            path=pcap_path(self.db,self.row["id"])
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
            self.handle=os.fdopen(fd,"ab",buffering=0)
            if not self.bytes:
                if self.handle.write(PCAP_HEADER)!=len(PCAP_HEADER):raise OSError("Short PCAP write")
                self.bytes+=len(PCAP_HEADER)
        if self.handle.write(record)!=len(record):raise OSError("Short PCAP write")
        self.bytes+=len(record);self.count+=1;self.truncated+=int(len(frame)<wire)
        self.dirty=True


def report(c, db, now=None):
    result={"capture_windows":[],"url_candidates":[],"timeline":[]}
    if not c.execute("SELECT 1 FROM sqlite_master WHERE name='ota_bursts'").fetchone():return result
    now=int(time.time()) if now is None else now
    active=c.execute("SELECT value FROM meta WHERE key='burst_active'").fetchone()
    for row in c.execute("SELECT * FROM ota_bursts ORDER BY created DESC LIMIT 100"):
        item=dict(row)
        if item["state"]=="armed" and item["expires"]<=now:item["state"]="expired"
        path=pcap_path(db,item["id"])
        item["observer_ready"]=bool(active and active[0]==item["id"] and item["state"]=="armed")
        item["file_present"]=path.is_file() and not path.is_symlink()
        if item["file_present"]:
            try:item["bytes"]=path.stat().st_size
            except FileNotFoundError:item["file_present"]=False
        result["capture_windows"].append(item)
        result["timeline"].append(dict(time=item["created"],ip=item["ip"],event="Capture armed",detail=item["id"]))
    result["url_candidates"]=[dict(r) for r in c.execute("SELECT * FROM ota_urls ORDER BY last_seen DESC LIMIT 500")]
    for item in result["url_candidates"]:
        result["timeline"].append(dict(time=item["last_seen"],ip=item["ip"],event="File URL candidate",detail=item["evidence"]))
    if c.execute("SELECT 1 FROM sqlite_master WHERE name='ota_events'").fetchone():
        for r in c.execute("SELECT * FROM ota_events ORDER BY time DESC,id DESC LIMIT 500"):
            result["timeline"].append(dict(time=r["time"],ip=r["ip"],event=r["event"],
                detail=r["host"]+(f' · {r["bytes"]/1048576:.1f} MiB inbound IP bytes' if r["bytes"] else "")))
    return result


class PublicConnection(http.client.HTTPConnection):
    """Connect to a previously resolved public IP; no DNS rebinding or proxies."""
    def connect(self):
        self.sock=socket.create_connection((self.public_ip,self.port),timeout=self.timeout)


class PublicTLSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock=socket.create_connection((self.public_ip,self.port),timeout=self.timeout)
        try:self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:sock.close();raise


def public_connection(p):
    host=p.hostname;port=p.port or (443 if p.scheme=="https" else 80)
    answers=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    addresses=sorted({a[4][0] for a in answers})
    if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
        raise ValueError("Nonpublic DNS address; no connection made")
    cls=PublicTLSConnection if p.scheme=="https" else PublicConnection
    conn=cls(host,port,timeout=20,**({"context":ssl.create_default_context()} if p.scheme=="https" else {}))
    conn.public_ip=addresses[0]
    return conn


def firmware_magic(data):
    return data.startswith((b"PK\x03\x04",b"LPF2",b"\x27\x05\x19\x56",b"UBI#",b"hsqs",b"\x1f\x8b\x08",
                            b"\xfd7zXZ\x00",b"\x28\xb5\x2f\xfd",b"070701",b"070702",b"Rar!\x1a\x07",b"\x56\x19\xb5\x27")) or data[257:262]==b"ustar"


def download(row, dest, allow_http=False):
    """Explicit, one URL per invocation, no retry/redirect/authentication."""
    url=safe_url(row["url"])
    if not url or not ID_RE.fullmatch(row["id"]):raise ValueError("Not a safe file URL or ID")
    p=urlsplit(url)
    if p.scheme=="http" and not allow_http:
        raise ValueError("Plain HTTP is unauthenticated; explicit --allow-http required")
    name=p.path.rsplit("/",1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,160}",name):raise ValueError("Unsafe file name")
    dest.mkdir(parents=True,exist_ok=True)
    if dest.is_symlink():raise ValueError("Unsafe import directory")
    target=dest/("ota-"+row["id"]+"-"+name)
    receipt=target.with_name(target.name+".json")
    if target.exists() or target.is_symlink() or receipt.exists() or receipt.is_symlink():
        raise FileExistsError("Already imported or receipt exists; will not overwrite")
    digest=hashlib.sha256();count=0;deadline=time.monotonic()+1200
    conn=public_connection(p)
    fd,tmp=tempfile.mkstemp(prefix=".ota-download-",suffix=".part",dir=dest)
    try:
        with os.fdopen(fd,"wb") as out:
            conn.request("GET",p.path,headers={"User-Agent":"OpenLinkplay-Lab/0.3.8","Accept-Encoding":"identity","Connection":"close"})
            response=conn.getresponse()
            if response.status!=200:raise ValueError(f"HTTP {response.status}; no redirect/retry")
            ct=response.getheader("Content-Type","").lower()
            if any(x in ct for x in ("html","xml","json","text/","audio/","video/","image/")):
                raise ValueError("Not a firmware binary")
            length=response.getheader("Content-Length")
            if length and (not length.isdecimal() or not 0<int(length)<=MAX_DOWNLOAD):
                raise ValueError("Invalid or oversized response")
            while True:
                block=response.read(65536)
                if not block:break
                if not count and not firmware_magic(block):raise ValueError("Unrecognized package signature; not imported")
                count+=len(block)
                if count>MAX_DOWNLOAD or time.monotonic()>deadline:raise ValueError("Download bound exceeded")
                out.write(block);digest.update(block)
            if not count or (length and count!=int(length)):raise ValueError("Incomplete download")
            out.flush();os.fsync(out.fileno());os.fchmod(out.fileno(),0o644)
        meta={"id":row["id"],"url":url,"source":"observed OTA file URL","evidence":row["evidence"],
              "kind":"package","size":count,"sha256":digest.hexdigest(),"verified_against_catalog":False,
              "device_ip":row.get("ip"),"observed_at":row.get("last_seen")}
        # Publish receipt before atomic package link so worker never sees partial content.
        with receipt.open("x") as f:json.dump(meta,f,indent=2)
        try:os.link(tmp,target)
        except BaseException:receipt.unlink(missing_ok=True);raise
        return dict(meta,status="downloaded",file=target.name)
    finally:
        conn.close();Path(tmp).unlink(missing_ok=True)


def main():
    import ota_monitor as m
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("arm");a.add_argument("ip",choices=IPS);a.add_argument("--minutes",type=int,default=30)
    sub.add_parser("stop")
    a=sub.add_parser("purge");a.add_argument("id")
    a=sub.add_parser("scan-log");a.add_argument("ip",choices=IPS)
    a=sub.add_parser("download");a.add_argument("id");a.add_argument("--allow-http",action="store_true")
    sub.add_parser("status")
    args=p.parse_args()
    try:
        if args.action=="download":
            if not ID_RE.fullmatch(args.id):raise ValueError("Invalid candidate ID")
            with m.connect(False) as c:
                row=c.execute("SELECT * FROM ota_urls WHERE id=?",(args.id,)).fetchone()
            if not row:raise ValueError("Unknown candidate ID")
            result=download(dict(row),Path("/imports"),args.allow_http)
        elif args.action=="status":
            r=m.report();result={k:r[k] for k in ("capture_health","capture_windows","url_candidates")}
            result["snaplen"]=r["meta"].get("observer_snaplen")
        else:
            with m.connect() as c:
                if args.action=="arm":
                    if not m.capture_check():raise ValueError("Live observer not running")
                    result={"armed":arm(c,m.DB,args.ip,args.minutes),"ip":args.ip,"minutes":args.minutes}
                elif args.action=="stop":stop(c);result={"status":"stopped"}
                elif args.action=="purge":purge(c,m.DB,args.id);result={"status":"purged","id":args.id}
                else:
                    raw=sys.stdin.buffer.read(MAX_LOG+1)
                    if len(raw)>MAX_LOG:raise ValueError("Log exceeds 16 MiB")
                    urls=log_urls(raw)
                    for url in urls:remember(c,args.ip,url,"owner-log",int(time.time()))
                    result={"candidate_count":len(urls)}
        print(json.dumps(result,indent=2))
    except (ValueError,OSError,sqlite3.Error,http.client.HTTPException) as exc:
        # Never output server body, response headers, log lines or credentials.
        print(str(exc) if isinstance(exc,ValueError) else type(exc).__name__,file=sys.stderr)
        sys.exit(1)

if __name__=="__main__":main()
