#!/usr/bin/env python3
"""OpenLinkplay Lab: offline, bounded firmware metadata and ELF analysis."""
import argparse
import concurrent.futures
import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse, parse_qs, unquote
import zlib
from ota import SOURCES, target_name
from ota_monitor import report as ota_report
from ota_capture import safe_url as safe_ota_url, IPS as OTA_IPS
from ota_sources import ARCHIVES
from package_scan import Scan, format_of, MAX_INPUT

ARCHIVE = Path(os.environ.get("LAB_ARCHIVE", "/archive"))
DB = Path(os.environ.get("LAB_DB", "/db/lab.sqlite"))
WORK = Path(os.environ.get("LAB_TMP", "/work"))
WORKERS = max(1, min(8, int(os.environ.get("LAB_WORKERS", "4"))))
POLL = max(20, int(os.environ.get("LAB_POLL_SECONDS", "300")))
MAX_IMAGE = 128 * 1024**2
MAX_MEMBER = 32 * 1024**2
VERSION = 5
SCOPE = {"wifi_audio_image", "wifi_audio_image_v2", "wifi_audio_image_mcu", "wifi_audio_image_dsp"}
WMRM_NAMES = re.compile(r"^(libwmrm\.so(?:\..*)?|wmrmplayer|multiplayer|a01controller|rootApp|libmvmsg\.so(?:\..*)?|liblpml_alsa\.so(?:\..*)?|liblpresample\.so(?:\..*)?)$")
SYMBOLS = re.compile(r"wmrm_|WMRM|clock_(?:client|server)_loop|req_(?:play|ctrl)ts_adjust|DoSkew|GetRenderPTS|ExcessiveDriftCheck|EnPackage(?:PCM|MP3)|SwitchEncoder", re.I)
BANNER = re.compile(rb"(?:LINKPLAY\s+)?WMRM\s+v([0-9]+(?:\.[0-9]+)+)(?:\s+Compiled: %s %s)?", re.I)
DATE = re.compile(rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-3][0-9] 20[0-9]{2}\x00")
CLOCK = re.compile(rb"[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\x00")
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources(
 key TEXT PRIMARY KEY, size INTEGER NOT NULL, modified TEXT, etag TEXT, url TEXT,
 scope INTEGER NOT NULL, state TEXT NOT NULL, sha TEXT, mtime_ns INTEGER,
 family TEXT, release TEXT, products TEXT
);
CREATE INDEX IF NOT EXISTS sources_sha ON sources(sha);
CREATE TABLE IF NOT EXISTS images(
 sha TEXT PRIMARY KEY,size INTEGER NOT NULL, state TEXT NOT NULL,
 analyzer INTEGER NOT NULL DEFAULT 0, rootfs_offset INTEGER, rootfs_size INTEGER,
 rootfs_sha TEXT, headers TEXT, detail TEXT, updated TEXT, package_scan TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS artifacts(
 image_sha TEXT NOT NULL,path TEXT NOT NULL,sha TEXT NOT NULL,size INTEGER,
 arch TEXT, version TEXT, build TEXT, text_sha TEXT, rodata_sha TEXT,
 normalized_rodata_sha TEXT, sections TEXT, symbols TEXT, needed TEXT, functions TEXT DEFAULT '[]',
 PRIMARY KEY(image_sha,path)
);
CREATE INDEX IF NOT EXISTS artifacts_sha ON artifacts(sha);
CREATE INDEX IF NOT EXISTS artifacts_text ON artifacts(text_sha);
"""

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def connect(write=False):
    if not write:
        c = sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
    else:
        DB.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DB, timeout=30)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
    c.row_factory = sqlite3.Row
    return c

def migrate(c):
    c.executescript(SCHEMA)
    columns = {r[1] for r in c.execute("PRAGMA table_info(artifacts)")}
    if "functions" not in columns:
        c.execute("ALTER TABLE artifacts ADD COLUMN functions TEXT DEFAULT '[]'")
    if "package_scan" not in {r[1] for r in c.execute("PRAGMA table_info(images)")}:
        c.execute("ALTER TABLE images ADD COLUMN package_scan TEXT DEFAULT '{}'")
    c.commit()

def set_meta(c, key, value):
    c.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key,str(value)))

def safe_key(key):
    p = PurePosixPath(key)
    if not key or p.is_absolute() or ".." in p.parts or "\\" in key or "\x00" in key:
        raise ValueError("Invalid archive key")
    return p

def mirror_file(key):
    p = ARCHIVE / "mirror" / safe_key(key)
    if not p.resolve().is_relative_to((ARCHIVE / "mirror").resolve()):
        raise ValueError("Mirror path escapes archive")
    if p.is_symlink() or not p.is_file():
        return None
    return p

def load_products():
    catalog = ARCHIVE / "catalogs/merged-products.csv"
    result = {}
    if catalog.exists():
        with catalog.open(newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                parts = PurePosixPath(unquote(urlparse(row.get("manifest_url","")).path)).parts
                if len(parts) >= 3 and parts[-1] == "product.xml":
                    result.setdefault(parts[-2], set()).add(row.get("productid",""))
    return result

def image_family(key):
    name = PurePosixPath(key).name
    m = re.search(r"(?i)(?:_new)?_uimage(?:_|$)", name)
    return name[:m.start()] if m else None

def imported_files():
    """Only explicit local imports. No symlink traversal, no executing packages."""
    root = ARCHIVE / "imports"
    if not root.is_dir() or root.is_symlink(): return
    for p in sorted(root.iterdir()):
        if p.is_symlink() or not p.is_file() or p.name.startswith(".") or p.name.endswith(".part") or (p.name.endswith(".json") and not p.name.endswith(".meta.json")): continue
        if not re.fullmatch(r"[A-Za-z0-9_. +()-]{1,220}", p.name): continue
        if not p.name.endswith(".meta.json") and p.suffix.lower() not in (".img",".bin",".zip",".rar",".uimage",".fw",".ota",".squashfs",".tar",".gz",".xz",".tgz",".cpio",".swu",".ubi",".ubifs",".elf",".so",".dtb",".dtbo",".pdf",".png",".jpg",".jpeg") and not image_family(p.name): continue
        yield p

def inventory(c):
    prod = ARCHIVE / "catalogs/s3-production-inventory.csv"
    full = ARCHIVE / "catalogs/s3-full-inventory.csv"
    production = {}
    if prod.is_file():
        with prod.open(newline="", encoding="utf-8-sig") as f:
            production = {r["key"]: r for r in csv.DictReader(f)}
    elif not (ARCHIVE / "imports").is_dir() or c.execute("SELECT 1 FROM sources WHERE key NOT LIKE 'imports/%' LIMIT 1").fetchone():
        raise FileNotFoundError(f"Production inventory missing: {prod}")
    all_rows = dict(production)
    if full.is_file():
        with full.open(newline="", encoding="utf-8-sig") as f:
            all_rows.update({r["key"]:r for r in csv.DictReader(f)})
    products = load_products()
    old = {r["key"]:r for r in c.execute("SELECT key,sha,size,mtime_ns,state FROM sources")}
    # Hardlink deduplication by inode only in the current inventory pass.
    seen = {}
    image_paths = {}
    c.execute("DELETE FROM sources")
    for key, r in sorted(all_rows.items()):
        scope = int(key in production and key.split("/",1)[0] in SCOPE)
        requested = int(r["size"])
        state, digest, mtime = "metadata_only", None, None
        family = image_family(key)
        parts = safe_key(key).parts
        release = parts[-2] if len(parts) > 2 and re.fullmatch(r"20\d{6}", parts[-2]) else None
        product = ", ".join(sorted(products.get(parts[1],set()))) if len(parts)>1 else ""
        if scope:
            if key.endswith("/"):
                state = "directory"
            else:
                try:
                    p = mirror_file(key)
                    if p is None:
                        state = "missing"
                    else:
                        st = p.stat()
                        mtime = st.st_mtime_ns
                        if st.st_size != requested:
                            state = "size_mismatch"
                        else:
                            signature = (st.st_dev,st.st_ino,st.st_size,mtime)
                            prior = old.get(key)
                            digest = seen.get(signature)
                            if digest is None and prior and prior["sha"] and prior["size"] == requested and prior["mtime_ns"] == mtime:
                                digest = prior["sha"]
                            if digest is None:
                                digest = hash_file(p)
                            seen[signature] = digest
                            state = "present"
                            if family:
                                c.execute("INSERT OR IGNORE INTO images(sha,size,state) VALUES (?,?,?)",(digest,requested,"queued"))
                                image_paths.setdefault(digest,p)
                except (OSError,ValueError) as e:
                    state = "unreadable"
                    print(f"Inventory: {key}: {e}",flush=True)
        c.execute("INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  (key,requested,r.get("modified",""),r.get("etag",""),r.get("url",""),
                   scope,state,digest,mtime,family,release,product))
    for p in imported_files():
        key = "imports/" + p.name
        st = p.stat()
        prior = old.get(key)
        digest = prior["sha"] if prior and prior["sha"] and prior["mtime_ns"] == st.st_mtime_ns and prior["size"] == st.st_size else hash_file(p)
        doc = p.suffix.lower() in (".pdf",".png",".jpg",".jpeg") or p.name.endswith(".meta.json")
        family = None if doc else image_family(p.name) or "import"
        release = None
        product = "Public documentation" if doc else "Local import"
        url = ""
        receipt = p.with_name(p.name + ".json")
        if receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size <= 8192:
            try:
                meta = json.loads(receipt.read_text())
                if meta.get("sha256") == digest:
                    candidate = meta.get("url","")
                    parsed = urlparse(candidate)
                    if parsed.scheme == "https" and not parsed.query and not parsed.fragment and not parsed.username:
                        url = candidate[:2048]
                    if meta.get("source")=="observed OTA file URL" and meta.get("evidence") in ("http-get","owner-log","device-ota-info") and candidate and safe_ota_url(candidate)==candidate:
                        url=candidate
                        ip=meta.get("device_ip")
                        product="Observed OTA"+(" · "+ip if ip in OTA_IPS else "")
                    item=next((x for x in SOURCES if x.get("id")==meta.get("id") and x["url"]==url and target_name(x)==p.name),None)
                    if item and (not item.get("sha256") or item["sha256"]==digest):
                        if not doc: family=item.get("platform") or family
                        release=item.get("release")
                        product=item.get("product") or item["name"]
            except (OSError,ValueError,TypeError,AttributeError): pass
        c.execute("INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                  (key,st.st_size,datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),"",url,1,"present",digest,st.st_mtime_ns,family,release,product))
        if not doc:
            c.execute("INSERT OR IGNORE INTO images(sha,size,state) VALUES (?,?,?)",(digest,st.st_size,"queued"))
            image_paths.setdefault(digest,p)
    c.execute("DELETE FROM artifacts WHERE image_sha NOT IN (SELECT sha FROM sources WHERE family IS NOT NULL AND state='present')")
    c.execute("DELETE FROM images WHERE sha NOT IN (SELECT sha FROM sources WHERE family IS NOT NULL AND state='present')")
    set_meta(c,"last_inventory",now())
    set_meta(c,"phase","analyzing")
    c.commit()
    print(f"Inventory: {len(all_rows)} records, {len(image_paths)} unique firmware images/packages",flush=True)
    return image_paths

def uimage_headers(data):
    headers = []
    pos = 0
    while pos + 64 <= len(data) and data[pos:pos+4] == b"\x27\x05\x19\x56" and len(headers)<32:
        magic,hcrc,stamp,size,load,entry,dcrc,os_id,arch,kind,comp,name = struct.unpack_from(">7I4B32s",data,pos)
        end = pos+64+size
        if end>len(data): break
        head = bytearray(data[pos:pos+64])
        head[4:8] = b"\0"*4
        headers.append(dict(offset=pos,size=size,arch_id=arch,type_id=kind,compression_id=comp,
                            name=name.split(b"\0",1)[0].decode("ascii","replace"),timestamp=stamp,
                            header_crc_ok=(zlib.crc32(head)==hcrc),data_crc_ok=(zlib.crc32(data[pos+64:end])==dcrc)))
        pos = end
    return headers

def squashfs_locations(data):
    # v4 little-endian superblock: validate structural fields before invoking external parser.
    pos=0
    while (pos := data.find(b"hsqs",pos)) != -1:
        if pos+96<=len(data):
            magic,inodes,stamp,block,frags,comp,log,flags,ids,major,minor,root,used = struct.unpack_from("<5I6H2Q",data,pos)
            if (major==4 and minor==0 and 1<=inodes<=1000000 and comp in range(1,7)
                and 12<=log<=20 and block==1<<log and 96<=used<=len(data)-pos):
                yield pos,used
        pos+=4

def bounded_command(args, output, timeout=45, limit=MAX_MEMBER):
    # prlimit is per subprocess; no unsafe preexec_fn in the thread pool.
    with output.open("wb") as out:
        p = subprocess.run(["prlimit",f"--fsize={limit}:{limit}","--cpu=30:35","--",*map(str,args)],
                           stdout=out,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    if p.returncode != 0:
        raise RuntimeError(f"{Path(str(args[0])).name} exit {p.returncode}")
    if output.stat().st_size>=limit:
        raise RuntimeError("Output exceeds safety limit")

def elf_info(data, include_layout=False):
    # Read section hashes without depending on target architecture or executing code.
    if len(data)<64 or data[:4]!=b"\x7fELF" or data[4] not in (1,2) or data[5] not in (1,2):
        return None
    cls = data[4]; endian="<" if data[5]==1 else ">"
    fmt = endian + ("HHIIIIIHHHHHH" if cls==1 else "HHIQQQIHHHHHH")
    fields=struct.unpack_from(fmt,data,16)
    machine=fields[1]; shoff=fields[5]; shentsize,shnum,shstrndx=fields[10:13]
    sfmt=endian+("10I" if cls==1 else "IIQQQQIIQQ")
    minsize=struct.calcsize(sfmt)
    if not (0<shnum<=4096 and shentsize>=minsize and shstrndx<shnum and shoff+shentsize*shnum<=len(data)):
        raise ValueError("Invalid or extended ELF section table")
    sh=[struct.unpack_from(sfmt,data,shoff+i*shentsize) for i in range(shnum)]
    strh=sh[shstrndx]
    names=data[strh[4]:strh[4]+strh[5]]
    sections={}; blobs={}
    for s in sh:
        name=names[s[0]:].split(b"\0",1)[0].decode("ascii","replace")
        if not name: continue
        if s[1]==8:
            sections[name]={"size":s[5],"sha256":None,"type":"NOBITS"}
        else:
            if s[4]+s[5]>len(data): raise ValueError("Section outside ELF")
            blob=data[s[4]:s[4]+s[5]]
            sections[name]={"size":s[5],"sha256":sha(blob)}
            blobs[name]=blob
    arch={3:"x86",8:"MIPS",40:"ARM",62:"x86_64",183:"AArch64"}.get(machine,f"EM_{machine}")
    layout = {names[h[0]:].split(b"\0",1)[0].decode("ascii","replace"): (h[3], h[4], h[5]) for h in sh if h[1] != 8}
    return (arch,sections,blobs,layout) if include_layout else (arch,sections,blobs)

def version_info(data):
    match=BANNER.search(data)
    if not match: return None,None
    region=data[match.end():match.end()+128]
    date=DATE.search(region); clock=CLOCK.search(region)
    build=None
    if date and clock and date.end()<=clock.start():
        build=(date.group()[:-1]+b" "+clock.group()[:-1]).decode("ascii")
    return match.group(1).decode("ascii"),build

def normalize_rodata(data):
    # Only normalize a uniquely identified WMRM build date/time following its banner.
    matches=list(BANNER.finditer(data))
    if len(matches)!=1: return None
    start=matches[0].end()
    region=data[start:start+128]
    dates=list(DATE.finditer(region)); clocks=list(CLOCK.finditer(region))
    if len(dates)!=1 or len(clocks)!=1 or dates[0].end()>clocks[0].start(): return None
    result=bytearray(data)
    for m in (dates[0],clocks[0]):
        result[start+m.start():start+m.end()-1]=b" "*(m.end()-m.start()-1)
    return sha(result)

def artifact(path,data,tmp):
    info=elf_info(data, include_layout=True)
    version,build=version_info(data)
    result=dict(path=path,sha=sha(data),size=len(data),arch=None,version=version,build=build,
                text_sha=None,rodata_sha=None,normalized_rodata_sha=None,sections={},symbols=[],needed=[],functions=[])
    if info is None: return result
    arch,sections,blobs,layout=info
    result.update(arch=arch,sections=sections,
                  text_sha=sections.get(".text",{}).get("sha256"),
                  rodata_sha=sections.get(".rodata",{}).get("sha256"),
                  normalized_rodata_sha=normalize_rodata(blobs.get(".rodata",b"")))
    sample=tmp/"elf"; sample.write_bytes(data)
    out=tmp/"readelf.txt"
    try:
        bounded_command(["readelf","-W","--dyn-syms","-C","-d",sample],out,timeout=20,limit=8*1024**2)
        for line in out.read_text(errors="replace").splitlines():
            if "(NEEDED)" in line:
                m=re.search(r"\[(.*?)\]",line)
                if m: result["needed"].append(m.group(1))
            p=line.split(maxsplit=7)
            if len(p)==8 and p[0].rstrip(":").isdigit() and p[6]!="UND" and SYMBOLS.search(p[7]):
                result["symbols"].append({"name":p[7],"address":p[1],"size":p[2],"type":p[3]})
                # Exact in-file bytes, no relocation normalization or disassembly.
                if p[3]=="FUNC" and ".text" in layout:
                    base, offset, length = layout[".text"]
                    addr, size = int(p[1],16), int(p[2])
                    delta = addr-base
                    if 0 <= delta < length and 0 < size <= length-delta:
                        result["functions"].append({"name":p[7],"address":p[1],"size":size,
                                                    "sha256":sha(data[offset+delta:offset+delta+size])})
    except (RuntimeError,subprocess.TimeoutExpired,OSError) as exc:
        result["symbols_error"]=str(exc)
        result["sections"]["_readelf_error"]={"detail":str(exc)}
    return result

def candidate_members(lines):
    members=[]
    for line in lines.splitlines():
        # -ls yields squashfs-root/<path>; only plain safe names, never host paths.
        if not line.startswith("squashfs-root/"): continue
        path=line[len("squashfs-root/"):]
        if not re.fullmatch(r"[A-Za-z0-9_./+ -]+",path): continue
        if ".." in PurePosixPath(path).parts: continue
        if WMRM_NAMES.fullmatch(PurePosixPath(path).name): members.append(path)
    return sorted(set(members))[:64]

def analyze_squashfs(digest,path):
    result=dict(sha=digest,state="error",rootfs_offset=None,rootfs_size=None,rootfs_sha=None,headers=[],detail="",artifacts=[])
    try:
        if path.stat().st_size>MAX_IMAGE: raise RuntimeError("Image exceeds configured 128 MiB limit")
        data=path.read_bytes()
        if sha(data)!=digest: raise RuntimeError("Image changed after indexing; retry inventory")
        if data.startswith((b"PK\x03\x04", b"Rar!")):
            result.update(state="unsupported",detail="Archive package indexed; extract the image locally and import it separately")
            return result
        result["headers"]=uimage_headers(data)
        candidates=list(squashfs_locations(data))
        if not candidates:
            result.update(state="unsupported",detail="No validated little-endian SquashFS v4 superblock")
            return result
        WORK.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="image-",dir=WORK) as tmpdir:
            tmp=Path(tmpdir)
            listing=tmp/"list.txt"
            errors=[]
            for offset,used in candidates[:8]:
                try:
                    bounded_command(["unsquashfs","-processors","1","-o",offset,"-ls",path],listing,limit=8*1024**2)
                    break
                except (RuntimeError,subprocess.TimeoutExpired) as e: errors.append(str(e))
            else: raise RuntimeError("SquashFS listing failed: "+ "; ".join(errors))
            result.update(rootfs_offset=offset,rootfs_size=used,rootfs_sha=sha(data[offset:offset+used]))
            members=candidate_members(listing.read_text(errors="replace"))
            failures=[]
            for member in members:
                out=tmp/"member"
                try:
                    bounded_command(["unsquashfs","-processors","1","-o",offset,"-cat",path,member],out)
                    result["artifacts"].append(artifact(member,out.read_bytes(),tmp))
                except (ValueError,OSError,RuntimeError,struct.error,subprocess.TimeoutExpired) as e:
                    failures.append(f"{member}: {str(e)}")
            has_wmrm=any(x["version"] or x["symbols"] or PurePosixPath(x["path"]).name.startswith("libwmrm.so") for x in result["artifacts"])
            result.update(state="partial" if failures else "analyzed",
                          detail=("WMRM evidence found" if has_wmrm else "No WMRM evidence in selected files")+
                          (f"; {len(failures)} member errors: "+" | ".join(failures) if failures else ""))
    except (ValueError,OSError,RuntimeError,struct.error,subprocess.TimeoutExpired) as e:
        result["detail"]=str(e)
    return result

def analyze(digest,path):
    # Preserve the A31/uImage path and its existing fingerprints.
    with path.open("rb") as f: kind=format_of(f.read(1100))
    if kind in {"uimage","squashfs"} or (kind=="opaque" and path.stat().st_size<=MAX_IMAGE and image_family(path.name)):
        return analyze_squashfs(digest,path)
    result=dict(sha=digest,state="error",rootfs_offset=None,rootfs_size=None,rootfs_sha=None,headers=[],detail="",artifacts=[],package_scan={})
    try:
        if path.stat().st_size>MAX_INPUT: raise ValueError("Input exceeds 768 MiB")
        if hash_file(path)!=digest: raise ValueError("Image changed after indexing; retry inventory")
        WORK.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="package-",dir=WORK) as tmpdir:
            def nested_squashfs(p,name):
                # Existing bounded tools and fingerprints; only internal temporary files.
                r=analyze_squashfs(hash_file(p),p)
                if r["rootfs_offset"] is None: return None
                for a in r["artifacts"]: a["path"]=name+"!/"+a["path"]
                return r
            scanner=Scan(Path(tmpdir),artifact,nested_squashfs)
            scanner.file(path,path.name)
            report=scanner.report()
            result["package_scan"]=report
            result["artifacts"]=scanner.artifacts
            found=any(a["version"] or a["symbols"] or PurePosixPath(a["path"]).name.startswith("libwmrm.so") for a in scanner.artifacts)
            decoded=bool(set(report["formats"])-{"opaque","rar","android-sparse","ext-filesystem","zstd","zip","xz","gzip","cpio","tar","ubi","ubifs","lpf2"})
            # A successfully enumerated archive is useful even if no target ELF was found.
            decoded=decoded or report["visited"]>1 or bool(result["artifacts"])
            if kind=="lpf2" and not any(p["checksum"]=="verified" for m in report["lpf2_containers"] for p in m["partitions"]):
                decoded=False
            result["state"]="partial" if decoded and (report["errors"] or report["unknown"]) else "analyzed" if decoded else "unsupported"
            result["detail"]=f"{', '.join(report['formats'])}; {report['visited']} entries; "+("WMRM evidence found" if found else "No WMRM evidence in inspected members")
            if report["errors"]: result["detail"]+="; "+str(len(report["errors"]))+" limits/errors (see package report)"
    except (OSError,ValueError,RuntimeError,struct.error,subprocess.TimeoutExpired) as exc:
        result["detail"]=str(exc)
    return result


def save_result(c,r):
    c.execute("DELETE FROM artifacts WHERE image_sha=?",(r["sha"],))
    for a in r["artifacts"]:
        c.execute("INSERT INTO artifacts(image_sha,path,sha,size,arch,version,build,text_sha,rodata_sha,normalized_rodata_sha,sections,symbols,needed,functions) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(
            r["sha"],a["path"],a["sha"],a["size"],a["arch"],a["version"],a["build"],a["text_sha"],a["rodata_sha"],
            a["normalized_rodata_sha"],json.dumps(a["sections"]),json.dumps(a["symbols"]),json.dumps(a["needed"]),json.dumps(a["functions"])))
    c.execute("UPDATE images SET state=?,analyzer=?,rootfs_offset=?,rootfs_size=?,rootfs_sha=?,headers=?,detail=?,updated=?,package_scan=? WHERE sha=?",
              (r["state"],VERSION,r["rootfs_offset"],r["rootfs_size"],r["rootfs_sha"],json.dumps(r["headers"]),r["detail"],now(),json.dumps(r.get("package_scan",{})),r["sha"]))
    c.commit()

def worker(once=False,retry=False):
    c=connect(True)
    migrate(c)
    while True:
        try:
            set_meta(c,"phase","indexing"); c.commit()
            paths=inventory(c)
            todo=[(r["sha"],paths[r["sha"]]) for r in c.execute("SELECT sha,state,analyzer FROM images")
                  if r["sha"] in paths and (r["analyzer"]!=VERSION or r["state"] in ("queued","running") or (retry and r["state"] in ("error","partial","unsupported")))]
            for digest,_ in todo: c.execute("UPDATE images SET state='queued' WHERE sha=?",(digest,))
            c.commit()
            print(f"Analysis: {len(todo)} queued; workers={WORKERS}",flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
                futures={pool.submit(analyze,d,p):d for d,p in todo}
                for future in concurrent.futures.as_completed(futures):
                    result=future.result()
                    save_result(c,result)
                    print(f"{result['sha'][:12]} {result['state']}: {result['detail'][:200]}",flush=True)
            set_meta(c,"phase","idle"); set_meta(c,"last_analysis",now()); set_meta(c,"last_error",""); c.commit()
        except Exception as e:
            c.rollback()
            set_meta(c,"phase","error");set_meta(c,"last_error",str(e));c.commit()
            print(f"Worker error: {e}",flush=True)
            if once: raise
        if once: break
        retry=False
        time.sleep(POLL)

def rows(c,sql,args=()):
    return [dict(r) for r in c.execute(sql,args)]

def compare_artifacts(c,left,right,component):
    if not all(re.fullmatch("[0-9a-f]{64}", x) for x in (left,right)) or not re.fullmatch(r"[A-Za-z0-9_.+ -]{1,220}",component):
        raise ValueError("Invalid comparison")
    def select(digest):
        found = [dict(r) for r in c.execute("SELECT * FROM artifacts WHERE image_sha=?", (digest,))
                 if PurePosixPath(r["path"]).name == component]
        if len(found) != 1: raise ValueError("Component unavailable or ambiguous in image")
        a=found[0]
        for field in ("sections","symbols","needed","functions"):
            a[field]=json.loads(a[field] or "[]")
        return a
    a,b=select(left),select(right)
    def byname(items): return {x["name"]:x for x in items}
    fa,fb=byname(a["functions"]),byname(b["functions"])
    sa,sb=byname(a["symbols"]),byname(b["symbols"])
    symbols=[]
    for name in sorted(set(sa)|set(sb)):
        x,y=sa.get(name),sb.get(name)
        f,g=fa.get(name),fb.get(name)
        state=("added" if x is None else "removed" if y is None else
               "identical_bytes" if f and g and f["sha256"]==g["sha256"] else
               "different_bytes" if f and g else "size_changed" if x["size"]!=y["size"] else "not_hashed")
        symbols.append({"name":name,"state":state,"left":x,"right":y,
                        "left_sha":f["sha256"] if f else None,"right_sha":g["sha256"] if g else None})
    sections=[{"name":n,"left":a["sections"].get(n),"right":b["sections"].get(n),
               "identical":a["sections"].get(n)==b["sections"].get(n)}
              for n in sorted(set(a["sections"])|set(b["sections"]))]
    return {"left":{k:a[k] for k in ("image_sha","path","sha","arch","version","build","text_sha","normalized_rodata_sha","needed")},
            "right":{k:b[k] for k in ("image_sha","path","sha","arch","version","build","text_sha","normalized_rodata_sha","needed")},
            "symbols":symbols,"sections":sections}

def stats(c):
    state={r[0]:r[1] for r in c.execute("SELECT state,count(*) FROM sources GROUP BY state")}
    images={r[0]:r[1] for r in c.execute("SELECT state,count(*) FROM images GROUP BY state")}
    return {"sources":state,"images":images,"meta":dict(c.execute("SELECT key,value FROM meta")),
        "imports":c.execute("SELECT count(*) FROM sources WHERE key LIKE 'imports/%'").fetchone()[0],
        "unique_objects":c.execute("SELECT count(DISTINCT sha) FROM sources WHERE state='present'").fetchone()[0],
        "image_references":c.execute("SELECT count(*) FROM sources WHERE family IS NOT NULL AND state='present'").fetchone()[0],
        "wmrm_binaries":c.execute("SELECT count(DISTINCT sha) FROM artifacts WHERE path LIKE '%libwmrm.so%'").fetchone()[0],
        "wmrm_code_groups":c.execute("SELECT count(DISTINCT text_sha) FROM artifacts WHERE path LIKE '%libwmrm.so%'").fetchone()[0],
        "families":rows(c,"SELECT family,count(*) AS references_count,count(DISTINCT sha) AS unique_images,min(release) AS first_release,max(release) AS last_release FROM sources WHERE family IS NOT NULL AND state='present' GROUP BY family ORDER BY references_count DESC,family"),
        "versions":rows(c,"SELECT version,count(DISTINCT sha) AS binaries,count(DISTINCT text_sha) AS code_groups FROM artifacts WHERE version IS NOT NULL GROUP BY version ORDER BY version")}

IMAGE_SELECT = """SELECT i.sha,i.size,i.state,i.analyzer,i.rootfs_offset,i.rootfs_size,i.rootfs_sha,i.headers,i.detail,i.updated, (SELECT group_concat(DISTINCT family) FROM sources s WHERE s.sha=i.sha) AS families,
 (SELECT group_concat(DISTINCT products) FROM sources s WHERE s.sha=i.sha AND products!='') AS products,
 (SELECT min(release) FROM sources s WHERE s.sha=i.sha) AS release,
 (SELECT count(*) FROM sources s WHERE s.sha=i.sha) AS refs,
 (SELECT group_concat(DISTINCT version) FROM artifacts a WHERE a.image_sha=i.sha AND version IS NOT NULL) AS wmrm
 FROM images i"""
GROUP_SELECT = """SELECT text_sha,count(DISTINCT sha) AS binaries,count(DISTINCT image_sha) AS images,
 group_concat(DISTINCT version) AS versions,group_concat(DISTINCT build) AS builds,
 count(DISTINCT normalized_rodata_sha) AS normalized_rodata_variants,
 count(DISTINCT rodata_sha) AS rodata_variants
 FROM artifacts WHERE path LIKE '%libwmrm.so%' AND text_sha IS NOT NULL GROUP BY text_sha ORDER BY images DESC,text_sha"""

class Handler(BaseHTTPRequestHandler):
    def send(self,data,content_type="application/json; charset=utf-8",status=200,filename=None):
        self.send_response(status);self.send_header("Content-Type",content_type)
        self.send_header("Content-Length",str(len(data)));self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'")
        if filename: self.send_header("Content-Disposition",f'attachment; filename="{filename}"')
        self.end_headers();self.wfile.write(data)
    def js(self,obj,status=200):
        self.send(json.dumps(obj,ensure_ascii=True).encode(),status=status)
    def do_GET(self):
        u=urlparse(self.path);q=parse_qs(u.query)
        if u.path=="/health": return self.js({"ok":True})
        if u.path=="/":
            return self.send(Path(__file__).with_name("index.html").read_bytes(),"text/html; charset=utf-8")
        if u.path=="/api/ota-sources": return self.js(SOURCES)
        if u.path in ("/api/ota-monitor","/export/ota-monitor.json"):
            try:
                result=ota_report()
                result["archives"]=ARCHIVES
                if u.path.startswith("/export/"):
                    return self.send(json.dumps(result,ensure_ascii=True).encode(),filename="ota-monitor.json")
                return self.js(result)
            except (sqlite3.Error,OSError):
                return self.js({"error":"Monitor database not ready; check monitor logs."},503)
        try:
            with connect() as c:
                if u.path=="/api/stats": return self.js(stats(c))
                if u.path=="/api/compare":
                    return self.js(compare_artifacts(c,q.get("left",[""])[0],q.get("right",[""])[0],q.get("component",["libwmrm.so"])[0]))
                if u.path=="/api/components":
                    return self.js(rows(c,"SELECT a.path,a.sha,a.image_sha,a.arch,a.version,a.build,a.text_sha,a.needed,(SELECT group_concat(DISTINCT family) FROM sources WHERE sha=a.image_sha) AS families FROM artifacts a ORDER BY a.path,a.image_sha"))
                if u.path=="/api/imports":
                    return self.js(rows(c,"SELECT key,size,sha,url,modified,family,products,release,coalesce((SELECT state FROM images WHERE sha=sources.sha),'document') AS analysis FROM sources WHERE key LIKE 'imports/%' ORDER BY modified DESC"))
                if u.path=="/api/harvest":
                    imports={x["key"]:x for x in rows(c,"SELECT key,size,sha,url FROM sources WHERE key LIKE 'imports/%'")}
                    result=[]
                    for item in SOURCES:
                        if item["kind"] not in {"quasar","document","mcu","package","metadata"}: continue
                        entry=imports.get("imports/"+target_name(item))
                        status="not imported"
                        if entry:
                            status="catalog SHA-256 verified" if item.get("sha256")==entry["sha"] else "hash mismatch" if item.get("sha256") else "present (local hash)"
                        result.append(dict(id=item["id"],status=status,sha=entry["sha"] if entry else None))
                    return self.js(result)
                if u.path=="/export/package-scans.json":
                    result=rows(c,"SELECT sha,state,detail,package_scan FROM images WHERE package_scan NOT IN ('{}','') ORDER BY sha")
                    for item in result: item["package_scan"]=json.loads(item["package_scan"])
                    return self.send(json.dumps(result,ensure_ascii=True).encode(),filename="package-scans.json")

                if u.path=="/export/deep-elf.csv":
                    # Include prior selected legacy artifacts without implying full legacy coverage.
                    out=io.StringIO()
                    fields=["image_sha","path","size","sha256","text_sha256","arch","bits","endian","type","dynamic_status","needed","hints","coverage"]
                    w=csv.DictWriter(out,fieldnames=fields);w.writeheader()
                    seen=set()
                    def write_elf(row):
                        for k in ("needed","hints"):row[k]="; ".join(row.get(k,[]))
                        w.writerow({k:("'"+v if isinstance(v,str) and v.startswith(("=","+","-","@","\t","\r")) else v) for k,v in row.items()})
                    for image in c.execute("SELECT sha,package_scan FROM images WHERE package_scan NOT IN ('{}','') ORDER BY sha"):
                        for entry in json.loads(image["package_scan"]).get("entries",[]):
                            if "elf" not in entry:continue
                            row=dict(entry["elf"],image_sha=image["sha"],path=entry["path"],size=entry["size"],coverage="deep")
                            seen.add((image["sha"],entry["path"]));write_elf(row)
                    for a in c.execute("SELECT image_sha,path,size,sha,text_sha,arch,needed FROM artifacts ORDER BY image_sha,path"):
                        if (a["image_sha"],a["path"]) in seen:continue
                        write_elf(dict(image_sha=a["image_sha"],path=a["path"],size=a["size"],sha256=a["sha"],text_sha256=a["text_sha"],arch=a["arch"],needed=json.loads(a["needed"] or "[]"),coverage="selected"))
                    return self.send(out.getvalue().encode(),"text/csv; charset=utf-8",filename="deep-elf.csv")

                if u.path=="/export/artifacts.json":
                    result=rows(c,"SELECT * FROM artifacts ORDER BY image_sha,path")
                    for a in result:
                        for k in ("sections","symbols","needed","functions"): a[k]=json.loads(a[k] or "null")
                    return self.send(json.dumps(result,ensure_ascii=True).encode(),filename="artifacts.json")
                if u.path=="/api/groups": return self.js(rows(c,GROUP_SELECT))
                if u.path=="/api/images":
                    search=q.get("q",[""])[0][:200];state=q.get("state",[""])[0]
                    ver=q.get("version",[""])[0][:32]
                    off=max(0,int(q.get("offset",["0"])[0])); lim=min(200,max(1,int(q.get("limit",["50"])[0])))
                    where=[]; args=[]
                    if search:
                        term="%"+search+"%"
                        where.append("(i.sha LIKE ? OR EXISTS(SELECT 1 FROM sources s WHERE s.sha=i.sha AND (s.key LIKE ? OR s.products LIKE ?)))")
                        args.extend([term,term,term])
                    if state: where.append("i.state=?");args.append(state)
                    if ver: where.append("EXISTS(SELECT 1 FROM artifacts a WHERE a.image_sha=i.sha AND a.version=?)");args.append(ver)
                    suffix=" WHERE "+" AND ".join(where) if where else ""
                    total=c.execute("SELECT count(*) FROM images i"+suffix,args).fetchone()[0]
                    result=rows(c,IMAGE_SELECT+suffix+" ORDER BY release DESC,i.sha LIMIT ? OFFSET ?",[*args,lim,off])
                    return self.js({"total":total,"items":result})
                if u.path.startswith("/api/image/"):
                    digest=u.path.rsplit("/",1)[-1]
                    if not re.fullmatch("[0-9a-f]{64}",digest): return self.js({"error":"Invalid SHA"},400)
                    obj=rows(c,IMAGE_SELECT+" WHERE i.sha=?",(digest,))
                    if not obj:return self.js({"error":"Not found"},404)
                    result=obj[0]
                    result["sources"]=rows(c,"SELECT key,products,release,size,url FROM sources WHERE sha=? ORDER BY key",(digest,))
                    result["artifacts"]=rows(c,"SELECT * FROM artifacts WHERE image_sha=? ORDER BY path",(digest,))
                    for a in result["artifacts"]:
                        for key in ("sections","symbols","needed","functions"): a[key]=json.loads(a.get(key) or "null")
                    result["headers"]=json.loads(result["headers"] or "[]")
                    result["package_scan"]=json.loads(c.execute("SELECT package_scan FROM images WHERE sha=?",(digest,)).fetchone()[0] or "{}")
                    return self.js(result)
                if u.path=="/api/group":
                    digest=q.get("sha",[""])[0]
                    if not re.fullmatch("[0-9a-f]{64}",digest): return self.js({"error":"Invalid SHA"},400)
                    return self.js(rows(c,"SELECT image_sha,path,sha,version,build,arch,rodata_sha,normalized_rodata_sha FROM artifacts WHERE text_sha=? ORDER BY build,image_sha",(digest,)))
                if u.path in ("/export/images.csv","/export/wmrm.csv","/export/sources.csv"):
                    if u.path.endswith("images.csv"):
                        data=rows(c,IMAGE_SELECT+" ORDER BY release DESC")
                    elif u.path.endswith("wmrm.csv"):
                        data=rows(c,"SELECT image_sha,path,sha,size,arch,version,build,text_sha,rodata_sha,normalized_rodata_sha FROM artifacts WHERE path LIKE '%libwmrm.so%' ORDER BY version,build")
                    else: data=rows(c,"SELECT * FROM sources ORDER BY key")
                    out=io.StringIO()
                    if data:
                        w=csv.DictWriter(out,fieldnames=list(data[0]));w.writeheader()
                        # Prevent spreadsheet formula interpretation of untrusted archive metadata.
                        for row in data:
                            w.writerow({k:("'"+v if isinstance(v,str) and v.startswith(("=","+","-","@","\t","\r")) else v) for k,v in row.items()})
                    return self.send(out.getvalue().encode(),"text/csv; charset=utf-8",filename=u.path.rsplit("/",1)[-1])
                return self.js({"error":"Not found"},404)
        except (sqlite3.Error,OSError) as e:
            return self.js({"error":"Index not ready; check worker logs."},503)
        except (ValueError,TypeError):
            return self.js({"error":"Invalid query"},400)
    def log_message(self,fmt,*args):
        # Avoid noisy access logs during automatic dashboard polling.
        pass

def main():
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=["web","worker"])
    p.add_argument("--once",action="store_true");p.add_argument("--retry",action="store_true")
    args=p.parse_args()
    if args.mode=="worker":worker(args.once,args.retry)
    else:
        print("OpenLinkplay Lab listening on :8080",flush=True)
        ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()

if __name__=="__main__":main()
