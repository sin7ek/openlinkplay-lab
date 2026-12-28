"""Bounded, offline container inspection. Archive names are never filesystem paths."""
import gzip
import hashlib
import lzma
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import json
from pathlib import Path, PurePosixPath
from deep_scan import FDT_MAGIC, FOCUS, elf_metadata, config_candidate, config_metadata, kernel_kind, find_fdts

MIB=1024**2
MAX_INPUT=768*MIB
MAX_EXPANDED=2048*MIB
MAX_ENTRIES=10000
MAX_DEPTH=5
MAX_ELF=32*MIB
MAX_ARTIFACTS=64
LPF2_HEADER=0x310
LPF2_RECORD=0x60
LPF2_MAX_PARTS=8
CANDIDATE=re.compile(r"wmrm|wiimu|linkplay|multiplayer|a01controller|rootApp|mvmsg|lpml|lpresample",re.I)
MARKERS=re.compile(rb"LINKPLAY WMRM|wmrm_init|wmrm_sound_|WMRMClock|libwmrm\.so",re.I)

def safe_name(name):
    if not isinstance(name,str) or len(name)>512 or any(ord(c)<32 for c in name) or "\\" in name:
        return None
    p=PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts: return None
    return str(p)

def format_of(head):
    if head.startswith(FDT_MAGIC): return "dtb"
    k=kernel_kind(head)
    if k: return k
    if head.startswith(b"LPF2"): return "lpf2"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"): return "zip"
    if head.startswith(b"\xfd7zXZ\x00"): return "xz"
    if head.startswith(b"\x1f\x8b"): return "gzip"
    if head.startswith((b"070701",b"070702")): return "cpio"
    if head[257:262]==b"ustar": return "tar"
    if head.startswith(b"UBI#"): return "ubi"
    if head.startswith(b"\x31\x18\x10\x06"): return "ubifs"
    if head.startswith(b"hsqs"): return "squashfs"
    if head.startswith(b"\x27\x05\x19\x56"): return "uimage"
    if head.startswith(b"\x7fELF"): return "elf"
    if head.startswith(b"%PDF-"): return "pdf"
    if head.startswith(b"Rar!"): return "rar"
    if head.startswith(b"\x3a\xff\x26\xed"): return "android-sparse"
    if head[1080:1082]==b"\x53\xef": return "ext-filesystem"
    if head.startswith(b"\x28\xb5\x2f\xfd"): return "zstd"
    return "opaque"

def lpf2_header(header,size):
    """Observed LPF2 v2 layout (A98/A118); not an official format specification."""
    if len(header)!=LPF2_HEADER or header[:4]!=b"LPF2":
        raise ValueError("Truncated or invalid LPF2 header")
    platform=header[4:12].rstrip(b"\0")
    version,count,reserved=struct.unpack_from("<BBH",header,12)
    if not re.fullmatch(rb"[A-Za-z0-9._-]{1,8}",platform) or version!=2 or not 1<=count<=LPF2_MAX_PARTS or reserved:
        raise ValueError("Unsupported LPF2 platform or header layout")
    parts=[]
    names=set()
    for i in range(count):
        start=16+i*LPF2_RECORD
        record=header[start:start+LPF2_RECORD]
        raw_name=record[:16].rstrip(b"\0")
        digest=record[16:88].rstrip(b"\0")
        if not re.fullmatch(rb"[A-Za-z0-9_][A-Za-z0-9._-]{0,15}",raw_name):
            raise ValueError(f"Invalid LPF2 partition name in record {i}")
        name=raw_name.decode("ascii")
        if name in names: raise ValueError("Duplicate LPF2 partition name")
        names.add(name)
        if not re.fullmatch(rb"[0-9a-fA-F]{40}",digest):
            raise ValueError(f"Unsupported LPF2 digest field in {name}")
        offset,length=struct.unpack_from("<II",record,88)
        if offset<LPF2_HEADER or not length or length>MAX_INPUT or offset+length>size:
            raise ValueError(f"LPF2 partition {name} outside file or size limit")
        parts.append(dict(name=name,offset=offset,size=length,expected_sha1=digest.decode("ascii").lower(),checksum="not_checked"))
    previous=LPF2_HEADER
    gaps=0
    for part in sorted(parts,key=lambda p:p["offset"]):
        if part["offset"]<previous: raise ValueError("Overlapping LPF2 partitions")
        gaps+=part["offset"]-previous
        previous=part["offset"]+part["size"]
    if min(p["offset"] for p in parts)!=LPF2_HEADER:
        raise ValueError("Unsupported LPF2 first payload offset")
    return dict(platform=platform.decode("ascii"),version=version,partition_count=count,
                header_size=LPF2_HEADER,partitions=parts,gap_bytes=gaps,trailing_bytes=size-previous)

def interesting(name):
    return bool(CANDIDATE.search(PurePosixPath(name).name) or FOCUS.fullmatch(PurePosixPath(name).name))

class Scan:
    def __init__(self,tmp,artifact,squashfs):
        self.tmp=Path(tmp);self.artifact=artifact;self.squashfs=squashfs
        self.entries=[];self.artifacts=[];self.errors=[];self.omitted=0;self.unknown=0
        self.expanded=0;self.visited=0;self.deadline=time.monotonic()+300
        self.formats=set();self.artifact_paths=set();self.lpf2_containers=[]
    def check(self):
        if time.monotonic()>self.deadline: raise ValueError("Package analysis time budget exhausted")
        if self.expanded>MAX_EXPANDED: raise ValueError("Package expansion budget exhausted")
        if self.visited>MAX_ENTRIES: raise ValueError("Package member count limit exceeded")
    def record(self,name,kind,size):
        self.visited+=1;self.check();self.formats.add(kind)
        entry={"path":name,"format":kind,"size":size}
        if len(self.entries)<MAX_ENTRIES: self.entries.append(entry)
        return entry
    def issue(self,name,exc):
        if len(self.errors)<100: self.errors.append(f"{name}: {exc}"[:1000])
    def copy(self,source,out,head=b"",expected=None):
        n=len(head);out.write(head);self.expanded+=n;self.check()
        while expected is None or n<expected:
            block=source.read(min(MIB,expected-n) if expected is not None else MIB)
            if not block: break
            n+=len(block);self.expanded+=len(block);self.check()
            if n>MAX_INPUT: raise ValueError("Expanded member exceeds 768 MiB")
            out.write(block)
        if expected is not None and n!=expected: raise ValueError("Truncated member")
        return n
    def add_elf(self,name,data):
        if name in self.artifact_paths:
            self.issue(name,"duplicate artifact path");return
        if len(self.artifacts)>=MAX_ARTIFACTS:
            self.omitted+=1;return
        if data.startswith(b"\x7fELF") and (interesting(name) or MARKERS.search(data)):
            try:
                self.artifacts.append(self.artifact(name,data,self.tmp));self.artifact_paths.add(name)
            except Exception as exc: self.issue(name,exc)
    def member(self,source,name,size,depth):
        self.check()
        safe=safe_name(name.rsplit("!/",1)[-1])
        if safe is None:
            self.omitted+=1;return
        if size<0 or size>MAX_INPUT:
            self.omitted+=1;self.issue(name,"member exceeds size limit");return
        head=source.read(min(1100,size))
        kind=format_of(head)
        if kind=="elf":
            entry=self.record(name,kind,size)
            if size>MAX_ELF: self.omitted+=1;entry["inspection"]="size limit";return
            data=head+source.read(size-len(head));self.expanded+=len(data);self.check()
            if len(data)!=size: raise ValueError("Truncated ELF")
            self.inspect_elf(entry,data);self.add_elf(name,data);return
        if kind in {"lpf2","zip","tar","xz","gzip","cpio","ubi","ubifs","squashfs","uimage","zstd","dtb","arm-zimage","arm64-image","android-boot"} or (kind=="opaque" and size<=32*MIB and self.hardware_candidate(name)):
            with tempfile.NamedTemporaryFile(dir=self.tmp) as f:
                self.copy(source,f,head,size);f.flush()
                self.file(Path(f.name),name,depth)
        else:
            entry=self.record(name,kind,size)
            if config_candidate(name) and size<=256*1024:
                data=head+source.read(size-len(head));self.expanded+=len(data);self.check()
                if len(data)==size:entry["config"]=config_metadata(data)
            if kind in {"rar","android-sparse","ext-filesystem","zstd"} or (kind=="opaque" and re.search(r"rootfs|system\.img|\.swu$|\.ubi(?:fs)?$|\.enc$",name,re.I)):
                self.unknown+=1
                self.issue(name,"container or partition not decoded")
    def file(self,path,name,depth=0):
        self.check()
        if depth>MAX_DEPTH: self.issue(name,"nesting limit reached");return
        size=path.stat().st_size
        with path.open("rb") as f: head=f.read(1100)
        kind=format_of(head)
        entry=self.record(name,kind,size)
        if size>MAX_INPUT: raise ValueError("Input exceeds 768 MiB")
        try:
            if kind=="lpf2":
                self.lpf2(path,name,depth)
            elif kind=="zip":
                self.zip(path,name,depth)
            elif kind=="tar":
                with tarfile.open(path,"r:") as tf:
                    for m in tf:
                        self.check()
                        if not m.isfile() or not safe_name(m.name):
                            self.visited+=1;self.omitted+=1;continue
                        with tf.extractfile(m) as f: self.member(f,name+"!/"+safe_name(m.name),m.size,depth+1)
            elif kind=="gzip":
                with gzip.open(path,"rb") as source, tempfile.NamedTemporaryFile(dir=self.tmp) as f:
                    self.copy(source,f);f.flush();self.file(Path(f.name),name+"!/decompressed",depth+1)
            elif kind in {"xz","zstd"}:
                # The decompressor's memory, CPU and output are capped before opening the result.
                with tempfile.NamedTemporaryFile(dir=self.tmp) as f:
                    limit=min(MAX_INPUT,MAX_EXPANDED-self.expanded)
                    if limit<=0: raise ValueError("No expansion budget left")
                    cmd=["xz","--memlimit-decompress=128MiB","-dc"] if kind=="xz" else ["zstd","-M128MB","-dc"]
                    p=subprocess.run(["prlimit","--as=536870912:536870912",f"--fsize={limit}:{limit}","--cpu=60:65","--",*cmd,str(path)],
                                     stdout=f,stderr=subprocess.DEVNULL,timeout=90)
                    if p.returncode: raise ValueError(f"{kind} decompression failed or exceeded limits")
                    self.expanded+=Path(f.name).stat().st_size;self.check()
                    self.file(Path(f.name),name+"!/decompressed",depth+1)
            elif kind=="cpio":
                self.cpio(path,name,depth)
            elif kind in {"ubi","ubifs"}:
                self.ubi(path,name)
            elif kind in {"dtb","arm-zimage","arm64-image","android-boot"}:
                self.inspect_hardware(path,entry)
            elif kind=="opaque" and self.hardware_candidate(name) and size<=32*MIB:
                self.inspect_hardware(path,entry)
                if not entry.get("device_trees") or not re.search(r"dtb|dtbo",PurePosixPath(name).name,re.I):self.unknown+=1
            elif kind in {"uimage","squashfs","opaque"} and size<=128*MIB:
                r=self.squashfs(path,name)
                if r:
                    self.formats.add("squashfs")
                    for a in r["artifacts"]:
                        if len(self.artifacts)<MAX_ARTIFACTS and a["path"] not in self.artifact_paths:
                            self.artifacts.append(a);self.artifact_paths.add(a["path"])
                        else: self.omitted+=1
                    if r["state"]!="analyzed": self.issue(name,r["detail"])
                else: self.unknown+=1
            elif kind=="elf":
                if size<=MAX_ELF:
                    data=path.read_bytes();self.inspect_elf(entry,data);self.add_elf(name,data)
                else: self.omitted+=1;entry["inspection"]="size limit"
            elif kind!="pdf":
                self.unknown+=1;self.issue(name,"format not decoded")
        except (OSError,ValueError,RuntimeError,EOFError,struct.error,tarfile.TarError,zipfile.BadZipFile,lzma.LZMAError,subprocess.TimeoutExpired) as exc:
            self.issue(name,exc)
    def inspect_elf(self,entry,data):
        try:entry["elf"]=elf_metadata(data)
        except (ValueError,struct.error) as exc:self.issue(entry["path"],exc)

    @staticmethod
    def hardware_candidate(name):
        return bool(re.fullmatch(r"(?:kernel(?:[._-].*)?|dtb(?:[._-].*)?|.*\.dtb|.*\.dtbo|zImage|Image|boot\.img)",PurePosixPath(name).name,re.I))

    def inspect_hardware(self,path,entry):
        # Only bounded named hardware blobs; never write, execute or mount them.
        if path.stat().st_size>32*MIB:
            entry["inspection"]="hardware size limit";self.unknown+=1;return
        data=path.read_bytes()
        trees=find_fdts(data)
        if trees:entry["device_trees"]=trees;self.formats.add("dtb")
        elif entry["format"]=="dtb":self.issue(entry["path"],"No valid FDT structure")
        entry["sha256"]=hashlib.sha256(data).hexdigest()

    def lpf2(self,path,name,depth):
        # Validate all ranges BEFORE copying any partition. No mounting or execution.
        with path.open("rb") as source:
            meta=lpf2_header(source.read(LPF2_HEADER),path.stat().st_size)
            meta["path"]=name
            self.lpf2_containers.append(meta)
            for part in meta["partitions"]:
                self.check()
                label=name+"!/"+part["name"]
                source.seek(part["offset"])
                part["format"]=format_of(source.read(min(1100,part["size"])))
                source.seek(part["offset"])
                try:
                    with tempfile.NamedTemporaryFile(dir=self.tmp) as f:
                        # Verify the apparent SHA-1 against the exact bounded payload.
                        # This checks integrity, not authenticity or a vendor signature.
                        h=hashlib.sha1(usedforsecurity=False);h256=hashlib.sha256()
                        remaining=part["size"]
                        while remaining:
                            block=source.read(min(MIB,remaining))
                            if not block: raise ValueError("Truncated LPF2 partition")
                            remaining-=len(block);self.expanded+=len(block);self.check()
                            h.update(block);h256.update(block);f.write(block)
                        f.flush()
                        part["sha1"]=h.hexdigest();part["sha256"]=h256.hexdigest()
                        if part["sha1"]!=part["expected_sha1"]:
                            part["checksum"]="mismatch"
                            self.record(label,part["format"],part["size"])
                            self.issue(label,"LPF2 payload SHA-1 mismatch; recursive inspection skipped")
                            continue
                        part["checksum"]="verified"
                        self.file(Path(f.name),label,depth+1)
                except (OSError,ValueError,RuntimeError,EOFError,struct.error,subprocess.TimeoutExpired) as exc:
                    self.issue(label,exc)
    def zip(self,path,name,depth):
        # Cap central directory before zipfile allocates all member records.
        with path.open("rb") as f:
            f.seek(max(0,path.stat().st_size-65557));tail=f.read()
        pos=tail.rfind(b"PK\x05\x06")
        if pos<0 or len(tail)-pos<22: raise ValueError("Invalid ZIP end record")
        _,disk,cd_disk,n_disk,n,cd_size,cd_offset,comment=struct.unpack_from("<4s4H2IH",tail,pos)
        if disk or cd_disk or n!=n_disk or n>MAX_ENTRIES or cd_size>8*MIB or cd_offset+cd_size>path.stat().st_size:
            raise ValueError("ZIP central directory exceeds limits or is multi-part")
        with zipfile.ZipFile(path) as z:
            seen=set()
            for m in z.infolist():
                self.check()
                clean=safe_name(m.filename);mode=m.external_attr>>16
                if m.is_dir() or not clean or stat.S_IFMT(mode) not in (0,stat.S_IFREG) or clean in seen:
                    self.visited+=1;self.omitted+=1;continue
                seen.add(clean)
                if m.flag_bits&1:
                    self.record(name+"!/"+clean,"encrypted-zip-entry",m.file_size);self.issue(clean,"encrypted entry");continue
                with z.open(m) as f: self.member(f,name+"!/"+clean,m.file_size,depth+1)
    def cpio(self,path,name,depth):
        # newc and crc variant, alignment is relative to the archive.
        with path.open("rb") as f:
            while True:
                self.check();hdr=f.read(110)
                if len(hdr)!=110 or hdr[:6] not in (b"070701",b"070702"): raise ValueError("Invalid CPIO header or missing trailer")
                vals=[int(hdr[i:i+8],16) for i in range(6,110,8)]
                mode,size,namesize=vals[1],vals[6],vals[11]
                if not 1<=namesize<=513: raise ValueError("Invalid CPIO name length")
                raw=f.read(namesize)
                if len(raw)!=namesize or not raw.endswith(b"\0"): raise ValueError("Truncated CPIO name")
                clean=safe_name(raw[:-1].decode("utf-8","replace"))
                f.seek((-f.tell())%4,1);start=f.tell();end=start+size
                if end>path.stat().st_size: raise ValueError("Truncated CPIO entry")
                if clean=="TRAILER!!!": break
                if clean and stat.S_ISREG(mode):
                    self.member(f,name+"!/"+clean,size,depth+1)
                else: self.visited+=1;self.omitted+=1
                f.seek(end+(-end)%4)
    def ubi(self,path,name):
        with tempfile.TemporaryDirectory(dir=self.tmp,prefix="ubi-") as directory:
            directory=Path(directory);log=directory/"log.txt"
            cmd=["prlimit","--as=805306368:805306368","--fsize=33554432:33554432","--cpu=80:90","--",
                 sys.executable,str(Path(__file__).with_name("ubi_scan.py")),str(path),str(directory)]
            with log.open("wb") as out:
                p=subprocess.run(cmd,stdout=out,stderr=subprocess.STDOUT,timeout=100)
            report=directory/"report.json"
            if not report.is_file(): raise RuntimeError(f"UBI reader exit {p.returncode}; no report")
            r=json.loads(report.read_text())
            for error in r["errors"]: self.issue(name,error)
            self.expanded+=r.get("bytes",0);self.check()
            for item in r["members"]:
                self.check()
                clean=safe_name(item["path"])
                if not clean: continue
                entry=self.record(name+"!/"+clean,item["format"],item["size"])
                for key in ("elf","config","device_trees","inspection","sha256"):
                    if key in item:entry[key]=item[key]
                if item.get("file") and re.fullmatch(r"file-\d+",item["file"]):
                    f=directory/item["file"]
                    if f.is_file() and not f.is_symlink() and f.stat().st_size<=MAX_ELF:
                        self.add_elf(name+"!/"+clean,f.read_bytes())
            if p.returncode: self.issue(name,f"UBI reader exit {p.returncode}")
    def report(self):
        return dict(formats=sorted(self.formats),entries=self.entries,errors=self.errors,
                    omitted=self.omitted,expanded_bytes=self.expanded,unknown=self.unknown,visited=self.visited,
                    lpf2_containers=self.lpf2_containers,
                    deep_elf_count=sum("elf" in e for e in self.entries),
                    device_tree_count=sum(len(e.get("device_trees",[])) for e in self.entries))

