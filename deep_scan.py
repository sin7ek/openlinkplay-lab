"""Small bounded metadata readers. Never execute, mount or export firmware content."""
import hashlib
import re
import struct
from pathlib import PurePosixPath

MIB=1024**2
FDT_MAGIC=b"\xd0\x0d\xfe\xed"
HINTS={
    "WMRM":(b"linkplay wmrm",b"wmrm_init",b"wmrm_sound_",b"wmrmclock",b"libwmrm.so"),
    "Linkplay":(b"linkplay",b"wiimu",b"lpml_alsa",b"lpresample",b"libmvmsg"),
    "ALSA":(b"snd_pcm_",b"libasound.so"),
    "PulseAudio":(b"pa_stream_",b"libpulse.so"),
    "GStreamer":(b"gst_element_",b"gstreamer"),
    "RTP/RTSP":(b"rtp/avp",b"rtsp://",b"gst_rtp_",b"rtsp/1.0"),
    "AirPlay/RAOP":(b"_raop._tcp",b"_airplay._tcp",b"shairport"),
    "UPnP/DLNA":(b"urn:schemas-upnp-org",b"dlna.org",b"upnp:rootdevice"),
    "Spotify":(b"spotify",b"libspotify"),
    "Discovery":(b"_http._tcp",b"mdns",b"dnsservicebrowse",b"ssdp:discover"),
    "Clock APIs":(b"clock_gettime",b"clock_nanosleep",b"ntpdate"),
    "Resampling":(b"src_process",b"src_simple",b"speex_resampler_",b"lpresample"),
    "Quasar":(b"quasar",),
    "WebRTC":(b"webrtc",),
}
FOCUS=re.compile(r"^(?:quasar_launcher2?|libquasar_gstreamer\.so(?:\..*)?|smplayer|libhrsc\.so(?:\..*)?|mv_ioguard|appmainprog|libharman_dsp\.so(?:\..*)?|libsmartaudioplayer\.so(?:\..*)?|linkplay_bonjour)$",re.I)
CONFIG_NAMES={"linkplay.sh","s05linkplay.sh","linkplay.service","quasar.cfg","ntp_sync.sh","ntpdate-sync","s81spotify"}

def evidence(data):
    lower=data.lower()
    return [label for label,terms in HINTS.items() if any(term in lower for term in terms)]

def config_candidate(path):
    return PurePosixPath(path).name.lower() in CONFIG_NAMES

def config_metadata(data):
    # Only hash and fixed vocabulary; no raw configs, command arguments, keys or tokens.
    return {"sha256":hashlib.sha256(data).hexdigest(),"hints":evidence(data)}

def elf_metadata(data):
    """ELF architecture, SHA, text fingerprint and dynamic dependencies (no external tools)."""
    if len(data)<16 or data[:4]!=b"\x7fELF" or data[4] not in (1,2) or data[5] not in (1,2):
        raise ValueError("Invalid ELF identification")
    cls=data[4];endian="<" if data[5]==1 else ">"
    fmt=endian+("HHIIIIIHHHHHH" if cls==1 else "HHIQQQIHHHHHH")
    etype,machine,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from(fmt,data,16)
    arch={3:"x86",8:"MIPS",20:"PowerPC",40:"ARM",62:"x86_64",183:"AArch64",243:"RISC-V"}.get(machine,f"EM_{machine}")
    result=dict(sha256=hashlib.sha256(data).hexdigest(),arch=arch,bits=32 if cls==1 else 64,
                endian="little" if endian=="<" else "big",type={1:"relocatable",2:"executable",3:"shared/PIE",4:"core"}.get(etype,str(etype)),
                text_sha256=None,needed=[],hints=evidence(data),dynamic_status="absent")
    # Section table is optional for stripped embedded binaries. Search .text when available.
    sfmt=endian+("10I" if cls==1 else "IIQQQQIIQQ")
    if 0<shnum<=4096 and shentsize>=struct.calcsize(sfmt) and shstrndx<shnum and shoff+shentsize*shnum<=len(data):
        sh=struct.unpack_from(sfmt,data,shoff+shstrndx*shentsize)
        if sh[4]+sh[5]<=len(data) and sh[5]<=MIB:
            names=data[sh[4]:sh[4]+sh[5]]
            for i in range(shnum):
                s=struct.unpack_from(sfmt,data,shoff+i*shentsize)
                if names[s[0]:s[0]+6]==b".text\0" and s[1]!=8 and s[4]+s[5]<=len(data):
                    result["text_sha256"]=hashlib.sha256(data[s[4]:s[4]+s[5]]).hexdigest();break
    pfmt=endian+("8I" if cls==1 else "II6Q")
    if phnum==0:return result
    if not (phnum<=512 and phentsize>=struct.calcsize(pfmt) and phoff+phentsize*phnum<=len(data)):
        result["dynamic_status"]="unsupported program headers";return result
    loads=[];dynamics=[]
    for i in range(phnum):
        f=struct.unpack_from(pfmt,data,phoff+i*phentsize)
        kind,offset,va,filesz=(f[0],f[1],f[2],f[4]) if cls==1 else (f[0],f[2],f[3],f[5])
        if offset+filesz>len(data):continue
        if kind==1:loads.append((offset,va,filesz))
        elif kind==2:dynamics.append((offset,filesz))
    if not dynamics:return result
    result["dynamic_status"]="unresolved"
    dfmt=endian+("iI" if cls==1 else "qQ");step=struct.calcsize(dfmt)
    needed=[];strva=None;strsize=None
    for start,length in dynamics:
        if length>256*1024:continue
        for pos in range(start,start+length-step+1,step):
            tag,value=struct.unpack_from(dfmt,data,pos)
            if tag==0:break
            if tag==1 and len(needed)<256:needed.append(value)
            elif tag==5:strva=value
            elif tag==10:strsize=value
    if strva is None or strsize is None or not 0<strsize<=4*MIB:return result
    for offset,va,size in loads:
        delta=strva-va
        if 0<=delta and delta+strsize<=size:
            strings=data[offset+delta:offset+delta+strsize]
            for i in needed:
                if i>=len(strings):continue
                end=strings.find(b"\0",i,min(len(strings),i+256))
                if end>=0 and re.fullmatch(rb"[A-Za-z0-9_+./@-]{1,255}",strings[i:end]):
                    result["needed"].append(strings[i:end].decode("ascii"))
            result["dynamic_status"]="parsed";break
    return result

def kernel_kind(head):
    if len(head)>=0x30 and head[0x24:0x28]==b"\x18\x28\x6f\x01":return "arm-zimage"
    if len(head)>=0x40 and head[0x38:0x3c]==b"ARM\x64":return "arm64-image"
    if head.startswith(b"ANDROID!"):return "android-boot"
    return None

def fdt_metadata(data):
    # FDT v17 header/structure tokens; collect only hardware-related property values.
    if len(data)<40:raise ValueError("Truncated FDT header")
    magic,total,so,st,ro,ver,last,boot,ss,sz=struct.unpack_from(">10I",data)
    if magic!=0xd00dfeed or not 40<=total<=min(len(data),8*MIB) or ver<17 or last>17:
        raise ValueError("Unsupported FDT header")
    if not (40<=so<=total and 40<=st<=total and 40<=ro<total and so%4==0 and so+sz<=total and st+ss<=total and (so+sz<=st or st+ss<=so)):
        raise ValueError("FDT blocks outside payload")
    names=data[st:st+ss];pos=so;end=so+sz;stack=[];root={};nodes=[];count=0
    relevant=re.compile(r"(?:sound|audio|i2s|tdm|codec|spdif|memory|cpu@|dai|pdm|pcm|dsp|asoc)",re.I)
    def clean(raw):
        return raw.decode("ascii","replace")[:200]
    while pos+4<=end:
        token=struct.unpack_from(">I",data,pos)[0];pos+=4
        if token==1:
            stop=data.find(b"\0",pos,min(end,pos+512))
            if stop<0 or len(stack)>=64 or count>=20000:raise ValueError("Invalid FDT node")
            name=clean(data[pos:stop]);pos=(stop+4)&~3;count+=1
            path="/"+"/".join([x["name"] for x in stack[1:]]+[name]).strip("/")
            node={"name":name,"path":path,"properties":{}}
            stack.append(node)
        elif token==2:
            if not stack:raise ValueError("Unexpected FDT end node")
            node=stack.pop()
            if not stack:root=node["properties"]
            elif len(nodes)<128 and (relevant.search(node["path"]) or any(relevant.search(x) for x in node["properties"].get("compatible",[]))):
                nodes.append({"path":node["path"],**node["properties"]})
        elif token==3:
            if not stack or pos+8>end:raise ValueError("Truncated FDT property")
            length,no=struct.unpack_from(">II",data,pos);pos+=8
            if pos+length>end or no>=len(names):raise ValueError("FDT property outside block")
            stop=names.find(b"\0",no,min(len(names),no+128))
            if stop<0:raise ValueError("Invalid FDT property name")
            name=clean(names[no:stop]);raw=data[pos:pos+length];pos=(pos+length+3)&~3
            if name in {"model","compatible","status","device_type","label","format","dai-format"} and 0<length<=1024 and all(b==0 or 32<=b<127 for b in raw):
                stack[-1]["properties"][name]=[clean(s) for s in raw.rstrip(b"\0").split(b"\0")][:16]
            elif name in {"reg","clock-frequency","#address-cells","#size-cells","dai-tdm-slot-num","dai-tdm-slot-width","mclk-fs","sample-rate"} and 0<length<=64 and length%4==0:
                stack[-1]["properties"][name]=list(struct.unpack(">"+str(length//4)+"I",raw))
        elif token==4:continue
        elif token==9:
            if stack or not count:raise ValueError("Unclosed FDT tree")
            return dict(size=total,version=ver,root=root,nodes=nodes,node_count=count)
        else:raise ValueError("Unknown FDT token")
    raise ValueError("Missing FDT end token")

def find_fdts(data):
    result=[];pos=0;attempts=0
    while len(result)<16 and attempts<128:
        offset=data.find(FDT_MAGIC,pos)
        if offset<0:break
        attempts+=1;pos=offset+4
        try:
            meta=fdt_metadata(data[offset:offset+8*MIB]);meta["offset"]=offset
            result.append(meta);pos=offset+meta["size"]
        except (ValueError,struct.error):continue
    return result
