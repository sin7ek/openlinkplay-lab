"""Opt-in public firmware imports. Never sends device commands or cloud credentials."""
import argparse
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

PUBLIC_DOC = "https://developer.arylic.com/firmware/"
EE = "https://community.ee.co.uk/t5/Archived-Posts/Connecting-4GEE-wifi-to-Audio-Pro-and-Spotify-connect/td-p/1028170/page/2"
MAX_DOWNLOAD = 768 * 1024**2
QUASAR = "https://huggingface.co/datasets/vypivshiy/iot-quasar-dataset"
DOWNLOAD_KINDS = {"package", "mcu", "quasar", "document", "metadata"}
SOURCES = [
    dict(id="legacy-s3", name="Linkplay legacy S3", url="https://otasilence.s3.amazonaws.com/wifi_audio_image/products.xml",
         kind="catalog", evidence="Owner-observed public production catalog; existing mirror", source=PUBLIC_DOC),
    dict(id="wiim-ota", name="WiiM OTA API (EU)", url="https://wiimhome-ota.linkplay.com/",
         kind="api", evidence="Owner-observed JSON response; not a public catalog", source="https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
    dict(id="wiim-ota-eu", name="WiiM OTA API EU alias", url="https://wiimhome-ota-eu.linkplay.com/",
         kind="api", evidence="Owner-observed JSON response; not a public catalog", source="https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
    dict(id="ota-app", name="Linkplay app OTA API", url="https://ota-app.linkplay.com/",
         kind="api", evidence="Owner-observed JSON; no documented public download API", source="https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
    dict(id="audiopro-20210308", name="Audio Pro A28 4.2.9408 (2021)", url="https://rlsd.linkplay.co/fw/stable-wiimu-4.2/a28audiopro/20210308-171244-4.2.9408-r73DBhfQzk/release/a28audiopro_uImage_4.2.9408-20210308-171244.zip",
         kind="package", evidence="Exact public forum link; current availability unverified", source=EE),
    dict(id="wiim-mini-notes", name="WiiM Mini firmware release notes", url="https://faq.wiimhome.com/en/support/solutions/articles/72000584412",
         kind="documentation", evidence="Official release notes; no firmware binary link", source="https://faq.wiimhome.com/en/support/solutions/articles/72000584412"),
]
# Exact links individually observed on the vendor's download page, not guessed versions.
for project, file in [
    ("ARYLIC_S50A","ARYLIC_S50A-0035-99e42697-20220506.mcu.bin"),
    ("ARYLIC_S50","ARYLIC_S50-0035-99e42697-20220506.mcu.bin"),
    ("ARYLIC_A30","ARYLIC_A30-0041-b8ea2564-20230619.mcu.bin"),
    ("UP2STREAM_MINI_V4","UP2STREAM_MINI_V4-0045-e48ae81c-20251127.mcu.bin"),
    ("UP2STREAM_AMP_2P1","UP2STREAM_AMP_2P1-0044-b8929039-20231129.mcu.bin"),
    ("UP2STREAM_PRO_V4","UP2STREAM_PRO_V4-0047-e48ae81c-20251127.mcu.bin"),
    ("UP2STREAM_PRO_V3","UP2STREAM_PRO_V3-0044-44b0e3c1-20230808.mcu.bin"),
    ("ARYLIC_A50N","ARYLIC_A50N-0044-88e9ccca-20240416.mcu.bin"),
    ("ARYLIC_A50S","ARYLIC_A50S-0034-85e6877a-20220428.mcu.bin"),
    ("ARYLIC_A50TE","ARYLIC_A50TE-0041-7882a285-20231125.mcu.bin"),
    ("Rakoso_SA100_V3","Rakoso_SA100_V3-0035-99e42697-20220509.mcu.bin"),
    ("RAKOSO_C650","RAKOSO_C650-0035-f3af5f53-20220511.mcu.bin"),
    ("UP2STREAM_MINI_V3","UP2STREAM_MINI_V3-0036-30cb0ae0-20220704.mcu.bin"),
    ("UP2STREAM_AMP_V3","UP2STREAM_AMP_V3-0035-99e42697-20220509.mcu.bin"),
    ("UP2STREAM_AMP_V4","UP2STREAM_AMP_V4-0036-30cb0ae0-20220702.mcu.bin"),
]:
    SOURCES.append(dict(id=project.lower(), name=project, url=f"https://ota.rakoit.com/release/{project}/{file}",
                        kind="mcu", evidence="Official MCU download link; not A31/A97 network firmware; availability unverified", source=PUBLIC_DOC))

# Fixed snapshot of the public catalog: no runtime version/identifier guessing.
for row in json.loads(Path(__file__).with_name("quasar-catalog.json").read_text()):
    platform = row["platform"]
    group = "A98" if row["soc"] == "Linkplay A98" else "Amlogic comparison" if "Amlogic" in row["soc"] else "Other comparison"
    SOURCES.append(dict(id=f"quasar-{platform}-{row['version'].rstrip('.')}", name=f"{row['device_name']} · {row['version']}",
        kind="quasar", group=group, platform=platform, release=row["version"], product=row["device_name"], soc=row["soc"],
        url=row["official_s3_url"], mirror=f"{QUASAR}/resolve/main/{row['relative_path']}",
        filename=platform+"--"+row["filename"], size=row["size"], sha256=row["sha256"],
        evidence=f"Public Quasar catalog; {row['soc']}; WMRM and WiiM Home compatibility not established",
        source=QUASAR+"/blob/main/catalog.json"))
    for file in ("manifest.json","check_updates.json"):
        rel=row["relative_path"].rsplit("/",1)[0]+"/"+file
        SOURCES.append(dict(id=f"quasar-meta-{platform}-{row['version'].rstrip('.')}-{file[:-5]}",
            name=f"{row['device_name']} · {row['version']} · {file}",kind="metadata",group=group,
            platform=platform,release=row["version"],product=row["device_name"],source=f"{QUASAR}/blob/main/{rel}",
            url=f"{QUASAR}/resolve/main/{rel}",
            filename=f"{platform}--{row['version'].rstrip('.')}--{file[:-5]}.meta.json",
            evidence="Public companion metadata from the dataset; download only, no OTA API request"))
SOURCES.append(dict(id="quasar-catalog-json",name="Quasar catalog.json (original)",kind="metadata",group="Comparison",
    url=QUASAR+"/resolve/main/catalog.json",source=QUASAR+"/blob/main/catalog.json",
    filename="quasar-catalog.meta.json",evidence="Public catalog; stored as documentation, does not authorize additional automatic URLs"))

for ident,name,url in [
    ("a98-datasheet","A98 datasheet v0.6","https://fccid.io/m/34ad35a1d3b08fb68500b907a2446add08bb9ee656bb69c93dc058adee086384.pdf"),
    ("a98-pcm5121-reference","A98x PCM5121 reference schematic","https://www.parts-express.com/pedocs/specs/321-121-Linkplay-A98-PCM5121-reference.pdf"),
    ("a98-quickstart","A98x EVB quick start","https://www.parts-express.com/pedocs/manuals/321-121-Linkplay-A98-quickstart.pdf"),
    ("a98m-datasheet","A98M series datasheet","https://device.report/m/88b1f848d6c42af1eb8db7d029dfcd726ee56c5d53c33f630ac271102dc8e2b1.pdf"),
    ("audiopro-a48-internals","Audio Pro A48 internal photographs","https://fccid.io/m/b73d59dea45bb05bb5d745c3865f0786bedd2a9b27a2a1be1ba9a601e79d834f.pdf"),
]:
    SOURCES.append(dict(id=ident,name=name,url=url,source=url,kind="document",group="Hardware evidence",
                        filename=ident+".pdf",evidence="Public PDF; preserve original, not firmware"))
for ident,name,url,extension in [
    ("a98-linkplay-photo","Linkplay A98 module image","https://images.squarespace-cdn.com/content/v1/5c5c78f092441b8ec31a847d/1624639272776-BS9DG7T2G1G1DR38S6KH/A98_V01.png","png"),
    ("a98-rakoit-photo","Rakoit A98 module image","https://www.rakoit.com/wp-content/uploads/2021/05/A98-s.jpg","jpg"),
]:
    SOURCES.append(dict(id=ident,name=name,url=url,source=url,kind="document",group="Hardware evidence",
                        filename=ident+"."+extension,evidence="Public product image; format checked on download"))

for ident, name, url, evidence in [
    ("a10wiim-notes","Audio Pro A10 MKII WiiM Edition release notes","https://faq.wiimhome.com/en/support/solutions/articles/72000636008-audiopro-a10mkii-wiim-edition-firmware-release-notes","Official notes, binary URL not established"),
    ("c10wiim-notes","Audio Pro C10 MKII WiiM Edition release notes","https://faq.wiimhome.com/en/support/solutions/articles/72000636009-audiopro-c10mkii-wiim-edition-firmware-release-notes","Official notes, binary URL not established"),
    ("quasar-catalog","Quasar public firmware dataset",QUASAR+"/blob/main/catalog.json","Catalog snapshot with 19 fixed public downloads"),
    ("cloud-ota-gva","Linkplay cloud OTA GVA","https://cloud-ota-gva.linkplay.com/","Reported Audio Pro OTA host; public file URLs not established"),
    ("a98-evb","A98 development board","https://www.audiodevelopers.com/next-generation-evaluation-boards/","Hardware/app reference, not a firmware binary"),
]:
    SOURCES.append(dict(id=ident,name=name,url=url,source=url,kind="documentation" if ident.endswith("notes") or ident=="a98-evb" else "catalog" if ident=="quasar-catalog" else "api",evidence=evidence))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def opener():
    # Ignore ambient proxies and disable redirects. TLS verification remains enabled.
    return build_opener(ProxyHandler({}), NoRedirect())

def source_by_id(ident):
    for item in SOURCES:
        if item["id"] == ident: return item
    raise ValueError("Unknown source ID")

def allowed_host(url, hosts):
    parsed=urlparse(url)
    return (parsed.scheme=="https" and parsed.hostname in hosts and not parsed.username
            and not parsed.password and parsed.port in (None,443) and not parsed.fragment)

class MirrorRedirect(HTTPRedirectHandler):
    """Only the fixed Hugging Face dataset may follow its public storage redirects."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed=urlparse(newurl)
        host=parsed.hostname or ""
        if (parsed.scheme!="https" or parsed.username or parsed.password or parsed.port not in (None,443)
            or not (host=="huggingface.co" or host.endswith(".hf.co") or host.endswith(".huggingface.co")
                    or host=="cdn-lfs.huggingface.co" or host.endswith(".xethub.hf.co"))):
            raise ValueError("Unapproved mirror redirect")
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def target_name(item):
    return item.get("filename") or urlparse(item["url"]).path.rsplit("/",1)[-1]

def file_hash(path):
    digest=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024**2),b""): digest.update(chunk)
    return digest.hexdigest()

def existing(item,directory):
    target=directory/target_name(item)
    if not target.is_file() or target.is_symlink(): return None
    if item.get("sha256"):
        expected=item["sha256"]
    else:
        receipt=target.with_name(target.name+".json")
        if not receipt.is_file() or receipt.is_symlink(): return None
        meta=json.loads(receipt.read_text())
        if meta.get("url")!=item["url"]: return None
        expected=meta.get("sha256")
    if target.stat().st_size != item.get("size",target.stat().st_size) or file_hash(target)!=expected:
        raise ValueError("Existing file does not match expected SHA-256; preserving it")
    return {"status":"exists","size":target.stat().st_size,"sha256":expected}

def download(item, directory, mirror=False):
    if item["kind"] not in DOWNLOAD_KINDS or item not in SOURCES:
        raise ValueError("Only curated public file links can be downloaded")
    use_mirror=mirror and item["kind"]=="quasar"
    url=item["mirror"] if use_mirror else item["url"]
    name=target_name(item)
    if (not allowed_host(url,{"ota.rakoit.com","rlsd.linkplay.co","quasar.s3.yandex.net","huggingface.co",
                     "fccid.io","www.parts-express.com","device.report","images.squarespace-cdn.com","www.rakoit.com"}) or urlparse(url).query
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,220}",name)):
        raise ValueError("Unapproved URL")
    directory.mkdir(parents=True, exist_ok=True)
    target=directory/name
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"Already present: {name}; will not overwrite")
    digest=hashlib.sha256(); count=0; deadline=time.monotonic()+1200
    limit=item.get("size",1024**2 if item["kind"]=="metadata" else 32*1024**2 if item["kind"]=="document" else MAX_DOWNLOAD)
    if not 0<limit<=MAX_DOWNLOAD: raise ValueError("Unapproved file size")
    fd, temp = tempfile.mkstemp(prefix=".download-",suffix=".part",dir=directory)
    try:
        client=build_opener(ProxyHandler({}),MirrorRedirect()) if use_mirror or item["kind"]=="metadata" else opener()
        with os.fdopen(fd,"wb") as out, client.open(Request(url, headers={"User-Agent":"OpenLinkplay-Lab/0.3.1","Accept-Encoding":"identity"}),timeout=30) as response:
            if response.status != 200: raise ValueError(f"Unexpected HTTP status {response.status}")
            content_type=response.headers.get("Content-Type","").lower()
            if "html" in content_type or "xml" in content_type or ("json" in content_type and item["kind"]!="metadata"):
                raise ValueError("Server returned a document/error page rather than expected binary")
            length=response.headers.get("Content-Length")
            if length and not 0 < int(length) <= limit: raise ValueError("Download too large or empty")
            while True:
                block=response.read(65536)
                if not block: break
                count+=len(block)
                if count>limit or time.monotonic()>deadline: raise ValueError("Download limit exceeded")
                if count==len(block) and (block.lstrip().startswith(b"<") or (item["kind"]!="metadata" and block.lstrip().startswith(b"{"))):
                    raise ValueError("Unexpected document response")
                if count==len(block) and item["kind"]=="document":
                    expected_magic={".pdf":b"%PDF-",".png":b"\x89PNG\r\n\x1a\n",".jpg":b"\xff\xd8\xff"}[Path(name).suffix]
                    if not block.startswith(expected_magic): raise ValueError("Unexpected document/image format")
                if count==len(block) and item["kind"]=="package" and not block.startswith(b"PK\x03\x04"):
                    raise ValueError("Expected ZIP package")
                out.write(block);digest.update(block)
            if count==0 or (length and count!=int(length)) or (item.get("size") and count!=item["size"]):
                raise ValueError("Incomplete or unexpected download size")
            actual=digest.hexdigest()
            if item.get("sha256") and actual!=item["sha256"]:
                raise ValueError("SHA-256 mismatch; file not imported")
            out.flush();os.fchmod(out.fileno(),0o644);os.fsync(out.fileno())
        if item["kind"]=="metadata":
            parsed_meta=json.loads(Path(temp).read_text())
            if not isinstance(parsed_meta,(dict,list)): raise ValueError("Expected JSON object or array")
        os.link(temp,target)
        receipt={"id":item["id"],"url":item["url"],"download_url":url,"source":item["source"],
                 "sha256":actual,"size":count,"kind":item["kind"],"platform":item.get("platform"),
                 "product":item.get("product"),"release":item.get("release"),"soc":item.get("soc"),
                 "verified_against_catalog":bool(item.get("sha256"))}
        with target.with_name(name+".json").open("x") as f: json.dump(receipt,f,indent=2)
        return {"status":"downloaded",**receipt}
    finally:
        Path(temp).unlink(missing_ok=True)

def selected(ident):
    if ident=="all": return SOURCES
    if ident=="quasar": return [x for x in SOURCES if x["kind"] in {"quasar","metadata"}]
    if ident=="a98": return [x for x in SOURCES if x.get("group")=="A98"]
    if ident=="docs": return [x for x in SOURCES if x["kind"]=="document"]
    return [source_by_id(ident)]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list","probe","download"])
    parser.add_argument("id",nargs="?",default="all")
    parser.add_argument("--directory",type=Path,default=Path("/imports"))
    parser.add_argument("--mirror",action="store_true",help="Use the explicitly published Quasar HF mirror instead of Yandex S3")
    args=parser.parse_args()
    items=selected(args.id)
    if args.action=="list":
        print(json.dumps(items,indent=2));return
    if args.action=="download":
        items=[x for x in items if x["kind"] in DOWNLOAD_KINDS]
        if not items: parser.error("No public direct file link in selection")
    errors=0
    for i,item in enumerate(items,1):
        try:
            if args.action=="probe":
                with opener().open(Request(item["url"],method="HEAD"),timeout=10) as r:
                    result={"status":r.status,"size":r.headers.get("Content-Length"),"content_type":r.headers.get("Content-Type")}
            else:
                result=existing(item,args.directory) or download(item,args.directory,args.mirror)
            print(json.dumps({"id":item["id"],"progress":f"{i}/{len(items)}",**result}),flush=True)
        except Exception as exc:
            errors+=1
            print(json.dumps({"id":item["id"],"progress":f"{i}/{len(items)}","error":str(exc)}),flush=True)
    print(json.dumps({"total":len(items),"errors":errors,"finished":True}),flush=True)
    if errors: raise SystemExit(1)

if __name__=="__main__":main()
