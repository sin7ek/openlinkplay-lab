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
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

PUBLIC_DOC = "https://developer.arylic.com/firmware/"
EE = "https://community.ee.co.uk/t5/Archived-Posts/Connecting-4GEE-wifi-to-Audio-Pro-and-Spotify-connect/td-p/1028170/page/2"
MAX_DOWNLOAD = 128 * 1024**2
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

def download(item, directory):
    if item["kind"] not in ("package","mcu") or item not in SOURCES:
        raise ValueError("Only curated public file links can be downloaded")
    parsed = urlparse(item["url"])
    name = parsed.path.rsplit("/", 1)[-1]
    if parsed.scheme != "https" or parsed.hostname not in ("ota.rakoit.com","rlsd.linkplay.co") or parsed.query or parsed.fragment or not re.fullmatch(r"[A-Za-z0-9._-]{1,220}",name):
        raise ValueError("Unapproved URL")
    directory.mkdir(parents=True, exist_ok=True)
    target=directory/name
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"Already present: {name}; will not overwrite")
    digest=hashlib.sha256(); count=0; deadline=time.monotonic()+300
    fd, temp = tempfile.mkstemp(prefix=".download-",suffix=".part",dir=directory)
    try:
        with os.fdopen(fd,"wb") as out, opener().open(Request(item["url"], headers={"User-Agent":"OpenLinkplay-Lab/0.2.0"}),timeout=15) as response:
            if response.status != 200: raise ValueError(f"Unexpected HTTP status {response.status}")
            content_type=response.headers.get("Content-Type","").lower()
            if "html" in content_type or "json" in content_type or "xml" in content_type:
                raise ValueError("Server returned a document, not a firmware file")
            length=response.headers.get("Content-Length")
            if length and not 0 < int(length) <= MAX_DOWNLOAD: raise ValueError("Download too large or empty")
            while True:
                block=response.read(65536)
                if not block: break
                count+=len(block)
                if count>MAX_DOWNLOAD or time.monotonic()>deadline: raise ValueError("Download limit exceeded")
                if count==len(block) and block.lstrip().startswith((b"<",b"{")):
                    raise ValueError("Document response, not firmware")
                if count==len(block) and item["kind"]=="package" and not block.startswith(b"PK\x03\x04"):
                    raise ValueError("Expected ZIP package")
                out.write(block);digest.update(block)
            if count==0 or (length and count!=int(length)): raise ValueError("Incomplete download")
            out.flush();os.fchmod(out.fileno(),0o644);os.fsync(out.fileno())
        # Publish only a completed immutable file, and never replace an existing object.
        os.link(temp,target)
        receipt={"url":item["url"],"source":item["source"],"sha256":digest.hexdigest(),"size":count}
        with target.with_name(name+".json").open("x") as f: json.dump(receipt,f,indent=2)
        return receipt
    finally:
        Path(temp).unlink(missing_ok=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list","probe","download"])
    parser.add_argument("id",nargs="?",default="all")
    parser.add_argument("--directory",type=Path,default=Path("/imports"))
    args=parser.parse_args()
    items=SOURCES if args.id=="all" else [source_by_id(args.id)]
    if args.action=="list":
        print(json.dumps(items,indent=2));return
    errors=0
    for item in items:
        try:
            if args.action=="probe":
                with opener().open(Request(item["url"],method="HEAD"),timeout=10) as r:
                    result={"status":r.status,"size":r.headers.get("Content-Length"),"content_type":r.headers.get("Content-Type")}
            else:
                if item["kind"] not in ("mcu","package"): continue
                result=download(item,args.directory)
            print(json.dumps({"id":item["id"],**result}),flush=True)
        except Exception as exc:
            errors+=1
            print(json.dumps({"id":item["id"],"error":str(exc)}),flush=True)
    if errors: raise SystemExit(1)

if __name__=="__main__":main()
