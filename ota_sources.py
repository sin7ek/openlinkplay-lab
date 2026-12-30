"""One-shot discovery of documented public archive endpoints, no device impersonation."""
import json
import re
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request
from ota import opener

EE="https://community.ee.co.uk/t5/Archived-Posts/Connecting-4GEE-wifi-to-Audio-Pro-and-Spotify-connect/td-p/1028170/page/2"
LEGACY="https://github.com/hn/Jan21493_Linkplay/blob/main/Downgrade.md"
HOME="https://community.home-assistant.io/t/linkplay-integration/33878/393"
AUDIOPRO="https://github.com/home-assistant/core/issues/126172"
LIMIT=1024*1024

def source(id,name,url,kind,prior,evidence,method="GET"):
    return dict(id=id,name=name,url=url,kind=kind,prior=prior,source=evidence,method=method)

ARCHIVES=[
 source("legacy-s3","Legacy S3 (production)","https://otasilence.s3.amazonaws.com/wifi_audio_image/products.xml","catalog","Production mirror mostly complete; one known MCU 403",LEGACY),
 source("legacy-7688-s000","Legacy 7688 · s000","http://s000.linkplay.com:8020/wifi_audio_image_7688/products.xml","catalog","Historical reference; NOT established as mirrored in otasilence bucket",LEGACY),
 source("legacy-7688-s001","Legacy 7688 · s001","http://s001.linkplay.com:8020/wifi_audio_image_7688/products.xml","catalog","Previously working catalog reported in 2021; not harvested",HOME),
 source("legacy-s011-mcu","Legacy s011 MCU file","http://s011.linkplay.com:8020/wifi_audio_image_mcu/HMDX_W3111/smv15-304-W3111-V0.1.75.MVA.V2mcu.bin","file","Exact production manifest reference from local archive; separate host",LEGACY,"HEAD"),
 source("legacy-redirect","Legacy redirect","https://old-ota-redirect.linkplay.co/wifi_audio_image/products.xml","catalog","Previously HTTP 504",LEGACY),
 source("legacy-redirect-7688","Legacy 7688 redirect","http://old-ota-redirect.linkplay.co/wifi_audio_image_7688/","catalog","Publicly referenced directory; reachability unknown",LEGACY),
 source("legacy-awsota","awsota legacy","https://awsota.linkplay.com/wifi_audio_image/products.xml","catalog","DNS failed previously; some old manifest keys already in S3",LEGACY),
 source("legacy-silence-v2","silenceota legacy v2","http://silenceota.linkplay.com/wifi_audio_image_v2/products.xml","catalog","Old DNS failed; production v2 already mirrored in S3",LEGACY),
 source("rakoit-legacy","Rakoit legacy manifest","http://ota.rakoit.com/release/RP0011_WB60/product.xml","catalog","Published manifest URL; other Rakoit project paths gave 404",LEGACY),
 source("rakoit-third-fosi","Rakoit third-party Fosi T10 manifest","http://ota.rakoit.com/third/Fosi_Audio_T10/product.xml","catalog","Published 2023 third-party manifest; availability unknown","https://forum.arylic.com/t/question-about-non-arylic-product/617?page=4"),
 source("uyesee-legacy","Uyesee manifest","http://ota.uyesee.com/wifi_audio_image/NDGb8Hj8vnGLgieVhMiU2Z/product.xml","catalog","Owner-observed old manifest; DNS failed","https://otasilence.s3.amazonaws.com/wifi_audio_image/products.xml"),
 source("rlsd-root","Linkplay release CDN","https://rlsd.linkplay.co/","endpoint","Exact 2021 Audio Pro package published; root listing unknown",EE),
 source("rlsd-audiopro","Audio Pro release file (2021)","https://rlsd.linkplay.co/fw/stable-wiimu-4.2/a28audiopro/20210308-171244-4.2.9408-r73DBhfQzk/release/a28audiopro_uImage_4.2.9408-20210308-171244.zip","file","Public exact package; import status in OTA & imports",EE,"HEAD"),
 source("china-s3-list","Linkplay China S3","https://linkplay.s3.cn-north-1.amazonaws.com.cn/?list-type=2&max-keys=100","catalog","Bucket from publicly published Audio Pro update-tool URL; public first-page listing unverified",EE),
 source("china-s3-tool","Audio Pro update tool (China S3)","https://linkplay.s3.cn-north-1.amazonaws.com.cn/update+tool.zip","file","Exact public update-tool link; not a firmware binary",EE,"HEAD"),
 source("wiimhome-ota","WiiM OTA","https://wiimhome-ota.linkplay.com/","api","Owner-observed JSON requiring IDs; no public catalog","https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
 source("wiimhome-ota-eu","WiiM OTA EU","https://wiimhome-ota-eu.linkplay.com/","api","Same API response from owner; no public catalog","https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
 source("ota-linkplay","Linkplay OTA","https://ota.linkplay.com/","api","Owner-observed DNS; no public catalog established",LEGACY),
 source("ota-app","Linkplay app OTA","https://ota-app.linkplay.com/","api","Owner-observed JSON requiring IDs","https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
 source("cloud-api","Linkplay cloud API","https://cloud-api.linkplay.com/","api","Previously HTTP 403; not a public catalog","https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
 source("wiimhome-ota-gva","WiiM OTA GVA","https://wiimhome-ota-gva.linkplay.com/","api","Owner-observed DNS and TLS SNI from WiiM Ultra and Pro; no public package URL confirmed","https://faq.wiimhome.com/en/support/solutions/articles/72000528782"),
 source("cloud-ota-gva","Audio Pro cloud OTA GVA","https://cloud-ota-gva.linkplay.com/","api","Audio Pro C5 MkII DNS evidence; public file URL unknown",AUDIOPRO),
]

class Links(HTMLParser):
    def __init__(self):super().__init__();self.count=0
    def handle_starttag(self,tag,attrs):
        if tag=="a" and any(k=="href" and v for k,v in attrs):self.count+=1

def classify(body):
    if not body:return {"format":"empty"}
    if b"<!DOCTYPE" not in body.upper() and b"<!ENTITY" not in body.upper():
        try:
            root=ET.fromstring(body)
            tag=root.tag.split("}")[-1]
            if tag=="ListBucketResult":
                ns={"s":"http://s3.amazonaws.com/doc/2006-03-01/"}
                keys=[n.text or "" for n in root.findall("s:Contents/s:Key",ns)]
                # Provide public first page only; no automatic continuation.
                return {"format":"s3-list","entries":len(keys),"truncated":root.findtext("s:IsTruncated",namespaces=ns)=="true",
                        "keys":[k[:300] for k in keys[:100] if all(ch.isprintable() for ch in k)]}
            if tag=="productList":return {"format":"product-list","entries":len(root.findall("product"))}
            if tag=="product":return {"format":"product-manifest"}
            return {"format":"xml-other"}
        except ET.ParseError:pass
    try:
        d=json.loads(body)
        if isinstance(d,dict):
            # Don't persist arbitrary server data or credentials.
            code=d.get("code")
            return {"format":"json","code":str(code) if type(code) in (str,int) and re.fullmatch(r"-?[0-9]{1,8}",str(code)) else None,
                    "requires_ids":bool(isinstance(d.get("message"),str) and "appid or projectid" in d["message"].lower())}
        return {"format":"json"}
    except (ValueError,UnicodeError):pass
    if b"<html" in body[:4096].lower() or b"<!doctype html" in body[:4096].lower():
        p=Links();p.feed(body.decode("utf-8","replace"));return {"format":"html","links":p.count}
    return {"format":"other"}

def probe(item):
    if item not in ARCHIVES:raise ValueError("Only fixed documented sources")
    req=Request(item["url"],method=item["method"],headers={"User-Agent":"OpenLinkplay-Lab/0.3.7","Accept-Encoding":"identity"})
    result={"id":item["id"],"method":item["method"],"url":item["url"]}
    try:
        with opener().open(req,timeout=10) as r:
            result["http_status"]=r.status
            ct=r.headers.get("Content-Type","")
            result["content_type"]=ct[:100]
            length=r.headers.get("Content-Length")
            if length and length.isdigit():result["size"]=int(length)
            if item["method"]=="GET":
                data=r.read(LIMIT+1)
                result.update(classify(data) if len(data)<=LIMIT else {"format":"over-limit"})
            else:result["format"]="head-only"
    except HTTPError as exc:
        result.update(http_status=exc.code,format="http-error")
        # No following redirects or retrying access denied.
    except (OSError,ValueError) as exc:
        result.update(format="unreachable",error=type(exc).__name__)
    return result

def probe_all():
    from ota_monitor import connect
    for item in ARCHIVES:
        r=probe(item)
        with connect() as c:
            c.execute("INSERT INTO probes VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET time=excluded.time,data=excluded.data",
                      (item["id"],int(time.time()),json.dumps(r,ensure_ascii=True)))
        print(json.dumps(r,ensure_ascii=True),flush=True)
        time.sleep(.5)
