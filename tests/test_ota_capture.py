import hashlib
import io
import json
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import ota_capture as cap
import ota_monitor as m
from test_monitor import packet, pcap

PUBLIC="https://rlsd.linkplay.co/fw/stable/a98/firmware.zip"
HTTP="http://s000.linkplay.com:8020/fw/device/image.zip"
IP=m.IPS[4]

def request(path=b"/fw/device/image.zip",host=b"s000.linkplay.com:8020"):
    return b"GET "+path+b" HTTP/1.1\r\nHost: "+host+b"\r\n\r\n"

class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.patcher=patch.object(m,"DB",self.root/"monitor.sqlite")
        self.patcher.start();self.addCleanup(self.patcher.stop)

    def test_exact_urls_and_redaction(self):
        self.assertEqual(cap.safe_url(PUBLIC),PUBLIC)
        self.assertEqual(cap.safe_url(HTTP),HTTP)
        for url in (PUBLIC+"?token=SECRET",PUBLIC+"#", "https://user:pass@rlsd.linkplay.co/a.zip",
                    "https://rlsd.linkplay.co.evil.example/a.zip","http://127.0.0.1/a.zip",
                    "https://rlsd.linkplay.co:4443/fw.zip","https://rlsd.linkplay.co/../fw.zip",
                    "https://rlsd.linkplay.co/token/SECRET/fw.zip","https://rlsd.linkplay.co/fw/%2e%2e/a.zip",
                    "https://rlsd.linkplay.co/fw/audio.mp3","https://rlsd.linkplay.co/fw/bad",
                    "https://rlsd.linkplay.co/fw/"+"x"*55+"/a.zip"):
            self.assertIsNone(cap.safe_url(url),url)
        raw=(f"url={PUBLIC}\nurl={PUBLIC}?token=SECRET\n{HTTP}\nhttps://unknown.example/x.zip").encode()
        self.assertEqual(set(cap.log_urls(raw)),{PUBLIC,HTTP})
        self.assertEqual(cap.http_url(request(),8020),HTTP)
        self.assertIsNone(cap.http_url(request(path=b"/fw/device/image.zip?token=SECRET"),8020))
        self.assertIsNone(cap.http_url(request().replace(b"\r\n\r\n",b"\r\nCookie: SECRET\r\n\r\n"),8020))
        self.assertEqual(cap.device_urls({"imgList":[{"imgUrl":PUBLIC},{"imgUrl":PUBLIC+"?secret=SECRET"}],"private":HTTP}),[PUBLIC])

    def test_http_candidate_without_raw_and_timeline(self):
        frames=[packet(proto=6,dport=8020,payload=request()),packet(proto=6,dport=8020,payload=request(path=b"/fw/a.zip?secret=SECRET"))]
        self.assertEqual(m.observe(pcap(frames)),2)
        r=m.report()
        self.assertEqual(len(r["url_candidates"]),1)
        self.assertEqual(r["url_candidates"][0]["url"],HTTP)
        self.assertNotIn("SECRET",json.dumps(r))
        self.assertFalse(cap.directory(m.DB).exists())
        self.assertTrue(any(x["event"]=="OTA/CDN connection observed" for x in r["timeline"]))
        self.assertTrue(any(x["event"]=="File URL candidate" for x in r["timeline"]))

    def test_capture_is_opt_in_scoped_and_preserves_wire_length(self):
        stamp=int(time.time())
        with m.connect() as c:id=cap.arm(c,m.DB,IP,10,stamp)
        selected=packet(proto=6,dport=8020,payload=request())
        other_device=packet(src=(192,168,1,135),proto=6,dport=8020,payload=request())
        noise=packet(proto=6,dport=80,sport=55124,payload=request(host=b"firehose.ap-southeast-1.amazonaws.com"))
        inbound=packet(src=(8,8,8,8),dst=(192,168,1,134),sport=8020,dport=55123,proto=6,payload=b"synthetic firmware")
        stream=pcap([selected,other_device,noise,inbound])
        m.observe(stream,live=True,session="test")
        path=cap.pcap_path(m.DB,id)
        self.assertTrue(path.is_file())
        with path.open("rb") as f:actual=list(m.packets(f))
        self.assertEqual([x[1] for x in actual],[selected,inbound])
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        self.assertFalse(m.report()["capture_windows"][0]["observer_ready"])
        self.assertEqual(m.report()["capture_windows"][0]["packets"],2)
        self.assertNotIn("synthetic firmware",json.dumps(m.report()))
        # resume uses actual record counts, not stale DB counters.
        self.assertEqual(cap.inspect_pcap(path),(path.stat().st_size,2,0))
        with m.connect() as c:
            cap.stop(c)
        with m.connect() as c:
            b=cap.Burst(m.DB);b.sync(c,stamp);b.close()
            cap.purge(c,m.DB,id)
        self.assertFalse(path.exists())

    def test_limits_expiry_and_offline(self):
        now=int(time.time())
        with m.connect() as c:id=cap.arm(c,m.DB,IP,1,now)
        with self.assertRaises(ValueError):
            with m.connect() as c:cap.arm(c,m.DB,m.IPS[0],1,now)
        f=packet(proto=6,dport=8020,payload=request())
        m.observe(pcap([f])) # offline import never creates raw file
        self.assertFalse(cap.pcap_path(m.DB,id).exists())
        with patch.object(cap,"MAX_CAPTURE",len(f)+40):
            with m.connect() as c:
                b=cap.Burst(m.DB);b.sync(c,now)
                b.record(now,123,f,len(f)+10,IP,"s000.linkplay.com",now)
                b.record(now,124,f,len(f),IP,"s000.linkplay.com",now)
                b.sync(c,now);b.close()
        r=m.report()["capture_windows"][0]
        self.assertEqual(r["state"],"limit")
        self.assertEqual(r["truncated"],1)
        self.assertEqual(r["bytes"],len(f)+40)
        with m.connect() as c:id2=cap.arm(c,m.DB,IP,1,now)
        with m.connect() as c:
            b=cap.Burst(m.DB);b.sync(c,now+61)
            b.record(now+61,0,f,len(f),IP,"s000.linkplay.com",now+61)
            b.close()
        self.assertFalse(cap.pcap_path(m.DB,id2).exists())
        self.assertEqual(cap.inspect_pcap(cap.pcap_path(m.DB,id))[2],1)

    def test_prefix_reassembly(self):
        p=m.Prefixes();payload=request();flow=(IP,"8.8.8.8",1234,8020)
        cut=18
        self.assertIsNone(p.feed(flow,(100,payload[:cut],8020),0))
        # fully duplicated first segment
        self.assertIsNone(p.feed(flow,(100,payload[:cut],8020),1))
        names,url=p.feed(flow,(100+cut,payload[cut:],8020),2)
        self.assertEqual(names,[("s000.linkplay.com","http-host")]);self.assertEqual(url,HTTP)
        self.assertFalse(p.pending)

    def test_tls_prefix_and_cdn_classification(self):
        name=b"assets.cloudfront.net"
        names=b"\0"+struct.pack("!H",len(name))+name
        ext=struct.pack("!HHH",0,len(names)+2,len(names))+names
        body=b"\x03\x03"+b"\0"*32+b"\0\0\x02\x13\x01\x01\0"+struct.pack("!H",len(ext))+ext
        hs=b"\x01"+len(body).to_bytes(3,"big")+body
        tls=b"\x16\x03\x01"+len(hs).to_bytes(2,"big")+hs
        p=m.Prefixes();flow=(IP,"8.8.8.8",1234,443)
        self.assertIsNone(p.feed(flow,(100,tls[:45],443),0))
        self.assertEqual(p.feed(flow,(145,tls[45:],443),1),([("assets.cloudfront.net","tls-sni")],None))
        self.assertTrue(cap.capture_host("bucket.s3.eu-west-1.amazonaws.com"))
        self.assertFalse(cap.capture_host("firehose.ap-southeast-1.amazonaws.com"))
        self.assertFalse(cap.capture_host("fake.cloudfront.net.evil.example"))

    def test_total_capture_quota(self):
        folder=cap.directory(m.DB);folder.mkdir()
        with (folder/("a"*32+".pcap")).open("wb") as f:f.truncate(cap.TOTAL_CAPTURE-cap.MAX_CAPTURE+1)
        with self.assertRaises(ValueError):
            with m.connect() as c:cap.arm(c,m.DB,IP,10)

    def test_api_lead_is_separate_from_device_data(self):
        def reply(ip,port,cmd):
            if cmd=="getStatusEx":return {"firmware":"5.2.1","project":"WiiM_Pro"}
            if cmd=="getMvRemoteUpdateDeviceOtaInfo":return {"fwVersion":"5.2.2","imgList":[{"imgName":"kernel","imgUrl":PUBLIC},{"imgUrl":PUBLIC+"?token=SECRET"}]}
            return "0"
        with patch.object(m,"status_request",side_effect=reply):r=m.poll_device(IP)
        self.assertEqual(r["url_candidates"],[PUBLIC])
        self.assertNotIn("SECRET",json.dumps(r))
        with m.connect() as c:m.store_device(c,r,int(time.time()))
        self.assertEqual(m.report()["url_candidates"][0]["evidence"],"device-ota-info")

    def test_public_dns_no_private_addresses(self):
        answers=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))]
        with patch.object(cap.socket,"getaddrinfo",return_value=answers):
            with self.assertRaises(ValueError):cap.public_connection(cap.urlsplit(PUBLIC))

    def test_download_bound_signature_no_overwrite_no_redirect(self):
        row={"id":"a"*32,"url":PUBLIC,"evidence":"owner-log"}
        payload=b"LPF2"+b"synthetic binary"*100
        class Response(io.BytesIO):
            def __init__(self,data,status=200,ct="application/octet-stream"):
                super().__init__(data);self.status=status;self.ct=ct
            def getheader(self,k,default=None):
                return {"Content-Type":self.ct,"Content-Length":str(len(self.getvalue()))}.get(k,default)
        folder=self.root/"imports"
        with patch.object(cap,"public_connection") as connect:
            conn=connect.return_value
            conn.getresponse.return_value=Response(b"redirect",302)
            with self.assertRaises(ValueError):cap.download(row,folder)
            self.assertEqual(list(folder.iterdir()),[])
            conn.getresponse.return_value=Response(b"<html>not available</html>",200,"text/html")
            with self.assertRaises(ValueError):cap.download(row,folder)
            self.assertEqual(list(folder.iterdir()),[])
            conn.getresponse.return_value=Response(payload)
            result=cap.download(row,folder)
            self.assertEqual(result["sha256"],hashlib.sha256(payload).hexdigest())
            self.assertFalse(result["verified_against_catalog"])
            self.assertTrue((folder/result["file"]).is_file())
            with self.assertRaises(FileExistsError):cap.download(row,folder)
            self.assertEqual(conn.request.call_count,3)
            row["url"]=HTTP
            with self.assertRaises(ValueError):cap.download(row,folder)
