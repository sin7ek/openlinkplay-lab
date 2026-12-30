import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import ota_auto as auto
import ota_monitor as m
from test_monitor import packet, pcap

VENDOR="wiimhome-ota.linkplay.com"
CDN="test.cloudfront.net"

def hello(host):
    name=host.encode()
    names=b"\0"+struct.pack("!H",len(name))+name
    ext=struct.pack("!HHH",0,len(names)+2,len(names))+names
    body=b"\x03\x03"+b"\0"*32+b"\0\0\x02\x13\x01\x01\0"+struct.pack("!H",len(ext))+ext
    hs=b"\x01"+len(body).to_bytes(3,"big")+body
    return b"\x16\x03\x01"+len(hs).to_bytes(2,"big")+hs

def tcp(src, dst, sport, dport, payload=b"", flags=0x18):
    data=bytearray(packet(src=src,dst=dst,sport=sport,dport=dport,payload=payload,proto=6))
    data[47]=flags
    return bytes(data)

def session(host, port=55123, ip=(192,168,1,131), response=b"x"*1000):
    remote=(8,8,8,8)
    return [tcp(ip,remote,port,443,flags=2),tcp(remote,ip,443,port,flags=0x12),
            tcp(ip,remote,port,443,hello(host)),tcp(remote,ip,443,port,response),
            tcp(remote,ip,443,port,flags=0x11)]

class AutoTest(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        p=patch.object(m,"DB",Path(temp.name)/"monitor.sqlite")
        p.start();self.addCleanup(p.stop)

    def toggle(self, enabled=True):
        with m.connect() as c:auto.set_meta(c,"enabled",int(enabled))

    def result(self):
        return m.report()["automatic_capture"]

    def test_disabled_and_offline(self):
        with patch.object(auto,"VENDOR_THRESHOLD",500):
            m.observe(pcap(session(VENDOR)),live=True)
            self.toggle()
            m.observe(pcap(session(VENDOR)))
        self.assertFalse(auto.root_for(m.DB).exists())
        self.assertEqual(self.result()["captures"],[])

    def test_keep_large_discard_small_correlate_and_scope(self):
        self.toggle()
        vendor_small=session(VENDOR,port=55001,response=b"tiny")
        generic_other=session(CDN,port=55002,ip=(192,168,1,132))
        vendor_big=session(VENDOR,port=55003)
        cdn=session(CDN,port=55004)
        irrelevant=session("streaming.example.org",port=55005)
        outside=session(VENDOR,port=55006,ip=(192,168,1,138))
        with patch.object(auto,"VENDOR_THRESHOLD",500),patch.object(auto,"CDN_THRESHOLD",700):
            m.observe(pcap(vendor_small+generic_other+vendor_big+cdn+irrelevant+outside),live=True)
        s=self.result()
        self.assertEqual(s["discarded"],1)
        self.assertEqual(s["retained"],2)
        self.assertEqual(len(s["captures"]),2)
        self.assertEqual(len(s["flows"]),3)
        self.assertTrue(all(x["ip"]=="192.168.1.131" for x in s["flows"]))
        self.assertTrue(all(x["outgoing"]>0 for x in s["flows"]))
        self.assertFalse(list(auto.root_for(m.DB).glob("*.part")))
        for row in s["captures"]:
            p=auto.filename(m.DB,row["id"])
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertEqual(row["start_seen"],1)
            self.assertEqual(row["state"],"complete")
            with p.open("rb") as f:actual=[fr for _,fr in m.packets(f)]
            self.assertEqual(actual,cdn if row["host"]==CDN else vendor_big)
        self.assertNotIn("tiny",json.dumps(s))

    def test_only_exact_http_get_qualifies(self):
        self.toggle()
        ip=(192,168,1,131); remote=(8,8,8,8)
        f=lambda port,data:tcp(ip,remote,port,80,data)
        incoming=lambda port:tcp(remote,ip,80,port,b"x"*1000,flags=0x19)
        good=b"GET /fw/package.zip HTTP/1.1\r\nHost: rlsd.linkplay.co\r\n\r\n"
        bad=good.replace(b".zip ",b".zip?token=PRIVATE ")
        with patch.object(auto,"FILE_THRESHOLD",100):
            m.observe(pcap([f(55001,bad),incoming(55001),f(55002,good),incoming(55002)]),live=True)
        s=self.result()
        self.assertEqual(len(s["captures"]),1)
        self.assertEqual(s["captures"][0]["reason"],"explicit-file")
        self.assertNotIn("PRIVATE",json.dumps(s))
        self.assertNotIn(b"PRIVATE",auto.filename(m.DB,s["captures"][0]["id"]).read_bytes())

    def test_limits_and_expiry(self):
        self.toggle()
        with patch.object(auto,"VENDOR_THRESHOLD",500),patch.object(auto,"QUOTA",300):
            m.observe(pcap(session(VENDOR)),live=True)
        s=self.result()
        self.assertFalse(s["captures"])
        self.assertGreaterEqual(s["limited"],1)
        self.assertFalse(list(auto.root_for(m.DB).glob("*.part")))

    def test_recovery_and_disable(self):
        self.toggle()
        stamp=int(time.time())
        a=auto.AutoCapture(m.DB)
        with m.connect() as c:a.sync(c,stamp,0)
        flow=("192.168.1.131","8.8.8.8",55001,443)
        with patch.object(auto,"VENDOR_THRESHOLD",80):
            a.record(flow,"out",100,VENDOR,None,0x18,stamp,0,b"hello",5,0)
            a.record(flow,"in",100,None,None,0x18,stamp,0,b"data",4,1)
        # Disabling closes the retained file; no purging.
        self.toggle(False)
        with m.connect() as c:a.sync(c,stamp,2)
        s=self.result()
        self.assertEqual(s["captures"][0]["state"],"interrupted")
        self.assertFalse(s["enabled"])
        root=auto.root_for(m.DB)
        (root/("a"*32+".part")).write_bytes(b"unfinished")
        new=auto.AutoCapture(m.DB)
        with m.connect() as c:new.sync(c,stamp,3)
        self.assertFalse(list(root.glob("*.part")))
        self.assertEqual(len(list(root.glob("*.pcap"))),1)

    def test_cdn_without_preceding_vendor_not_retained(self):
        self.toggle()
        with patch.object(auto,"CDN_THRESHOLD",1):
            m.observe(pcap(session(CDN)),live=True)
        self.assertFalse(self.result()["captures"])

if __name__=="__main__":
    unittest.main()
