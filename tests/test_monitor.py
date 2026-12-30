import io
import os
import threading
import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import ota_monitor as m
import ota_sources as s

def packet(src=(192,168,1,134),dst=(8,8,8,8),sport=55123,dport=53,payload=b"",proto=17):
    if proto==17:transport=struct.pack("!HHHH",sport,dport,8+len(payload),0)+payload
    else:transport=struct.pack("!HHIIBBHHH",sport,dport,0,0,0x50,0x18,0,0,0)+payload
    return b"\0"*12+b"\x08\x00"+struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(transport),0,0,64,proto,0,bytes(src),bytes(dst))+transport

def pcap(frames):
    data=bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,4096,1))
    for f in frames:data.extend(struct.pack("<IIII",int(time.time()),0,len(f),len(f))+f)
    return io.BytesIO(data)

def dns(h):
    labels=b"".join(bytes([len(x)])+x.encode() for x in h.split("."))
    return struct.pack("!6H",1,0x100,1,0,0,0)+labels+b"\0\0\1\0\1"

class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.patcher=patch.object(m,"DB",Path(self.temp.name)/"monitor.sqlite")
        self.patcher.start();self.addCleanup(self.patcher.stop)

    def test_device_scope_and_read_only(self):
        self.assertEqual(len(m.IPS),8)
        for ip,port,cmd in [("192.168.1.138",443,"getStatusEx"),(m.IPS[0],22,"getStatusEx"),(m.IPS[0],443,"SetUpdateServer:x")]:
            with self.assertRaises(ValueError):m.status_request(ip,port,cmd)
        def reply(ip,port,cmd):
            if cmd=="getStatusEx":
                return {"firmware":"5.2.836052","project":"WiiM_Ultra","priv_prj":"WiiM_Ultra",
                        "wmrm_version":"4.3","wmrm_sub_ver":7,"uuid":"PRIVATE","MAC":"PRIVATE","uart_pass_port":"0"}
            if cmd=="getMvRemoteUpdateStatus":return "50"
            if cmd=="getMvRemoteUpdateDeviceOtaInfo":return {"fwVersion":"5.2.836053","imgList":[{"imgName":"kernel","imgVersion":"1","url":"PRIVATE"}]}
            return "https://wiimhome-ota.linkplay.com/path?token=PRIVATE"
        with patch.object(m,"status_request",side_effect=reply):
            r=m.poll_device(m.IPS[0])
        self.assertEqual(r["data"]["project"],"WiiM_Ultra")
        self.assertEqual(r["data"]["update_server"],"wiimhome-ota.linkplay.com")
        self.assertNotIn("PRIVATE",json.dumps(r))
        with m.connect() as c:
            m.store_device(c,r,1)
            r["data"]["firmware"]="5.2.836053"
            m.store_device(c,r,2)
            m.store_device(c,{"ip":m.IPS[0],"status":"unreachable / unsupported","data":{}},3)
        obj=m.report()
        self.assertEqual(obj["devices"][0]["last_seen"],2)
        self.assertEqual(obj["devices"][0]["data"]["firmware"],"5.2.836053")
        self.assertTrue(any(x["old"]=="5.2.836052" and x["new"]=="5.2.836053" for x in obj["changes"]))

    def test_passive_packets_scope_and_privacy(self):
        frames=[
            packet(payload=dns("wiimhome-ota.linkplay.com")),
            packet(src=(192,168,1,129),payload=dns("wiimhome-ota.linkplay.com")),
            packet(payload=dns("unrelated.example.com")),
            packet(proto=6,dport=80,payload=b"GET /private?token=secret HTTP/1.1\r\nHost: s000.linkplay.com:8020\r\nCookie: secret\r\n\r\n"),
            packet(proto=6,dport=443,dst=(192,168,1,50),payload=b"private"),
        ]
        self.assertEqual(m.observe(pcap(frames)),3)
        r=m.report()
        self.assertEqual({x["host"] for x in r["hosts"]},{"s000.linkplay.com","wiimhome-ota.linkplay.com"})
        self.assertNotIn("secret",json.dumps(r))
        self.assertTrue(all(x["ip"]=="192.168.1.134" for x in r["hosts"]))
        self.assertEqual(sum(x["packets"] for x in r["traffic"]),3)
        with self.assertRaises(ValueError):m.observe(io.BytesIO(b"garbage"))

    def test_server_traffic_only_after_explicit_host(self):
        host="wiimhome-ota-gva.linkplay.com"
        incoming=lambda payload:packet(src=(8,8,8,8),dst=(192,168,1,134),sport=80,dport=55123,proto=6,payload=payload)
        frames=[
            packet(payload=dns(host)),
            incoming(b"before host"),
            packet(proto=6,dport=80,payload=("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n").encode()),
            incoming(b"after host"),
            # Same remote IP, different connection: not associated.
            packet(src=(8,8,8,8),dst=(192,168,1,134),sport=80,dport=55124,proto=6,payload=b"other"),
        ]
        m.observe(pcap(frames))
        result=m.report()
        labeled=[r for r in result["server_traffic"] if r["direction"]=="in"]
        self.assertEqual(len(labeled),1)
        self.assertEqual(labeled[0]["packets"],1)
        self.assertEqual(labeled[0]["host"],host)
        self.assertEqual(labeled[0]["bytes"],40+len(b"after host"))
        self.assertTrue(result["discovered_sources"][0]["known"])
        self.assertEqual(result["capture_health"]["status"],"not_started")
        with m.connect() as c:
            c.execute("UPDATE server_traffic SET bytes=? WHERE direction='in'",(m.TRANSFER_THRESHOLD,))
        self.assertEqual(len(m.report()["transfer_candidates"]),1)

    def test_heartbeat_on_idle_and_exit(self):
        reader,writer=os.pipe()
        with os.fdopen(reader,"rb") as stream, os.fdopen(writer,"wb") as out:
            out.write(pcap([]).read());out.flush()
            with patch.object(m,"HEARTBEAT_SECONDS",0.05):
                t=threading.Thread(target=m.observe,args=(stream,True,"new-session"))
                t.start()
                try:
                    deadline=time.monotonic()+3
                    while time.monotonic()<deadline and not m.capture_check("new-session"):
                        time.sleep(.02)
                    self.assertTrue(m.capture_check("new-session"))
                    self.assertFalse(m.capture_check("old-session"))
                    self.assertEqual(m.report()["capture_health"]["status"],"quiet")
                    with m.connect() as c:m.meta(c,"observer_heartbeat",1)
                    deadline=time.monotonic()+3
                    while time.monotonic()<deadline and not m.capture_check("new-session"):
                        time.sleep(.02)
                    self.assertTrue(m.capture_check("new-session"))
                finally:
                    out.close();t.join(3)
            self.assertFalse(t.is_alive())
        self.assertEqual(m.report()["capture_health"]["status"],"stopped")
        self.assertFalse(m.capture_check("new-session"))

    def test_stale_health_and_api_diagnostics(self):
        self.assertEqual(m.capture_health({"observer_heartbeat":"1","observer_state":"running"},1000)["status"],"stale")
        from urllib.error import HTTPError
        def deny(ip,port,cmd):
            if port==443:raise HTTPError("https://local",403,"Forbidden",{},None)
            raise TimeoutError()
        with patch.object(m,"status_request",side_effect=deny):
            r=m.poll_device(m.IPS[-2])
        self.assertEqual(r["data"]["api_attempts"][0],{"port":443,"result":"HTTP 403"})
        self.assertEqual(len(r["data"]["api_attempts"]),len(m.API_PORTS))
        with m.connect() as c:m.store_device(c,r,123)
        self.assertEqual(m.report()["devices"][0]["data"]["api_attempts"],r["data"]["api_attempts"])

    def test_existing_database_before_migration(self):
        import sqlite3
        with sqlite3.connect(m.DB) as c:
            c.executescript(m.SCHEMA[:m.SCHEMA.index("CREATE TABLE IF NOT EXISTS server_traffic")]+m.SCHEMA[m.SCHEMA.index("CREATE TABLE IF NOT EXISTS probes"):])
        self.assertEqual(m.report()["server_traffic"],[])
        with m.connect() as c:
            self.assertTrue(c.execute("SELECT 1 FROM sqlite_master WHERE name='server_traffic'").fetchone())

    def test_tls_sni(self):
        name=b"wiimhome-ota.linkplay.com"
        names=b"\0"+struct.pack("!H",len(name))+name
        ext=struct.pack("!HHH",0,len(names)+2,len(names))+names
        body=b"\x03\x03"+b"\0"*32+b"\0\0\x02\x13\x01\x01\0"+struct.pack("!H",len(ext))+ext
        hs=b"\x01"+len(body).to_bytes(3,"big")+body
        tls=b"\x16\x03\x01"+len(hs).to_bytes(2,"big")+hs
        self.assertEqual(m.tls_names(tls),[name.decode()])
        self.assertEqual(m.tls_names(tls[:-1]),[])

    def test_public_catalog_classification(self):
        self.assertEqual(s.classify(b"<productList><product/><product/></productList>"),{"format":"product-list","entries":2})
        self.assertEqual(s.classify(b'{"code":"-1","message":"appId or projectId not null","token":"secret"}'),{"format":"json","code":"-1","requires_ids":True})
        data=b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>true</IsTruncated><Contents><Key>abc</Key></Contents></ListBucketResult>'
        self.assertEqual(s.classify(data)["keys"],["abc"])
        self.assertTrue(s.classify(data)["truncated"])
        with self.assertRaises(ValueError):s.probe({"url":"https://unknown.example"})
