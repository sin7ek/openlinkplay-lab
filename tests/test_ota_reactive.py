import concurrent.futures
import json
import struct
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import ota_monitor as m
import ota_reactive as r
from test_monitor import packet, pcap, dns
from test_ota_auto import session

IP=m.IPS[1]
HOST="wiimhome-ota-gva.linkplay.com"
URL="https://rlsd.linkplay.co/fw/stable/a98/firmware.zip"


class FakePool:
    """Manually complete futures so scheduling is deterministic."""
    def __init__(self):self.jobs=[]
    def submit(self, fn, *args):
        f=concurrent.futures.Future()
        self.jobs.append((args, f))
        return f


class ReactiveTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p=patch.object(m,"DB",Path(tmp.name)/"monitor.sqlite")
        p.start();self.addCleanup(p.stop)

    def test_only_live_fresh_vendor_connection_triggers(self):
        m.observe(pcap(session(HOST)))
        self.assertEqual(m.report()["reactive_polling"]["windows"],[])
        traffic=[packet(payload=dns(HOST))]
        traffic+=session("test.cloudfront.net")
        traffic+=session(HOST,ip=(192,168,1,138))
        # Replay older packets as a live stream; don't schedule actual polls.
        old=bytearray(pcap(session(HOST)).getvalue())
        off=24
        while off<len(old):
            _,_,size,_=struct.unpack_from("<IIII",old,off)
            struct.pack_into("<I",old,off,int(time.time())-60)
            off+=16+size
        import io
        m.observe(io.BytesIO(old),live=True)
        m.observe(pcap(traffic),live=True)
        self.assertEqual(m.report()["reactive_polling"]["windows"],[])
        m.observe(pcap(session(HOST)+session(HOST,port=55002)),live=True)
        w=m.report()["reactive_polling"]["windows"]
        self.assertEqual(len(w),1)
        self.assertEqual(w[0]["ip"],IP)
        self.assertEqual(w[0]["host"],HOST)
        self.assertEqual(w[0]["expires"]-w[0]["created"],120)
        self.assertEqual(w[0]["attempts"],0)

    def test_atomic_cooldown_and_disable(self):
        with closing(m.connect()) as c,c:
            self.assertTrue(r.signal(c,IP,HOST,100,100))
            self.assertIsNone(r.signal(c,IP,HOST,110,110))
            self.assertIsNone(r.signal(c,IP,HOST,220,220))
            self.assertIsNone(r.signal(c,IP,"example.com",300,300))
            self.assertIsNone(r.signal(c,"192.168.1.138",HOST,300,300))
            self.assertIsNone(r.signal(c,IP,HOST,100,300))
            self.assertTrue(r.signal(c,IP,HOST,280,280))
            r.toggle(c,False)
            self.assertEqual(r.due(c,285),[])
            self.assertIsNone(r.signal(c,m.IPS[0],HOST,285,285))
            r.toggle(c,True)
            self.assertTrue(r.signal(c,m.IPS[0],HOST,285,285))

    def test_cadence_claim_limit_and_expiry(self):
        with closing(m.connect()) as c,c:
            r.signal(c,IP,HOST,100,100)
            w=r.due(c,100)[0]
            self.assertTrue(r.claim(c,w,100))
            self.assertFalse(r.claim(c,w,101))
            self.assertEqual(r.due(c,104),[])
            for t in range(105,220,5):
                self.assertEqual(len(r.due(c,t)),1)
                self.assertTrue(r.claim(c,w,t))
            self.assertEqual(r.due(c,220),[])
            r.expire(c,220)
            window=r.report(c,220)["windows"][0]
            self.assertEqual(window["attempts"],24)
            self.assertEqual(window["state"],"finished")

    def test_scheduler_priority_no_overlap_and_regular_heartbeat(self):
        pool=FakePool()
        with closing(m.connect()) as c:
            sched=m.PollScheduler(c,pool)
            sched.tick(100,0)
            self.assertEqual(len(pool.jobs),3) # reserve one slot
            with c:r.signal(c,m.IPS[4],HOST,101,101)
            sched.tick(101,1)
            self.assertEqual(len(pool.jobs),4)
            self.assertEqual(pool.jobs[-1][0],(m.IPS[4],(443,"native")))
            self.assertEqual(sched.running[m.IPS[4]][1],"reactive")
            sched.tick(107,7) # slow worker: no overlapping job for same IP
            self.assertEqual(len(pool.jobs),4)
            row={"ip":m.IPS[4],"status":"online","data":{"firmware":"4.6.new","ota_firmware":"4.6.next","ota_status_code":"10",
                "uuid":"PRIVATE","ota_images":[{"name":"moduleMulti","version":"4.6.next","url":"PRIVATE"}]},
                 "url_candidates":[URL,URL+"?token=PRIVATE"]}
            pool.jobs[-1][1].set_result(row)
            sched.tick(108,8)
            self.assertEqual(len(pool.jobs),5)
            self.assertEqual(pool.jobs[-1][0][0],m.IPS[4])
            sample=r.report(c,108)["samples"][0]
            self.assertEqual(sample["data"]["ota_firmware"],"4.6.next")
            self.assertEqual(sample["data"]["url_count"],1)
            self.assertNotIn("PRIVATE",json.dumps(sample))
            self.assertEqual(c.execute("SELECT value FROM meta WHERE key='reactive_poll_last'").fetchone()[0],"108")
            # No parallel call on the same address; stop extra scheduling and
            # finish the ordinary cycle, updating the usual poll heartbeat.
            with c:r.toggle(c,False)
            for i in range(20):
                for args,f in pool.jobs:
                    if not f.done():
                        f.set_result({"ip":args[0],"status":"online","data":{"firmware":"4.6.new"}})
                sched.tick(110+i,10+i)
                if not sched.regular_cycle:break
            self.assertFalse(sched.regular_cycle)
            self.assertTrue(c.execute("SELECT value FROM meta WHERE key='poll_last'").fetchone())

    def test_fast_reuses_fixed_backend(self):
        def reply(ip,port,cmd):
            self.assertEqual(ip,IP)
            self.assertEqual(port,443)
            self.assertIn(cmd,m.COMMANDS)
            if cmd=="getStatusEx":return {"firmware":"4.8.833748","project":"WiiM_Pro"}
            if cmd=="getMvRemoteUpdateDeviceOtaInfo":return {"fwVersion":"4.8.839548","imgList":[{"imgName":"gc4a_zip","imgUrl":URL}]}
            return "20"
        with patch.object(m,"status_request",side_effect=reply) as native:
            result=m.poll_device(IP,(443,"native"))
        self.assertEqual(native.call_count,4)
        self.assertEqual(result["data"]["ota_firmware"],"4.8.839548")
        self.assertEqual(result["url_candidates"],[URL])
        with patch.object(m,"status_request",side_effect=AssertionError("must not scan ports")),patch.object(m.ota_pywiim,"read_status",return_value={"firmware":"1.56","hardware":"A113"}) as py:
            self.assertEqual(m.poll_device(m.IPS[-2],(4443,"pywiim"))["status"],"online")
            py.assert_called_once_with(m.IPS[-2])
        with self.assertRaises(ValueError):m.poll_device(IP,(4443,"pywiim"))
        with self.assertRaises(ValueError):m.poll_device(IP,(22,"native"))

    def test_no_persistence_of_sensitive_url_in_history(self):
        with closing(m.connect()) as c,c:
            r.signal(c,IP,HOST,100,100)
            w=r.due(c,100)[0]
            r.claim(c,w,100)
            r.complete(c,w,{"ip":IP,"status":"online","data":{"firmware":"4.8.1","password":"PRIVATE","raw":"PRIVATE"},
                          "url_candidates":[URL+"?token=PRIVATE",URL]},100,101)
            sample=r.report(c,101)["samples"][0]
            self.assertNotIn("PRIVATE",json.dumps(sample))
            self.assertEqual(sample["data"]["url_count"],1)
            self.assertEqual(r.report(c,101)["windows"][0]["completed"],1)

if __name__=="__main__":unittest.main()
