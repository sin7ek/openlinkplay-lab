import csv
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch
import zlib
import lab

def header(payload,kind=2):
    raw=bytearray(struct.pack(">7I4B32s",0x27051956,0,1686311238,len(payload),0,0,
        zlib.crc32(payload),5,5,kind,3,b"synthetic"))
    struct.pack_into(">I",raw,4,zlib.crc32(raw))
    return bytes(raw)+payload

def fixture():
    sup=struct.pack("<5I6H2Q",0x73717368,5,0,131072,0,4,17,0,1,4,0,0,96)
    return header(b"kernel")+header(sup.ljust(96,b"\0"),7)

def csvwrite(p,records):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]));w.writeheader();w.writerows(records)

class LabTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.patches=patch.multiple(lab, ARCHIVE=self.root/"archive",DB=self.root/"db/lab.sqlite",WORK=self.root/"work",WORKERS=2)
        self.patches.start()
    def tearDown(self):
        self.patches.stop()
        self.temp.cleanup()
    def test_header_and_squashfs_validation(self):
        d=fixture()
        self.assertEqual(len(lab.uimage_headers(d)),2)
        self.assertTrue(all(x["header_crc_ok"] and x["data_crc_ok"] for x in lab.uimage_headers(d)))
        self.assertEqual(list(lab.squashfs_locations(d)),[(134,96)])
        self.assertEqual(list(lab.squashfs_locations(b"hsqs"+b"\0"*200)),[])
    def test_version_normalization(self):
        a=b"LINKPLAY WMRM v4.2 Compiled: %s %s\0Apr 27 2022\x0015:06:52\0suffix"
        b=a.replace(b"Apr 27 2022",b"Jun  9 2023").replace(b"15:06:52",b"14:27:10")
        self.assertEqual(lab.version_info(a),("4.2","Apr 27 2022 15:06:52"))
        self.assertEqual(lab.normalize_rodata(a),lab.normalize_rodata(b))
        self.assertNotEqual(lab.normalize_rodata(a),lab.normalize_rodata(b+b"a"))
    def test_elf(self):
        data=Path("/bin/true").read_bytes()
        arch,sections,blobs=lab.elf_info(data)
        self.assertEqual(sections[".text"]["sha256"],hashlib.sha256(blobs[".text"]).hexdigest())
        self.assertIsNotNone(arch)
        self.assertIsNone(lab.elf_info(b"not ELF"))
    def test_migration_preserves_existing_rows(self):
        c=lab.connect(True)
        c.executescript(lab.SCHEMA.replace(", functions TEXT DEFAULT '[]'",""))
        c.execute("INSERT INTO artifacts(image_sha,path,sha) VALUES (?,?,?)",("x","libwmrm.so","y"))
        c.commit()
        lab.migrate(c)
        lab.migrate(c)
        self.assertEqual(c.execute("SELECT sha,functions FROM artifacts").fetchone()[:],("y","[]"))
        c.close()

    @unittest.skipUnless(shutil.which("gcc"),"gcc unavailable")
    def test_function_fingerprint_and_comparison(self):
        c=lab.connect(True);lab.migrate(c)
        for i in (1,2):
            sub=self.root/str(i);sub.mkdir()
            source=sub/"test.c"
            source.write_text(f"int wmrm_init(int p) {{ return p + {i}; }}")
            binary=sub/"libwmrm.so"
            subprocess.run(["gcc","-O0","-shared","-fPIC",str(source),"-o",str(binary)],check=True)
            data=binary.read_bytes()
            info=lab.artifact("libwmrm.so",data,sub)
            self.assertEqual(len(info["functions"]),1)
            self.assertEqual(info["functions"][0]["name"],"wmrm_init")
            digest=str(i)*64
            c.execute("INSERT INTO images(sha,size,state) VALUES (?,?,?)",(digest,len(data),"queued"))
            lab.save_result(c,dict(sha=digest,state="analyzed",rootfs_offset=0,rootfs_size=0,rootfs_sha=None,headers=[],detail="",artifacts=[info]))
        result=lab.compare_artifacts(c,"1"*64,"2"*64,"libwmrm.so")
        self.assertEqual(result["symbols"][0]["state"],"different_bytes")
        self.assertEqual(lab.compare_artifacts(c,"1"*64,"1"*64,"libwmrm.so")["symbols"][0]["state"],"identical_bytes")
        c.close()

    def test_imports_index_and_opaque_package(self):
        csvwrite(lab.ARCHIVE/"catalogs/s3-production-inventory.csv",
                 [dict(key="wifi_audio_image/test/missing",size=1,modified="",etag="",url="")])
        folder=lab.ARCHIVE/"imports";folder.mkdir()
        data=b"PK\x03\x04synthetic"
        path=folder/"fixture.zip";path.write_bytes(data)
        (folder/"fixture.zip.json").write_text(json.dumps({"sha256":lab.sha(data),"url":"https://example.invalid/fixture.zip"}))
        (folder/"ignore.part").write_bytes(data)
        (folder/"symlink.bin").symlink_to(path)
        c=lab.connect(True);lab.migrate(c);paths=lab.inventory(c)
        self.assertEqual(lab.stats(c)["imports"],1)
        self.assertEqual(paths[lab.sha(data)],path)
        self.assertEqual(c.execute("SELECT url FROM sources WHERE key='imports/fixture.zip'").fetchone()[0],"https://example.invalid/fixture.zip")
        self.assertEqual(lab.analyze(lab.sha(data),path)["state"],"unsupported")
        c.close()

    def test_observed_ota_receipt_provenance(self):
        folder=lab.ARCHIVE/"imports";folder.mkdir(parents=True)
        data=b"LPF2synthetic"
        path=folder/"ota-example.zip";path.write_bytes(data)
        url="http://s000.linkplay.com:8020/fw/test.zip"
        path.with_name(path.name+".json").write_text(json.dumps({
            "sha256":lab.sha(data),"url":url,"source":"observed OTA file URL",
            "device_ip":"192.168.1.131","evidence":"http-get"}))
        c=lab.connect(True);lab.migrate(c);lab.inventory(c)
        r=c.execute("SELECT url,products FROM sources").fetchone()
        self.assertEqual(tuple(r),(url,"Observed OTA · 192.168.1.131"))
        c.close()

    def test_inventory_analyze_and_http(self):
        data=fixture()
        keys=["wifi_audio_image/abc/20230609/a31wiimubox_new_uImage_20230609",
              "wifi_audio_image/xyz/20230609/a31wiimubox_new_uImage_20230609",
              "wifi_audio_image/abc/20230609/missing",
              "wifi_audio_test/abc/20230609/a31wiimubox_new_uImage_20230609"]
        records=[dict(key=k,size=len(data),modified="2023-06-09",etag="",url="https://example.invalid/"+k) for k in keys]
        csvwrite(lab.ARCHIVE/"catalogs/s3-production-inventory.csv",records[:3])
        csvwrite(lab.ARCHIVE/"catalogs/s3-full-inventory.csv",records)
        csvwrite(lab.ARCHIVE/"catalogs/merged-products.csv",[dict(productid="TestBox",manifest_url="http://example.invalid/wifi_audio_image/abc/product.xml")])
        p=lab.ARCHIVE/"mirror"/keys[0];p.parent.mkdir(parents=True);p.write_bytes(data)
        p2=lab.ARCHIVE/"mirror"/keys[1];p2.parent.mkdir(parents=True);os.link(p,p2)
        digest=lab.sha(data)
        c=lab.connect(True);c.executescript(lab.SCHEMA)
        paths=lab.inventory(c)
        self.assertEqual(len(paths),1)
        self.assertEqual(lab.stats(c)["sources"],{"metadata_only":1,"missing":1,"present":2})
        self.assertEqual(lab.stats(c)["unique_objects"],1)
        elf=Path("/bin/true").read_bytes()
        actual=lab.bounded_command
        def mock_tool(args,out,**kwargs):
            if args[0]=="unsquashfs":
                if "-ls" in args:
                    out.write_text("squashfs-root/system/workdir/lib/libwmrm.so\nsquashfs-root/../../libwmrm.so\n")
                else: out.write_bytes(elf)
            else: actual(args,out,**kwargs)
        with patch.object(lab,"bounded_command",side_effect=mock_tool):
            result=lab.analyze(digest,p)
        self.assertEqual(result["state"],"analyzed")
        self.assertEqual(result["rootfs_offset"],134)
        self.assertEqual(len(result["artifacts"]),1)
        lab.save_result(c,result)
        self.assertEqual(lab.stats(c)["wmrm_binaries"],1)
        self.assertEqual(lab.stats(c)["wmrm_code_groups"],1)
        lab.inventory(c)
        self.assertEqual(c.execute("SELECT state FROM images").fetchone()[0],"analyzed")
        c.close()
        server=lab.ThreadingHTTPServer(("127.0.0.1",0),lab.Handler)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            def get(path):
                with urllib.request.urlopen(base+path,timeout=5) as r:return r.read()
            self.assertIn(b"OpenLinkplay Lab",get("/"))
            self.assertEqual(json.loads(get("/api/images?q=TestBox"))["total"],1)
            self.assertEqual(len(json.loads(get("/api/image/"+digest))["sources"]),2)
            self.assertEqual(len(json.loads(get("/api/groups"))),1)
            self.assertIn(b"normalized_rodata_sha",get("/export/wmrm.csv"))
            deep=list(csv.DictReader(get("/export/deep-elf.csv").decode().splitlines()))
            self.assertEqual(len(deep),1)
            self.assertEqual(deep[0]["coverage"],"selected")
            self.assertEqual(deep[0]["sha256"],lab.sha(elf))
            self.assertTrue(json.loads(get("/api/ota-sources")))
            self.assertEqual(len(json.loads(get("/api/components"))),1)
            self.assertEqual(len(json.loads(get("/export/artifacts.json"))),1)
            self.assertEqual(json.loads(get("/api/imports")),[])
            result=json.loads(get("/api/compare?left="+digest+"&right="+digest+"&component=libwmrm.so"))
            self.assertEqual(result["left"]["sha"],result["right"]["sha"])
        finally:
            server.shutdown();server.server_close();t.join()

if __name__=="__main__":unittest.main()
