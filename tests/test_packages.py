import gzip
import csv
import threading
import urllib.request
import hashlib
import importlib.util
import io
import json
import lzma
import os
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import lab
import ota
from package_scan import format_of, safe_name, lpf2_header, LPF2_HEADER, LPF2_RECORD
from deep_scan import elf_metadata, fdt_metadata, find_fdts, FDT_MAGIC

def cpio_entry(name,data,mode=stat.S_IFREG|0o644):
    name=name.encode()+b"\0"
    fields=[1,mode,0,0,1,0,len(data),0,0,0,0,len(name),0]
    header=b"070701"+b"".join(f"{n:08x}".encode() for n in fields)+name
    return header+b"\0"*((-len(header))%4)+data+b"\0"*((-len(data))%4)

def lpf2(platform,parts):
    header=bytearray(LPF2_HEADER)
    struct.pack_into("<4s8sBBH",header,0,b"LPF2",platform.encode(),2,len(parts),0)
    offset=LPF2_HEADER
    for i,(name,payload) in enumerate(parts):
        start=16+i*LPF2_RECORD
        struct.pack_into("<16s72sII",header,start,name.encode(),
                         hashlib.sha1(payload).hexdigest().encode(),offset,len(payload))
        offset+=len(payload)
    return bytes(header)+b"".join(payload for _,payload in parts)

def example_fdt():
    strings=b"model\0compatible\0reg\0status\0"
    def token(n):return struct.pack(">I",n)
    def padded(b):return b+b"\0"*((-len(b))%4)
    def begin(name):return token(1)+padded(name.encode()+b"\0")
    def prop(name,value):return token(3)+struct.pack(">II",len(value),strings.index(name.encode()+b"\0"))+padded(value)
    structure=(begin("")+prop("model",b"Example A98\0")+prop("compatible",b"test,soc\0")+begin("soc")+begin("i2s@1000")+
               prop("compatible",b"test,i2s\0")+prop("reg",struct.pack(">II",4096,256))+prop("status",b"okay\0")+
               token(2)+token(2)+token(2)+token(9))
    so=56;st=so+len(structure);total=st+len(strings)
    return struct.pack(">10I",0xd00dfeed,total,so,st,40,17,16,0,len(strings),len(structure))+bytes(16)+structure+strings

class Packages(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.work=self.root/"work"
        self.patches=patch.multiple(lab,WORK=self.work,ARCHIVE=self.root/"archive",DB=self.root/"db.sqlite")
        self.patches.start()
    def tearDown(self):
        self.patches.stop();self.temp.cleanup()
    def analyze(self,name,data):
        p=self.root/name;p.write_bytes(data)
        return lab.analyze(lab.sha(data),p)

    def test_magic_nested_xz_tar_cpio_elf_and_traversal(self):
        elf=Path("/bin/true").read_bytes()
        cpio=cpio_entry("root/libwmrm.so",elf)+cpio_entry("../../escaped",b"bad")+cpio_entry("link",b"/db",stat.S_IFLNK|0o777)+cpio_entry("TRAILER!!!",b"")
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as tf:
            entry=tarfile.TarInfo("update.swu");entry.size=len(cpio);tf.addfile(entry,io.BytesIO(cpio))
        result=self.analyze("mislabeled.zip",lzma.compress(stream.getvalue()))
        self.assertEqual(result["state"],"analyzed",result)
        self.assertEqual(set(result["package_scan"]["formats"]),{"xz","tar","cpio","elf"})
        self.assertEqual(len(result["artifacts"]),1)
        self.assertEqual(result["artifacts"][0]["sha"],hashlib.sha256(elf).hexdigest())
        self.assertEqual(result["package_scan"]["omitted"],2)
        self.assertFalse((self.root/"escaped").exists())
        self.assertEqual(list(self.work.iterdir()),[])
    def test_zip_nested_gzip_and_unsafe_names(self):
        elf=Path("/bin/true").read_bytes()
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w") as z:
            z.writestr("libwmrm.so",elf)
            z.writestr("nested.gz",gzip.compress(cpio_entry("libwmrm.so",elf)+cpio_entry("TRAILER!!!",b"")))
            z.writestr("../bad.so",elf)
            link=zipfile.ZipInfo("link");link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(link,"../../db")
        r=self.analyze("package.zip",stream.getvalue())
        self.assertEqual(r["state"],"analyzed",r)
        self.assertEqual(len(r["artifacts"]),2)
        self.assertEqual(r["package_scan"]["omitted"],2)
    def test_lpf2_observed_jbl_header(self):
        # Actual header prefix supplied in the research log; no vendor payload.
        raw=bytes.fromhex(
            "4c 50 46 32 41 31 31 38 00 00 00 00 02 01 00 00 "
            "6d 74 6b 75 70 7a 69 70 00 00 00 00 00 00 00 00 "
            "34 32 34 66 32 35 62 63 33 61 66 64 66 61 34 61 "
            "62 66 31 65 35 65 30 31 31 36 33 39 33 30 33 38 "
            "63 66 31 61 61 66 37 31 "
            + "00 "*32 + "10 03 00 00 0c 06 90 03")
        self.assertEqual(len(raw),112)
        meta=lpf2_header(raw.ljust(LPF2_HEADER,b"\0"),59771164)
        self.assertEqual(meta["platform"],"A118")
        self.assertEqual(meta["partition_count"],1)
        self.assertEqual(meta["partitions"][0]["offset"],784)
        self.assertEqual(meta["partitions"][0]["size"],59770380)
        self.assertEqual(meta["partitions"][0]["expected_sha1"],"424f25bc3afdfa4abf1e5e0116393038cf1aaf71")
        self.assertEqual(meta["trailing_bytes"],0)

    def test_lpf2_mtkupzip_and_nested_wrapper(self):
        elf=Path("/bin/true").read_bytes()
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("libwmrm.so",elf)
        payload=stream.getvalue()
        blob=lpf2("A118",[("mtkupzip",payload)])
        r=self.analyze("jbl.zip",blob)
        self.assertEqual(r["state"],"analyzed",r)
        self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf))
        self.assertEqual(r["package_scan"]["formats"],["elf","lpf2","zip"])
        meta=r["package_scan"]["lpf2_containers"][0]
        self.assertEqual(meta["platform"],"A118")
        self.assertEqual(meta["partitions"][0]["checksum"],"verified")
        self.assertEqual(meta["partitions"][0]["sha256"],lab.sha(payload))
        self.assertEqual(meta["partitions"][0]["format"],"zip")
        self.assertIn("!/mtkupzip!/libwmrm.so",r["artifacts"][0]["path"])
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w") as z:z.writestr("inner.lpf",blob)
        r=self.analyze("outer.zip",stream.getvalue())
        self.assertEqual(r["state"],"analyzed",r)
        self.assertIn("!/inner.lpf",r["package_scan"]["lpf2_containers"][0]["path"])

    def test_lpf2_three_partitions_and_checksum_failure(self):
        elf=Path("/bin/true").read_bytes()
        blob=lpf2("A98",[("rootfs",elf),("kernel",b"opaque kernel"),("recovery",b"opaque recovery")])
        r=self.analyze("elari.zip",blob+b"trailer")
        self.assertEqual(r["state"],"partial",r)
        meta=r["package_scan"]["lpf2_containers"][0]
        self.assertEqual(meta["trailing_bytes"],7)
        self.assertEqual([x["name"] for x in meta["partitions"]],["rootfs","kernel","recovery"])
        self.assertTrue(all(x["checksum"]=="verified" for x in meta["partitions"]))
        self.assertEqual(meta["partitions"][1]["offset"],LPF2_HEADER+len(elf))
        # Invalid checksum prevents recursion on that partition only.
        bad=bytearray(blob);bad[LPF2_HEADER+len(elf)]^=1
        r=self.analyze("tampered.zip",bad)
        self.assertEqual([p["checksum"] for p in r["package_scan"]["lpf2_containers"][0]["partitions"]],["verified","mismatch","verified"])
        self.assertTrue(any("SHA-1 mismatch" in e for e in r["package_scan"]["errors"]))
        bad=bytearray(lpf2("A118",[("libwmrm.so",elf)]));bad[-1]^=1
        r=self.analyze("bad-checksum.zip",bad)
        self.assertEqual(r["state"],"unsupported",r)
        self.assertEqual(r["artifacts"],[])

    def test_lpf2_invalid_layout(self):
        good=lpf2("A98",[("rootfs",b"abc"),("kernel",b"def")])
        invalid=[good[:100],good[:-1]]
        for field,value in [(12,5),(13,9),(13,0),(14,1)]:
            data=bytearray(good);data[field]=value;invalid.append(data)
        for offset,value in [(104,0),(108,0),(16+LPF2_RECORD+88,LPF2_HEADER)]:
            data=bytearray(good);struct.pack_into("<I",data,offset,value);invalid.append(data)
        data=bytearray(good);data[16:19]=b"../";invalid.append(data)
        data=bytearray(good);data[16+LPF2_RECORD:16+LPF2_RECORD+16]=data[16:32];invalid.append(data)
        data=bytearray(good);data[32]=ord("z");invalid.append(data)
        for i,data in enumerate(invalid):
            with self.subTest(i=i):
                r=self.analyze(f"invalid-{i}.zip",data)
                self.assertEqual(r["state"],"unsupported",r)
                self.assertEqual(r["artifacts"],[])
                self.assertTrue(r["package_scan"]["errors"])
                self.assertEqual(r["package_scan"]["lpf2_containers"],[])
        with patch("package_scan.MAX_EXPANDED",2):
            r=self.analyze("budget.zip",good)
        self.assertTrue(r["package_scan"]["errors"])
        self.assertEqual(r["artifacts"],[])

    def test_deep_elf_and_config_metadata(self):
        elf=Path("/bin/true").read_bytes()
        meta=elf_metadata(elf)
        self.assertEqual(meta["sha256"],lab.sha(elf))
        self.assertEqual(meta["text_sha256"],lab.elf_info(elf)[1][".text"]["sha256"])
        self.assertIn("libc.so.6",meta["needed"])
        self.assertEqual(meta["dynamic_status"],"parsed")
        # No section table: dependencies must still be readable from program headers.
        stripped=bytearray(elf)
        if stripped[4]==2:
            stripped[40:48]=bytes(8);stripped[60:64]=bytes(4)
        else:
            stripped[32:36]=bytes(4);stripped[48:52]=bytes(4)
        m=elf_metadata(stripped)
        self.assertEqual(m["needed"],meta["needed"])
        self.assertIsNone(m["text_sha256"])
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w") as z:
            z.writestr("system/vendor/quasar/quasar_launcher2",elf)
            z.writestr("unexpected/resource.dat",elf)
            z.writestr("usr/bin/linkplay.sh",b"#!/bin/sh\n# linkplay secret_example")
        r=self.analyze("deep.zip",stream.getvalue())
        p=r["package_scan"]
        self.assertEqual(p["deep_elf_count"],2)
        self.assertEqual(len(r["artifacts"]),1)
        self.assertIn("quasar_launcher2",r["artifacts"][0]["path"])
        c=next(e["config"] for e in p["entries"] if "config" in e)
        self.assertEqual(c["hints"],["Linkplay"])
        self.assertNotIn("secret_example",json.dumps(p))

    def test_fdt_and_kernel_detection(self):
        dtb=example_fdt();info=fdt_metadata(dtb)
        self.assertEqual(info["root"]["model"],["Example A98"])
        self.assertEqual(info["nodes"][0]["path"],"/soc/i2s@1000")
        self.assertEqual(info["nodes"][0]["reg"],[4096,256])
        self.assertEqual(find_fdts(b"wrapper"+dtb+dtb)[1]["offset"],7+len(dtb))
        self.assertEqual(find_fdts(dtb[:20]),[])
        bad=bytearray(dtb);struct.pack_into(">I",bad,8,0xffffffff)
        self.assertEqual(find_fdts(bad),[])
        kernel=bytearray(128);kernel[0x24:0x28]=b"\x18\x28\x6f\x01"
        r=self.analyze("dtb.zip",lpf2("A98",[("kernel",bytes(kernel)),("dtb",b"prefix"+dtb)]))
        self.assertIn("arm-zimage",r["package_scan"]["formats"])
        self.assertEqual(r["package_scan"]["device_tree_count"],1)
        dtb_entry=next(e for e in r["package_scan"]["entries"] if "device_trees" in e)
        self.assertEqual(dtb_entry["device_trees"][0]["offset"],6)
        self.assertEqual(format_of(dtb),"dtb")

    def test_bad_container_and_limits(self):
        r=self.analyze("bad.zip",b"PK\x03\x04bad")
        self.assertEqual(r["state"],"unsupported")
        self.assertTrue(r["package_scan"]["errors"])
        data=lzma.compress(b"a"*4096)
        with patch("package_scan.MAX_EXPANDED",1024):
            r=self.analyze("limit.xz",data)
        self.assertNotEqual(r["state"],"analyzed")
        self.assertTrue(r["package_scan"]["errors"])
        self.assertIsNone(safe_name("../etc/passwd"))
        self.assertIsNone(safe_name("/absolute"))
    def test_metadata_documents_and_hash_provenance(self):
        root=lab.ARCHIVE/"imports";root.mkdir(parents=True)
        (root/"a98.pdf").write_bytes(b"%PDF-1.0")
        (root/"sample.meta.json").write_text("{}")
        (root/"sample.meta.json.json").write_text("{}")
        image=root/"example.elf";image.write_bytes(Path("/bin/true").read_bytes())
        c=lab.connect(True);lab.migrate(c)
        paths=lab.inventory(c)
        self.assertEqual(len(paths),1)
        self.assertEqual(lab.stats(c)["imports"],3)
        r=lab.analyze(lab.hash_file(image),image);lab.save_result(c,r)
        report=json.loads(c.execute("SELECT package_scan FROM images").fetchone()[0])
        self.assertIn("elf",report["formats"])
        c.close()
        server=lab.ThreadingHTTPServer(("127.0.0.1",0),lab.Handler)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/export/deep-elf.csv",timeout=5) as response:
                exported=list(csv.DictReader(io.StringIO(response.read().decode())))
            self.assertEqual(len(exported),1)
            self.assertEqual(exported[0]["sha256"],lab.hash_file(image))
            self.assertIn("libc.so.6",exported[0]["needed"])
        finally:server.shutdown();server.server_close();t.join()
    @unittest.skipUnless(shutil.which("mkfs.ubifs") and importlib.util.find_spec("ubireader"),"UBI tools not installed")
    def test_real_ubifs_and_ubi(self):
        root=self.root/"root";(root/"lib").mkdir(parents=True)
        elf=Path("/bin/true").read_bytes();(root/"lib/libwmrm.so").write_bytes(elf)
        (root/"lib/unsafe").symlink_to("/db")
        (root/"unusual").mkdir();(root/"unusual/data.bin").write_bytes(elf)
        (root/"unusual/config.dtb").write_bytes(example_fdt())
        (root/"unusual/linkplay.sh").write_bytes(b"linkplay secret_test")
        fs=self.root/"fs.ubifs"
        subprocess.run(["mkfs.ubifs","-r",str(root),"-m","2048","-e","126976","-c","32","-o",str(fs)],check=True)
        r=lab.analyze(lab.hash_file(fs),fs)
        self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)
        self.assertIn("ubifs",r["package_scan"]["formats"])
        self.assertEqual(r["package_scan"]["deep_elf_count"],2)
        self.assertEqual(r["package_scan"]["device_tree_count"],1)
        self.assertNotIn("secret_test",json.dumps(r["package_scan"]))
        self.assertTrue(any("config" in e for e in r["package_scan"]["entries"]))
        if shutil.which("ubinize"):
            conf=self.root/"ubi.ini";conf.write_text(f"[rootfs]\nmode=ubi\nimage={fs}\nvol_id=0\nvol_type=dynamic\nvol_name=rootfs\nvol_size=4MiB\n")
            ubi=self.root/"fs.ubi"
            subprocess.run(["ubinize","-o",str(ubi),"-m","2048","-p","128KiB",str(conf)],check=True)
            r=lab.analyze(lab.hash_file(ubi),ubi)
            self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)
            r=self.analyze("a98.lpf",lpf2("A98",[("rootfs",ubi.read_bytes()),("kernel",b"opaque kernel"),("data",b"opaque data")]))
            self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)
            self.assertIn("ubi",r["package_scan"]["formats"])
            self.assertEqual(r["package_scan"]["lpf2_containers"][0]["partitions"][0]["checksum"],"verified")
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as z:z.writestr("rootfs.ubi",ubi.read_bytes())
            r=self.analyze("jbl.lpf",lpf2("A118",[("mtkupzip",stream.getvalue())]))
            self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)
            self.assertIn("!/mtkupzip!/rootfs.ubi!/",r["artifacts"][0]["path"])


class Catalog(unittest.TestCase):
    def test_curated_catalog(self):
        files=[x for x in ota.SOURCES if x["kind"]=="quasar"]
        self.assertEqual(len(files),19)
        self.assertEqual(sum(f["size"] for f in files),1853804096)
        self.assertEqual(len([x for x in ota.selected("a98") if x["kind"]=="quasar"]),3)
        self.assertEqual(len(ota.selected("quasar")),58)
        self.assertEqual(len(set(x["id"] for x in ota.SOURCES)),len(ota.SOURCES))
        names=[ota.target_name(x) for x in ota.SOURCES if x["kind"] in ota.DOWNLOAD_KINDS]
        self.assertEqual(len(names),len(set(names)))
        for f in files:
            self.assertRegex(f["sha256"],r"^[a-f0-9]{64}$")
            self.assertTrue(f["url"].startswith("https://quasar.s3.yandex.net/"))
    def test_catalog_hash_and_existing(self):
        from test_ota import Response
        item=next(x for x in ota.SOURCES if x["kind"]=="quasar")
        data=b"synthetic archive"
        with tempfile.TemporaryDirectory() as d,patch.dict(item,{"size":len(data),"sha256":lab.sha(data)}),patch.object(ota,"opener") as client:
            client.return_value.open.return_value=Response(b"!"*len(data))
            with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):ota.download(item,Path(d))
            self.assertEqual(list(Path(d).iterdir()),[])
            client.return_value.open.return_value=Response(data)
            receipt=ota.download(item,Path(d))
            self.assertTrue(receipt["verified_against_catalog"])
            self.assertEqual(ota.existing(item,Path(d))["status"],"exists")
            (Path(d)/ota.target_name(item)).write_bytes(b"!"*len(data))
            with self.assertRaisesRegex(ValueError,"SHA-256"):ota.existing(item,Path(d))

if __name__=="__main__":unittest.main()
