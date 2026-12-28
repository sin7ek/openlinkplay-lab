import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import lab
import ota
from package_scan import format_of, safe_name

def cpio_entry(name,data,mode=stat.S_IFREG|0o644):
    name=name.encode()+b"\0"
    fields=[1,mode,0,0,1,0,len(data),0,0,0,0,len(name),0]
    header=b"070701"+b"".join(f"{n:08x}".encode() for n in fields)+name
    return header+b"\0"*((-len(header))%4)+data+b"\0"*((-len(data))%4)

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
    @unittest.skipUnless(shutil.which("mkfs.ubifs") and importlib.util.find_spec("ubireader"),"UBI tools not installed")
    def test_real_ubifs_and_ubi(self):
        root=self.root/"root";(root/"lib").mkdir(parents=True)
        elf=Path("/bin/true").read_bytes();(root/"lib/libwmrm.so").write_bytes(elf)
        (root/"lib/unsafe").symlink_to("/db")
        fs=self.root/"fs.ubifs"
        subprocess.run(["mkfs.ubifs","-r",str(root),"-m","2048","-e","126976","-c","32","-o",str(fs)],check=True)
        r=lab.analyze(lab.hash_file(fs),fs)
        self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)
        self.assertIn("ubifs",r["package_scan"]["formats"])
        if shutil.which("ubinize"):
            conf=self.root/"ubi.ini";conf.write_text(f"[rootfs]\nmode=ubi\nimage={fs}\nvol_id=0\nvol_type=dynamic\nvol_name=rootfs\nvol_size=4MiB\n")
            ubi=self.root/"fs.ubi"
            subprocess.run(["ubinize","-o",str(ubi),"-m","2048","-p","128KiB",str(conf)],check=True)
            r=lab.analyze(lab.hash_file(ubi),ubi)
            self.assertEqual(r["artifacts"][0]["sha"],lab.sha(elf),r)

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
