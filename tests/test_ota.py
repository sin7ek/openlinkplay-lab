import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import ota

class Response(io.BytesIO):
    status=200
    def __init__(self,data,kind="application/octet-stream"):
        super().__init__(data)
        self.headers={"Content-Length":str(len(data)),"Content-Type":kind}

class TestOTA(unittest.TestCase):
    def test_only_fixed_file_urls(self):
        self.assertGreater(len(ota.SOURCES),10)
        with tempfile.TemporaryDirectory() as tmp:
            for item in (ota.source_by_id("wiim-ota"),{"kind":"package","url":"https://example.invalid/evil"}):
                with self.assertRaises(ValueError):ota.download(item,Path(tmp))

    def test_download_receipt_and_no_overwrite(self):
        item=ota.source_by_id("up2stream_mini_v4")
        data=b"synthetic firmware data"
        with tempfile.TemporaryDirectory() as tmp,patch.object(ota,"opener") as opener:
            opener.return_value.open.return_value=Response(data)
            receipt=ota.download(item,Path(tmp))
            self.assertEqual(receipt["size"],len(data))
            files=list(Path(tmp).iterdir())
            self.assertEqual(len(files),2)
            with self.assertRaises(FileExistsError):ota.download(item,Path(tmp))
            self.assertEqual(opener.return_value.open.call_count,1)

    def test_reject_error_page_and_cleanup(self):
        item=ota.source_by_id("audiopro-20210308")
        with tempfile.TemporaryDirectory() as tmp,patch.object(ota,"opener") as opener:
            opener.return_value.open.return_value=Response(b"<html>not available</html>","text/html")
            with self.assertRaises(ValueError):ota.download(item,Path(tmp))
            self.assertEqual(list(Path(tmp).iterdir()),[])
