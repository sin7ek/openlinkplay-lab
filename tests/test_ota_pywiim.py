import importlib.util
import json
import ssl
import unittest
from unittest.mock import patch

import ota_monitor as m
import ota_pywiim as a

IP = "192.168.1.135"
PAYLOAD = {"DeviceName":"Audio Pro test", "firmware":"audiopro_a10-user 1.56.637743",
           "FW_Release_version":"1.56.637743", "project":"A10 Speaker",
           "wmrm_version":"4.2", "hardware":"AmlogicA113", "mcu_ver":"114",
           "uuid":"PRIVATE", "MAC":"PRIVATE", "password":"PRIVATE"}


def blocked(ip, port, cmd):
    if port == 4443:
        raise ssl.SSLError("handshake failure")
    raise ConnectionRefusedError()


class AdapterTest(unittest.TestCase):
    def test_allowed_scope(self):
        url = f"https://{IP}:4443/httpapi.asp?command=getStatusEx"
        self.assertTrue(a.allowed_request(IP,"GET",url))
        for method,bad in [
            ("POST",url),("GET",url.replace("4443","443")),
            ("GET",url.replace("https","http")),("GET",url.replace(IP,"192.168.1.136")),
            ("GET",url.replace(IP,"example.org")),("GET",url.replace("getStatusEx","StartUpdate")),
            ("GET",url+"&extra=1"),("GET",url.replace("https://","https://user:pass@")),
        ]:
            self.assertFalse(a.allowed_request(IP,method,bad))
        with self.assertRaises(ValueError):a.read_status("192.168.1.137")

    def test_fallback_inventory(self):
        with patch.object(m,"status_request",side_effect=blocked),patch.object(a,"read_status",return_value=PAYLOAD) as read:
            r=m.poll_device(IP)
            read.assert_called_once_with(IP)
        self.assertEqual(r["status"],"online")
        self.assertEqual(r["data"]["api_backend"],"pywiim")
        self.assertEqual(r["data"]["wmrm_version"],"4.2")
        self.assertEqual(r["data"]["FW_Release_version"],"1.56.637743")
        self.assertEqual(r["data"]["api_attempts"][-1],{"port":4443,"backend":"pywiim","result":"OK"})
        self.assertNotIn("PRIVATE",json.dumps(r))

    def test_failure_is_local_and_nonleaking(self):
        with patch.object(m,"status_request",side_effect=blocked),patch.object(a,"read_status",side_effect=RuntimeError("PRIVATE")):
            r=m.poll_device(IP)
        self.assertEqual(r["status"],"reachable / TLS authentication required")
        self.assertEqual(r["data"]["api_attempts"][-1]["result"],"RuntimeError")
        self.assertNotIn("PRIVATE",json.dumps(r))

    def test_no_fallback_for_offline_or_other_ip(self):
        with patch.object(m,"status_request",side_effect=ConnectionRefusedError),patch.object(a,"read_status") as read:
            self.assertEqual(m.poll_device(IP)["status"],"unreachable / unsupported")
        read.assert_not_called()
        with patch.object(m,"status_request",side_effect=blocked),patch.object(a,"read_status") as read:
            m.poll_device("192.168.1.134")
        read.assert_not_called()

    def test_reject_invalid_payload(self):
        with patch.object(m,"status_request",side_effect=blocked),patch.object(a,"read_status",return_value={"raw":"unknown command"}):
            self.assertEqual(m.poll_device(IP)["status"],"reachable / TLS authentication required")

    @unittest.skipUnless(importlib.util.find_spec("pywiim"),"pywiim not installed locally")
    def test_real_upstream_read_contract_with_mock_transport(self):
        # Exercise the actual pinned library, without network or physical devices.
        calls=[]
        class Response:
            status=200
            headers={}
            async def __aenter__(self):return self
            async def __aexit__(self,*args):return None
            def raise_for_status(self):pass
            async def text(self):return json.dumps(PAYLOAD)
            async def json(self):return PAYLOAD
        async def mock_request(session, method, url, **kwargs):
            calls.append((method,str(url)))
            self.assertTrue(a.allowed_request(IP,method,url))
            return Response()
        with patch("aiohttp.ClientSession.request",new=mock_request):
            data=a.read_status(IP)
        self.assertEqual(data["wmrm_version"],"4.2")
        self.assertTrue(calls)


if __name__=="__main__":unittest.main()
