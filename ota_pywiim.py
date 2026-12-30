"""Authenticated, read-only inventory for the two owner-configured Audio Pro MkII speakers.

Use the upstream pywiim client as provided; do not copy credentials, export raw
replies or expose arbitrary commands. Guard the client's transport as well as
the entry point so a redirect cannot send a request to another host.
"""
import asyncio
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import urlsplit

AUDIO_PRO_IPS = ("192.168.1.135", "192.168.1.136")
PORT = 4443
STATUS_PATH = "/httpapi.asp"
STATUS_QUERY = "command=getStatusEx"


def installed_version():
    try:
        return version("pywiim")
    except PackageNotFoundError:
        return None


def allowed_request(ip, method, url):
    if ip not in AUDIO_PRO_IPS or method != "GET":
        return False
    try:
        p = urlsplit(str(url))
        return (p.scheme == "https" and p.hostname == ip and p.port == PORT
                and p.username is None and p.password is None
                and p.path == STATUS_PATH and p.query == STATUS_QUERY and not p.fragment)
    except ValueError:
        return False


async def _read_status(ip):
    # Lazy import: native WiiM/Arylic polling remains usable if dependency fails.
    import aiohttp
    from pywiim import WiiMClient

    async def check_start(session, context, params):
        if not allowed_request(ip, params.method, params.url):
            raise ValueError("outside fixed read-only Audio Pro scope")

    async def deny_redirect(session, context, params):
        raise ValueError("Audio Pro redirects are not allowed")

    trace = aiohttp.TraceConfig()
    trace.on_request_start.append(check_start)
    trace.on_request_redirect.append(deny_redirect)

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=5), trust_env=False,
        trace_configs=[trace],
    ) as session:
        client = WiiMClient(host=ip, port=PORT, protocol="https", timeout=5.0,
                            session=session)
        try:
            # Raw getStatusEx preserves project, WMRM and MCU fields.
            # Do NOT call Player.refresh or diagnostics/verify/control helpers.
            async with asyncio.timeout(15):
                return await client.get_device_info()
        finally:
            await client.close()


def read_status(ip):
    if ip not in AUDIO_PRO_IPS:
        raise ValueError("outside fixed Audio Pro scope")
    return asyncio.run(_read_status(ip))
