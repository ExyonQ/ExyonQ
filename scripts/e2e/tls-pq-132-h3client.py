#!/usr/bin/env python3
"""Issue #132 E2E helper: aioquic HTTP/3 client with optional TLS group restriction.

This is a real HTTP/3 client (aioquic), not part of the product.

Usage: h3_get.py HOST PORT SNI CAFILE PATH [GROUPS]
GROUPS: comma-separated IANA names (e.g. X25519MLKEM768 or X25519:X25519MLKEM768).
Exit 0 on HTTP 200 over HTTP/3, 1 otherwise.
"""
import asyncio
import ssl
import sys

GROUP_IDS = {
    "X25519MLKEM768": 0x11EC,
    "X25519": 0x001D,
    "SECP256R1": 0x0017,
    "SECP384R1": 0x0018,
    "SECP521R1": 0x0019,
    "SECP256R1MLKEM768": 0x11EB,
    "SECP384R1MLKEM1024": 0x11ED,
}

argv = sys.argv[1:]
groups_arg = argv[5] if len(argv) > 5 else ""
FORCED = [GROUP_IDS[g.strip().upper()] for g in groups_arg.replace(":", ",").split(",") if g.strip()]

import aioquic.tls as aio_tls  # noqa: E402

_orig_init = aio_tls.Context.__init__


def _patched_init(self, *args, **kwargs):
    _orig_init(self, *args, **kwargs)
    if FORCED:
        self._supported_groups = list(FORCED)


aio_tls.Context.__init__ = _patched_init

from aioquic.asyncio.client import connect  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.h3.connection import H3_ALPN, H3Connection  # noqa: E402
from aioquic.h3.events import DataReceived, HeadersReceived  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._headers = {}
        self._data = b""
        self._done = asyncio.Event()

    async def get(self, authority: str, path: str):
        stream_id = self._quic.get_next_available_stream_id()
        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", authority.encode()),
                (b":path", path.encode()),
            ],
            end_stream=True,
        )
        self.transmit()
        await self._done.wait()
        return self._headers, self._data

    def quic_event_received(self, event):
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                self._headers.update(dict(h3_event.headers))
            elif isinstance(h3_event, DataReceived):
                self._data += h3_event.data
                if h3_event.stream_ended:
                    self._done.set()


async def main() -> int:
    host, port, sni, cafile, path = argv[:5]
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.load_verify_locations(cafile=cafile)
    cfg.server_name = sni
    cfg.verify_mode = ssl.CERT_REQUIRED
    async with connect(host, int(port), configuration=cfg, create_protocol=H3Client) as client:
        try:
            headers, body = await asyncio.wait_for(client.get(sni, path), timeout=10)
        except Exception as exc:  # noqa: BLE001 - report the real failure
            print(f"H3_FAIL {type(exc).__name__}: {exc}")
            return 1
        alpn = client._quic.tls.alpn_negotiated
        status = headers.get(b":status", b"?").decode()
        print(
            f"H3_OK status={status} alpn={alpn!r} body={body.decode(errors='replace')!r}"
        )
        return 0 if status == "200" else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
