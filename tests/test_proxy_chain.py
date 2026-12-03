from __future__ import annotations

import asyncio
import base64
import json
import socket
import struct

from curl_cffi import requests as curl_requests

from backend.schemas import SettingsPayload
from backend.services.proxy_chain import (
    LocalProxyChainRelay,
    ProxyEndpoint,
    _extract_proxy_from_api_text,
    parse_proxy_endpoint,
    render_dynamic_template,
    rewrite_localhost_for_docker,
)
from backend.services.settings_service import build_proxy_hops


def test_dynamic_template_and_docker_rewrite():
    t1 = render_dynamic_template("http://u-session-{session}-{account}:pw@gate.example.com:7777", account_hint="sub.1")
    t2 = render_dynamic_template("http://u-session-{session}-{account}:pw@gate.example.com:7777", account_hint="sub.1")
    assert t1 != t2  # session token rotates per render
    assert "-sub1:pw@gate.example.com:7777" in t1

    # 711Proxy 8-digit numeric {session8} + host:port:user:pass format
    p711 = render_dynamic_template(
        "global.711proxy.com:10000:fd2e8d0b-zone-custom-region-US-session-{session8}-sessTime-15:mypass"
    )
    ep711 = parse_proxy_endpoint(p711, default_scheme="http")
    assert ep711 is not None
    assert ep711.scheme == "http"
    assert ep711.host == "global.711proxy.com"
    assert ep711.port == 10000
    assert ep711.password == "mypass"
    assert ep711.username and "-zone-custom-region-US-session-" in ep711.username
    sess_val = ep711.username.split("-session-")[1].split("-")[0]
    assert len(sess_val) == 8 and sess_val.isdigit()

    # Deterministic per-account 8-digit sticky session + scheme://host:port:user:pass + reverse @ format
    a1 = render_dynamic_template("http://global.711proxy.com:10000:u1-zone-custom-region-US-session-{acct_session8}-sessTime-180:pw1", account_hint="boss1")
    a2 = render_dynamic_template("http://global.711proxy.com:10000:u1-zone-custom-region-US-session-{acct_session8}-sessTime-180:pw1", account_hint="boss1")
    b1 = render_dynamic_template("http://global.711proxy.com:10000:u1-zone-custom-region-US-session-{acct_session8}-sessTime-180:pw1", account_hint="sub2")
    assert a1 == a2 and a1 != b1
    ep_a1 = parse_proxy_endpoint(a1, default_scheme="http")
    assert ep_a1 is not None and ep_a1.host == "global.711proxy.com" and ep_a1.port == 10000 and ep_a1.password == "pw1"

    ep_rev = parse_proxy_endpoint("global.711proxy.com:10000@u1:pw1", default_scheme="http")
    assert ep_rev is not None and ep_rev.host == "global.711proxy.com" and ep_rev.username == "u1" and ep_rev.password == "pw1"

    assert (
        rewrite_localhost_for_docker("socks5://127.0.0.1:10808", in_docker=True, enabled=True)
        == "socks5://host.docker.internal:10808"
    )
    assert (
        rewrite_localhost_for_docker("socks5://127.0.0.1:10808", in_docker=False, enabled=True)
        == "socks5://127.0.0.1:10808"
    )
    assert (
        rewrite_localhost_for_docker("http://user:pass@localhost:10808", in_docker=True, enabled=True)
        == "http://user:pass@host.docker.internal:10808"
    )


def test_extract_proxy_from_api_formats():
    assert (
        _extract_proxy_from_api_text("192.0.2.10:8888", default_scheme="http", default_user="u", default_pass="p")
        == "http://u:p@192.0.2.10:8888"
    )
    assert (
        _extract_proxy_from_api_text("192.0.2.11:9000:alice:secret", default_scheme="socks5")
        == "socks5://alice:secret@192.0.2.11:9000"
    )
    j = json.dumps({"code": 0, "data": [{"ip": "192.0.2.12", "port": 7000, "user": "bob", "pass": "pw"}]})
    assert _extract_proxy_from_api_text(j, default_scheme="http") == "http://bob:pw@192.0.2.12:7000"


def test_build_proxy_hops_chained_via_10808():
    runtime = SettingsPayload(
        global_proxy="127.0.0.1:10808",
        dynamic_proxy_enabled=True,
        dynamic_proxy_mode="template",
        dynamic_proxy_template="http://u-{session}:p@gate.test:8080",
        dynamic_proxy_chain_via_base=True,
    )
    hops = asyncio.run(build_proxy_hops(runtime, account_hint="sub1"))
    assert len(hops) == 2
    assert hops[0].scheme == "socks5"
    assert hops[0].host == "127.0.0.1"
    assert hops[0].port == 10808
    assert hops[1].scheme == "http"
    assert hops[1].host == "gate.test"
    assert hops[1].port == 8080
    assert hops[1].username and hops[1].username.startswith("u-")


async def _pipe_pair(r1: asyncio.StreamReader, w1: asyncio.StreamWriter, r2: asyncio.StreamReader, w2: asyncio.StreamWriter):
    async def _copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    await asyncio.gather(_copy(r1, w2), _copy(r2, w1), return_exceptions=True)


def test_real_two_hop_socks5_to_http_auth_chain_relay():
    """
    Spin up real loopback servers:
      1. Hop 1: Mock local SOCKS5 proxy (like 127.0.0.1:10808)
      2. Hop 2: Mock upstream HTTP CONNECT proxy with Basic Auth (like a dynamic residential proxy)
      3. Target: Mock HTTP target returning JSON exit IP
    Verify traffic traverses Relay -> Hop 1 SOCKS5 -> Hop 2 HTTP Auth -> Target end-to-end!
    """
    hop_trace: list[str] = []

    async def _run():
        # --- Target HTTP Server ---
        async def target_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                await reader.readuntil(b"\r\n\r\n")
                hop_trace.append("target")
                body = b'{"ip":"203.0.113.88"}'
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                writer.write(resp)
                await writer.drain()
            finally:
                writer.close()

        target_srv = await asyncio.start_server(target_handler, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        # --- Hop 2: HTTP CONNECT Proxy requiring Basic Auth dynuser:dynpass ---
        expected_auth = base64.b64encode(b"dynuser:dynpass").decode("ascii")

        async def hop2_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            up_writer = None
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                assert lines[0].startswith("CONNECT ")
                auth_ok = any(f"Proxy-Authorization: Basic {expected_auth}" in ln for ln in lines)
                if not auth_ok:
                    writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    await writer.drain()
                    return
                host_port = lines[0].split(" ")[1]
                h, p = host_port.rsplit(":", 1)
                if h == "mock-target.test":
                    h = "127.0.0.1"
                hop_trace.append("hop2_http_auth")
                up_reader, up_writer = await asyncio.open_connection(h, int(p))
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await _pipe_pair(reader, writer, up_reader, up_writer)
            finally:
                if up_writer:
                    up_writer.close()
                writer.close()

        hop2_srv = await asyncio.start_server(hop2_handler, "127.0.0.1", 0)
        hop2_port = hop2_srv.sockets[0].getsockname()[1]

        # --- Hop 1: SOCKS5 Proxy (no-auth, like local 127.0.0.1:10808) ---
        async def hop1_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            up_writer = None
            try:
                ver_nm = await reader.readexactly(2)
                assert ver_nm[0] == 0x05
                await reader.readexactly(ver_nm[1])
                writer.write(b"\x05\x00")
                await writer.drain()

                hdr = await reader.readexactly(4)
                assert hdr[0] == 0x05 and hdr[1] == 0x01
                atyp = hdr[3]
                if atyp == 0x01:
                    dest_host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
                elif atyp == 0x03:
                    ln = (await reader.readexactly(1))[0]
                    dest_host = (await reader.readexactly(ln)).decode("ascii")
                else:
                    raise AssertionError(f"Unexpected atyp {atyp}")
                dest_port = struct.unpack("!H", await reader.readexactly(2))[0]

                hop_trace.append("hop1_socks5")
                up_reader, up_writer = await asyncio.open_connection(dest_host, dest_port)
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await writer.drain()
                await _pipe_pair(reader, writer, up_reader, up_writer)
            finally:
                if up_writer:
                    up_writer.close()
                writer.close()

        hop1_srv = await asyncio.start_server(hop1_handler, "127.0.0.1", 0)
        hop1_port = hop1_srv.sockets[0].getsockname()[1]

        relay = LocalProxyChainRelay(
            [
                ProxyEndpoint("socks5", "127.0.0.1", hop1_port),
                ProxyEndpoint("http", "127.0.0.1", hop2_port, "dynuser", "dynpass"),
            ]
        )
        relay_url = await relay.start()

        try:
            # 1) Plain HTTP via curl_cffi through LocalProxyChainRelay -> Hop1 SOCKS5 -> Hop2 HTTP Auth -> Target
            def _fetch():
                return curl_requests.get(
                    f"http://mock-target.test:{target_port}/ip",
                    proxies={"http": relay_url, "https": relay_url},
                    timeout=10,
                )

            resp = await asyncio.to_thread(_fetch)
            assert resp.status_code == 200
            assert resp.json() == {"ip": "203.0.113.88"}
            assert hop_trace == ["hop1_socks5", "hop2_http_auth", "target"]

            # 2) Explicit HTTPS-style CONNECT tunnel through LocalProxyChainRelay
            hop_trace.clear()
            r, w = await asyncio.open_connection("127.0.0.1", relay.port)
            try:
                w.write(
                    f"CONNECT mock-target.test:{target_port} HTTP/1.1\r\nHost: mock-target.test:{target_port}\r\n\r\n".encode()
                )
                await w.drain()
                conn_resp = await r.readuntil(b"\r\n\r\n")
                assert b"200 Connection Established" in conn_resp

                w.write(b"GET /ip HTTP/1.1\r\nHost: mock-target.test\r\nConnection: close\r\n\r\n")
                await w.drain()
                payload = await r.read()
                assert b'{"ip":"203.0.113.88"}' in payload
                assert hop_trace == ["hop1_socks5", "hop2_http_auth", "target"]
            finally:
                w.close()
        finally:
            await relay.stop()
            for srv in (hop1_srv, hop2_srv, target_srv):
                srv.close()
                await srv.wait_closed()

    asyncio.run(_run())
