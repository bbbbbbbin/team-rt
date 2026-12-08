from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import socket
import struct
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator
from urllib.parse import unquote, urlparse

from curl_cffi import requests as curl_requests


class ProxyChainError(RuntimeError):
    pass


@dataclass
class ProxyEndpoint:
    scheme: str  # http | https | socks5
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @property
    def raw_url(self) -> str:
        auth = ""
        if self.username is not None:
            auth = f"{self.username}:{self.password or ''}@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    @property
    def masked_url(self) -> str:
        auth = f"{self.username}:***@" if self.username else ""
        return f"{self.scheme}://{auth}{self.host}:{self.port}"


def normalize_proxy_url(raw: str | None, default_scheme: str = "socks5") -> str:
    """
    Normalize a proxy string into scheme://[user:pass@]host:port.
    Supports:
      - scheme://user:pass@host:port
      - scheme://host:port:user:pass  (common residential proxy generator format)
      - user:pass@host:port
      - host:port@user:pass           (reverse @ format)
      - host:port:user:pass           (711Proxy default copy format)
      - host:port
    """
    text = (raw or "").strip()
    if not text:
        return ""

    scheme = default_scheme
    rest = text
    m = re.match(r"^(https?|socks5h?|socks4)://(.+)$", text, re.IGNORECASE)
    if m:
        scheme = m.group(1).lower()
        rest = m.group(2).strip()

    if "@" in rest:
        left, right = rest.rsplit("@", 1)
        # Detect reverse format host:port@user:pass (left looks like host:numeric_port, right doesn't)
        l_parts = left.rsplit(":", 1)
        r_parts = right.rsplit(":", 1)
        if (
            len(l_parts) == 2
            and l_parts[1].isdigit()
            and ("." in l_parts[0] or l_parts[0] == "localhost")
            and not (len(r_parts) == 2 and r_parts[1].isdigit() and "." in r_parts[0])
        ):
            return f"{scheme}://{right}@{left}"
        return f"{scheme}://{rest}"

    parts = rest.split(":")
    if len(parts) >= 4 and parts[1].isdigit():
        host = parts[0]
        port = parts[1]
        user = parts[2]
        pwd = ":".join(parts[3:])
        return f"{scheme}://{user}:{pwd}@{host}:{port}"
    return f"{scheme}://{rest}"


def rewrite_localhost_for_docker(proxy_url: str, in_docker: bool, enabled: bool = True) -> str:
    """When running inside Docker, rewrite 127.0.0.1/localhost proxy host to host.docker.internal."""
    if not proxy_url or not in_docker or not enabled:
        return proxy_url
    parsed = urlparse(proxy_url)
    if (parsed.hostname or "").lower() in {"127.0.0.1", "localhost"}:
        # Replace only the host portion inside netloc
        userinfo = ""
        if parsed.username is not None:
            userinfo = parsed.username
            if parsed.password is not None:
                userinfo += f":{parsed.password}"
            userinfo += "@"
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{userinfo}host.docker.internal{port_part}"
    return proxy_url


def parse_proxy_endpoint(raw: str | None, default_scheme: str = "http") -> ProxyEndpoint | None:
    normalized = normalize_proxy_url(raw, default_scheme=default_scheme)
    if not normalized:
        return None
    parsed = urlparse(normalized)
    if not parsed.hostname or not parsed.port:
        raise ProxyChainError(f"无效的代理地址格式: {raw}")
    scheme = (parsed.scheme or default_scheme).lower()
    if scheme == "socks5h":
        scheme = "socks5"
    if scheme not in {"http", "https", "socks5"}:
        raise ProxyChainError(f"暂不支持的代理协议: {scheme}（支持 http / socks5）")
    return ProxyEndpoint(
        scheme=scheme,
        host=parsed.hostname,
        port=int(parsed.port),
        username=unquote(parsed.username) if parsed.username is not None else None,
        password=unquote(parsed.password) if parsed.password is not None else None,
    )


_REGION_TOKEN_RE = re.compile(r"(?i)(region-)[a-z]{2}\b")
_LITERAL_SESSION_TOKEN_RE = re.compile(r"(?i)(-session-)([A-Za-z0-9]{4,32})(?=(?:-|$|:|@))")
_SESSION_PLACEHOLDERS = (
    "{acct_session8}",
    "{session8}",
    "{session}",
    "{sid}",
    "{rand}",
    "{rand8}",
    "{rand16}",
    "{ts}",
)
_PROXY_NETWORK_ERROR_RE = re.compile(
    r"(?i)("
    r"ERR_TUNNEL_CONNECTION_FAILED|"
    r"ERR_EMPTY_RESPONSE|"
    r"ERR_PROXY_CONNECTION_FAILED|"
    r"ERR_CONNECTION_CLOSED|"
    r"ERR_CONNECTION_RESET|"
    r"ERR_CONNECTION_ABORTED|"
    r"ERR_CONNECTION_REFUSED|"
    r"ERR_CONNECTION_FAILED|"
    r"ERR_TIMED_OUT|"
    r"ERR_SSL_PROTOCOL_ERROR|"
    r"ERR_SSL_VERSION_OR_CIPHER_MISMATCH|"
    r"ERR_SOCKS_CONNECTION_FAILED|"
    r"ERR_HTTP2_PROTOCOL_ERROR|"
    r"ERR_NAME_NOT_RESOLVED|"
    r"ERR_INTERNET_DISCONNECTED|"
    r"ERR_NETWORK_CHANGED|"
    r"ERR_CERT_|"
    r"502 Bad Gateway|"
    r"503 Service Unavailable|"
    r"504 Gateway Timeout|"
    r"407 Proxy Authentication|"
    r"CONNECT tunnel failed|"
    r"ProxyChainError|"
    r"ProxyError|"
    r"SOCKS5|HTTP 代理 CONNECT|"
    r"Connection reset by peer|"
    r"Empty reply from server|"
    r"Recv failure|"
    r"Failed to connect|"
    r"Could not resolve proxy|"
    r"Timeout \d+ms exceeded|"
    r"timed out|TimeoutError"
    r")"
)


def is_rotatable_proxy_template(template: str | None) -> bool:
    """Return True if a proxy URL/template supports switching 711/residential sessions."""
    raw = (template or "").strip()
    if not raw:
        return False
    if any(tok in raw for tok in _SESSION_PLACEHOLDERS):
        return True
    return bool(_LITERAL_SESSION_TOKEN_RE.search(raw))


def is_proxy_network_error(err: str | BaseException | None) -> bool:
    """Detect transport/proxy/tunnel failures that warrant switching to a fresh 711 session."""
    if err is None:
        return False
    if isinstance(err, (ProxyChainError, TimeoutError, asyncio.TimeoutError, OSError)):
        return True
    msg = str(err)
    if not msg:
        return False
    low = msg.lower()
    if "is interrupted by another navigation" in low:
        return False
    return bool(_PROXY_NETWORK_ERROR_RE.search(msg))


def apply_region_to_proxy(proxy_url: str | None, region: str | None) -> str | None:
    """Rewrite the ``region-XX`` token in a proxy URL to the chosen country.

    Only touches URLs that actually carry a ``region-XX`` token (711Proxy /
    trustsource style). Other proxies are returned unchanged so arbitrary
    credentials are never mangled.
    """
    if not proxy_url or not region:
        return proxy_url
    reg = region.strip().upper()
    if len(reg) != 2 or not reg.isalpha():
        return proxy_url
    return _REGION_TOKEN_RE.sub(lambda m: f"{m.group(1)}{reg}", proxy_url)


def render_dynamic_template(template: str, account_hint: str = "") -> str:
    """
    Substitute rotating session placeholders in a dynamic proxy template URL.
    Supported placeholders:
      {acct_session8}   -> deterministic 8-digit numeric session ID per account (long sticky per account!)
      {session8}        -> random 8-digit numeric session ID per task (711Proxy official format: -session-12345678)
      {session} / {sid} -> 12-char hex session token (sticky per call/login)
      {rand} / {rand8}  -> 8-char hex random string
      {rand16}          -> 16-char hex random string
      {ts}              -> unix timestamp
      {account}         -> sanitized account identifier
    """
    sid = secrets.token_hex(6)
    sid8_num = f"{secrets.randbelow(90000000) + 10000000}"
    safe_acc = re.sub(r"[^A-Za-z0-9]+", "", account_hint or "acct")[:16] or "acct"
    acct_hash_int = int(hashlib.sha256((account_hint or "default").lower().encode("utf-8")).hexdigest()[:12], 16)
    acct_sid8 = f"{(acct_hash_int % 90000000) + 10000000}"
    replacements = {
        "{acct_session8}": acct_sid8,
        "{session8}": sid8_num,
        "{session}": sid,
        "{sid}": sid,
        "{rand}": secrets.token_hex(4),
        "{rand8}": secrets.token_hex(4),
        "{rand16}": secrets.token_hex(8),
        "{ts}": str(int(time.time())),
        "{account}": safe_acc,
    }
    out = template.strip()
    replaced_any_session = False
    for k, v in replacements.items():
        if k in out:
            out = out.replace(k, v)
            if k in _SESSION_PLACEHOLDERS:
                replaced_any_session = True
    # If caller explicitly rotated session (account_hint carries "#s<N>") and the
    # template used a literal 711Proxy "-session-12345678" token without braces,
    # swap that literal token to the deterministic rotated 8-digit session ID.
    if not replaced_any_session and "#s" in (account_hint or "") and _LITERAL_SESSION_TOKEN_RE.search(out):
        out = _LITERAL_SESSION_TOKEN_RE.sub(lambda m: f"{m.group(1)}{acct_sid8}", out, count=1)
    return out


def _extract_proxy_from_api_text(
    body: str,
    default_scheme: str = "http",
    default_user: str = "",
    default_pass: str = "",
) -> str:
    text = (body or "").strip()
    if not text:
        raise ProxyChainError("动态代理 API 返回内容为空")

    # Try JSON payloads (common formats: {"ip":..., "port":...}, {"data":[{"ip":..., "port":...}]}, {"proxy": ...})
    if text.startswith("{") or text.startswith("["):
        try:
            obj = json.loads(text)
            candidates: list[Any] = []
            if isinstance(obj, list):
                candidates = obj
            elif isinstance(obj, dict):
                for key in ("data", "list", "proxies", "result", "items"):
                    val = obj.get(key)
                    if isinstance(val, list) and val:
                        candidates = val
                        break
                    if isinstance(val, dict):
                        candidates = [val]
                        break
                if not candidates:
                    candidates = [obj]

            for item in candidates:
                if isinstance(item, str) and ":" in item:
                    return _attach_default_auth(item.strip(), default_scheme, default_user, default_pass)
                if isinstance(item, dict):
                    if item.get("proxy"):
                        return _attach_default_auth(str(item["proxy"]).strip(), default_scheme, default_user, default_pass)
                    ip = item.get("ip") or item.get("host") or item.get("server")
                    port = item.get("port")
                    if ip and port:
                        u = item.get("username") or item.get("user") or default_user
                        p = item.get("password") or item.get("pass") or item.get("pwd") or default_pass
                        sch = str(item.get("scheme") or item.get("protocol") or default_scheme).lower()
                        return _attach_default_auth(f"{ip}:{port}", sch, str(u or ""), str(p or ""))
        except json.JSONDecodeError:
            pass

    # Line-based plain text (ip:port, ip:port:user:pass, scheme://user:pass@ip:port)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "://" in line:
            return normalize_proxy_url(line, default_scheme=default_scheme)
        parts = line.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            return _attach_default_auth(line, default_scheme, default_user, default_pass)
        if len(parts) == 4 and parts[1].isdigit():
            return _attach_default_auth(f"{parts[0]}:{parts[1]}", default_scheme, parts[2], parts[3])

    raise ProxyChainError(f"无法从动态代理 API 响应中解析代理地址: {text[:200]}")


def _attach_default_auth(addr: str, scheme: str, user: str = "", password: str = "") -> str:
    if "://" in addr:
        return addr
    sch = scheme.lower() if scheme else "http"
    if sch == "socks5h":
        sch = "socks5"
    if user:
        return f"{sch}://{user}:{password}@{addr}"
    return f"{sch}://{addr}"


def fetch_dynamic_proxy_from_api_sync(
    api_url: str,
    *,
    via_base_proxy: str = "",
    default_scheme: str = "http",
    default_user: str = "",
    default_pass: str = "",
) -> str:
    proxies = None
    if via_base_proxy:
        p = via_base_proxy
        if p.lower().startswith("socks5://"):
            p = "socks5h://" + p[len("socks5://") :]
        proxies = {"http": p, "https": p}
    resp = curl_requests.get(api_url.strip(), proxies=proxies, timeout=20)
    if resp.status_code != 200:
        raise ProxyChainError(f"拉取动态代理 API 失败 (HTTP {resp.status_code}): {resp.text[:200]}")
    return _extract_proxy_from_api_text(
        resp.text,
        default_scheme=default_scheme,
        default_user=default_user,
        default_pass=default_pass,
    )


# ---------- Low-level Async SOCKS5 & HTTP CONNECT Tunnel Handshakes ----------

async def _handshake_socks5(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    proxy: ProxyEndpoint,
    dest_host: str,
    dest_port: int,
    timeout: float = 20.0,
) -> None:
    """RFC 1928 / RFC 1929 SOCKS5 handshake over an already-connected stream."""
    methods = [0x00]
    if proxy.username is not None:
        methods.append(0x02)
    writer.write(bytes([0x05, len(methods), *methods]))
    await writer.drain()

    greeting_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if greeting_resp[0] != 0x05:
        raise ProxyChainError(f"SOCKS5 协议版本不匹配 ({proxy.host}:{proxy.port})")
    chosen = greeting_resp[1]
    if chosen == 0xFF:
        raise ProxyChainError(f"SOCKS5 代理拒绝认证方式 ({proxy.host}:{proxy.port})")

    if chosen == 0x02:
        u_bytes = (proxy.username or "").encode("utf-8")
        p_bytes = (proxy.password or "").encode("utf-8")
        if len(u_bytes) > 255 or len(p_bytes) > 255:
            raise ProxyChainError("SOCKS5 用户名或密码过长")
        writer.write(bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
        await writer.drain()
        auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if auth_resp[1] != 0x00:
            raise ProxyChainError(f"SOCKS5 用户名/密码认证失败 ({proxy.host}:{proxy.port})")

    # Build CONNECT request using ATYP (IPv4 / IPv6 / Domain)
    req = bytearray([0x05, 0x01, 0x00])
    packed_ip = None
    try:
        packed_ip = socket.inet_pton(socket.AF_INET, dest_host)
        req.append(0x01)
        req.extend(packed_ip)
    except OSError:
        try:
            packed_ip = socket.inet_pton(socket.AF_INET6, dest_host)
            req.append(0x04)
            req.extend(packed_ip)
        except OSError:
            host_bytes = dest_host.encode("idna")
            req.append(0x03)
            req.append(len(host_bytes))
            req.extend(host_bytes)

    req.extend(struct.pack("!H", dest_port))
    writer.write(bytes(req))
    await writer.drain()

    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    if hdr[0] != 0x05 or hdr[1] != 0x00:
        raise ProxyChainError(f"SOCKS5 连接目标 {dest_host}:{dest_port} 失败 (REP=0x{hdr[1]:02x})")

    atyp = hdr[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
        await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)
    else:
        raise ProxyChainError(f"SOCKS5 返回未知 ATYP={atyp}")


async def _handshake_http_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    proxy: ProxyEndpoint,
    dest_host: str,
    dest_port: int,
    timeout: float = 20.0,
) -> None:
    """HTTP CONNECT handshake over an already-connected stream."""
    host_hdr = f"[{dest_host}]:{dest_port}" if ":" in dest_host else f"{dest_host}:{dest_port}"
    lines = [
        f"CONNECT {host_hdr} HTTP/1.1",
        f"Host: {host_hdr}",
        "Proxy-Connection: Keep-Alive",
    ]
    if proxy.username is not None:
        creds = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
        b64 = base64.b64encode(creds).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {b64}")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    writer.write(raw_req)
    await writer.drain()

    raw_resp = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    status_line = raw_resp.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
    parts = status_line.split(" ", 2)
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if code != 200:
        raise ProxyChainError(f"HTTP 代理 CONNECT {dest_host}:{dest_port} 失败 ({status_line})")


async def dial_proxy_chain(
    hops: list[ProxyEndpoint],
    dest_host: str,
    dest_port: int,
    timeout: float = 20.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """
    Open a TCP stream chained through 1..N proxies (SOCKS5 or HTTP CONNECT) to dest_host:dest_port.
    Example 2-hop chain:
      hops = [ProxyEndpoint(socks5, 127.0.0.1, 10808), ProxyEndpoint(http, gate.dyn.io, 7777, user, pass)]
      1. TCP connect -> 127.0.0.1:10808
      2. SOCKS5 CONNECT -> gate.dyn.io:7777
      3. HTTP CONNECT -> dest_host:dest_port
    """
    if not hops:
        return await asyncio.wait_for(asyncio.open_connection(dest_host, dest_port), timeout=timeout)

    first = hops[0]
    reader, writer = await asyncio.wait_for(asyncio.open_connection(first.host, first.port), timeout=timeout)
    try:
        for idx, hop in enumerate(hops):
            if idx + 1 < len(hops):
                nxt = hops[idx + 1]
                next_host, next_port = nxt.host, nxt.port
            else:
                next_host, next_port = dest_host, dest_port

            if hop.scheme == "socks5":
                await _handshake_socks5(reader, writer, hop, next_host, next_port, timeout=timeout)
            else:
                await _handshake_http_connect(reader, writer, hop, next_host, next_port, timeout=timeout)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


class LocalProxyChainRelay:
    """
    Lightweight loopback HTTP proxy server (127.0.0.1:<ephemeral_port>) that tunnels all
    HTTPS (CONNECT) and HTTP requests through a multi-hop proxy chain.
    Works seamlessly with both Playwright Chromium and curl_cffi.
    """

    def __init__(self, hops: list[ProxyEndpoint], connect_timeout: float = 20.0) -> None:
        self.hops = hops
        self.connect_timeout = connect_timeout
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> str:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.local_url

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    @staticmethod
    async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await src.read(65536)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        remote_writer: asyncio.StreamWriter | None = None
        try:
            raw_head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            lines = raw_head.split(b"\r\n")
            req_line = lines[0].decode("latin-1", errors="ignore")
            parts = req_line.split(" ")
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]

            if method == "CONNECT":
                dest_host, dest_port = self._parse_host_port(target, 443)
                remote_reader, remote_writer = await dial_proxy_chain(
                    self.hops, dest_host, dest_port, timeout=self.connect_timeout
                )
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
            else:
                # Plain HTTP proxy request: extract target host/port and rewrite absolute-form URL to origin-form
                parsed = urlparse(target)
                if not parsed.hostname:
                    client_writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    await client_writer.drain()
                    return
                dest_host = parsed.hostname
                dest_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                origin_path = parsed.path or "/"
                if parsed.query:
                    origin_path = f"{origin_path}?{parsed.query}"

                remote_reader, remote_writer = await dial_proxy_chain(
                    self.hops, dest_host, dest_port, timeout=self.connect_timeout
                )
                # Forward rewritten headers without Proxy-Connection / Proxy-Authorization
                rebuilt_headers = [f"{method} {origin_path} {version}".encode("latin-1")]
                for hline in lines[1:]:
                    if not hline:
                        continue
                    low = hline.lower()
                    if low.startswith(b"proxy-connection:") or low.startswith(b"proxy-authorization:"):
                        continue
                    rebuilt_headers.append(hline)
                remote_writer.write(b"\r\n".join(rebuilt_headers) + b"\r\n\r\n")
                await remote_writer.drain()

            t1 = asyncio.create_task(self._pipe(client_reader, remote_writer))
            t2 = asyncio.create_task(self._pipe(remote_reader, client_writer))
            await asyncio.gather(t1, t2, return_exceptions=True)
        except Exception:
            try:
                client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await client_writer.drain()
            except Exception:
                pass
        finally:
            for w in (remote_writer, client_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

    @staticmethod
    def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
        if authority.startswith("["):
            # IPv6 [::1]:443
            end = authority.find("]")
            host = authority[1:end]
            rest = authority[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
            return host, port
        if ":" in authority:
            host, p = authority.rsplit(":", 1)
            return host, int(p) if p.isdigit() else default_port
        return authority, default_port


@asynccontextmanager
async def open_proxy_session(
    hops: list[ProxyEndpoint],
    *,
    force_relay: bool = False,
) -> AsyncIterator[tuple[str, str]]:
    """
    Async context manager returning (effective_proxy_url_for_clients, human_chain_description).
    - 0 hops -> ("", "直连")
    - 1 hop without complex chaining -> still supports local relay if SOCKS5+auth (Chromium compatibility!)
      or when force_relay=True (needed for standalone Chrome CLI --proxy-server without auth popups).
    - 2+ hops (e.g. 127.0.0.1:10808 -> Dynamic Proxy) -> launches LocalProxyChainRelay on loopback!
    """
    if not hops:
        yield "", "直连"
        return

    desc = " → ".join(h.masked_url for h in hops)
    # Use local HTTP relay whenever chaining >=2 hops, SOCKS5+auth, or force_relay (standalone Chrome CLI)
    needs_relay = (
        force_relay
        or len(hops) >= 2
        or (hops[0].scheme == "socks5" and hops[0].username is not None)
    )
    if not needs_relay:
        yield hops[0].raw_url, desc
        return

    relay = LocalProxyChainRelay(hops)
    local_url = await relay.start()
    try:
        yield local_url, desc
    finally:
        await relay.stop()
