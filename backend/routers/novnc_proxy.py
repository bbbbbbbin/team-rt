from __future__ import annotations

import asyncio

import httpx
import websockets
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect

from backend.config import get_settings
from backend.routers.auth import COOKIE_NAME, is_admin_authenticated, require_admin

router = APIRouter(prefix="/novnc", tags=["novnc"])

_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
}


@router.websocket("/websockify")
async def proxy_novnc_websocket(websocket: WebSocket) -> None:
    """Admin-authenticated WebSocket proxy to internal noVNC websockify."""
    cookie_val = websocket.cookies.get(COOKIE_NAME)
    if not is_admin_authenticated(cookie_val):
        await websocket.close(code=4401, reason="Unauthorized")
        return

    port = get_settings().novnc_port
    upstream_url = f"ws://127.0.0.1:{port}/websockify"
    req_protos = [
        p.strip()
        for p in (websocket.headers.get("sec-websocket-protocol") or "").split(",")
        if p.strip()
    ]

    try:
        upstream = await websockets.connect(
            upstream_url,
            subprotocols=req_protos or None,
            max_size=None,
            ping_interval=None,
        )
    except Exception:
        await websocket.close(code=1011, reason="noVNC upstream unavailable")
        return

    await websocket.accept(subprotocol=upstream.subprotocol)

    async def client_to_upstream() -> None:
        try:
            while True:
                msg = await websocket.receive()
                if msg["type"] == "websocket.disconnect":
                    break
                if msg.get("bytes") is not None:
                    await upstream.send(msg["bytes"])
                elif msg.get("text") is not None:
                    await upstream.send(msg["text"])
        except WebSocketDisconnect:
            pass
        except Exception:
            pass

    async def upstream_to_client() -> None:
        try:
            async for data in upstream:
                if isinstance(data, bytes):
                    await websocket.send_bytes(data)
                else:
                    await websocket.send_text(data)
        except Exception:
            pass

    t1 = asyncio.create_task(client_to_upstream())
    t2 = asyncio.create_task(upstream_to_client())
    try:
        done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        try:
            await upstream.close()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass


@router.get("/{path:path}", dependencies=[Depends(require_admin)])
async def proxy_novnc_http(path: str, request: Request) -> Response:
    """Admin-authenticated HTTP reverse proxy to internal noVNC web assets."""
    port = get_settings().novnc_port
    clean_path = path.lstrip("/") or "vnc.html"
    qs = f"?{request.url.query}" if request.url.query else ""
    target_url = f"http://127.0.0.1:{port}/{clean_path}{qs}"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            upstream_resp = await client.get(target_url)
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="内部 noVNC 服务未运行（仅完整版 Docker 容器内置 noVNC；本地运行会直接弹出桌面 Chrome 窗口）",
        )

    headers = {
        k: v
        for k, v in upstream_resp.headers.items()
        if k.lower() not in _HOP_BY_HOP
    }
    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=headers,
        media_type=upstream_resp.headers.get("content-type"),
    )
