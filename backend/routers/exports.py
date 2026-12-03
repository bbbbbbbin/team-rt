from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.routers.auth import require_admin
from backend.schemas import ExportRequest
from backend.services.export_service import render_export
from backend.services.settings_service import write_log

router = APIRouter(prefix="/api/exports", tags=["exports"], dependencies=[Depends(require_admin)])


@router.post("/preview")
def preview_export(payload: ExportRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    if payload.format == "cpa_zip":
        content, _, filename, count = render_export(db, payload)
        return {
            "count": count,
            "filename": filename,
            "is_binary": True,
            "size_bytes": len(content),
            "preview": f"ZIP 压缩包（内含 {count} 个 CLIProxyAPI codex-*.json 文件，共 {len(content)} 字节），请点击下载。",
        }
    content, _, filename, count = render_export(db, payload)
    text = content.decode("utf-8", errors="replace")
    return {
        "count": count,
        "filename": filename,
        "is_binary": False,
        "size_bytes": len(content),
        "preview": text,
    }


@router.post("/download")
def download_export(payload: ExportRequest, db: Session = Depends(get_db)) -> Response:
    content, media_type, filename, count = render_export(db, payload)
    if count == 0:
        raise HTTPException(status_code=400, detail="当前筛选条件下没有可导出的账号/RT")
    write_log(db, "export", f"导出 {count} 条凭证（格式: {payload.format}，角色: {payload.role}）")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Count": str(count),
        },
    )
