from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.routers.auth import require_admin
from backend.schemas import ExportRequest
from backend.services.export_service import query_accounts_for_export, render_export
from backend.services.settings_service import write_log

router = APIRouter(prefix="/api/exports", tags=["exports"], dependencies=[Depends(require_admin)])


@router.post("/count")
def count_export_matches(payload: ExportRequest, db: Session = Depends(get_db)) -> dict[str, int]:
    accounts = query_accounts_for_export(db, payload)
    rt_ready = sum(1 for a in accounts if a.refresh_token_enc)
    return {"count": len(accounts), "rt_ready_count": rt_ready}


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
    extra_parts = []
    if (payload.account_search or "").strip():
        extra_parts.append("账号关键词")
    if payload.auth_status != "all":
        extra_parts.append(f"状态:{payload.auth_status}")
    if payload.totp_status != "all":
        extra_parts.append(f"2FA:{payload.totp_status}")
    if payload.label != "all":
        extra_parts.append(f"标签:{payload.label}")
    if payload.email_domain != "all":
        extra_parts.append(f"域名:{payload.email_domain}")
    if payload.at_status != "all":
        extra_parts.append(f"AT:{payload.at_status}")
    if payload.has_st is not None:
        extra_parts.append(f"ST:{'有' if payload.has_st else '无'}")
    if payload.created_from or payload.created_to:
        extra_parts.append(f"导入日:{payload.created_from or '*'}~{payload.created_to or '*'}")
    if payload.team_ids:
        extra_parts.append(f"指定空间:{len(payload.team_ids)}个")
    elif payload.team_id is not None:
        extra_parts.append(f"Team#{payload.team_id}")
    if payload.team_status != "all":
        extra_parts.append(f"空间状态:{payload.team_status}")
    if payload.team_expiry != "all":
        extra_parts.append(f"空间到期:{payload.team_expiry}")
    if payload.expiry_from or payload.expiry_to:
        extra_parts.append(f"到期日:{payload.expiry_from or '*'}~{payload.expiry_to or '*'}")
    if payload.team_created_from or payload.team_created_to:
        extra_parts.append(f"建车日:{payload.team_created_from or '*'}~{payload.team_created_to or '*'}")
    if (payload.team_search or "").strip():
        extra_parts.append("空间关键词")
    if (payload.co_owner_email or "").strip():
        extra_parts.append(f"子所有者:{payload.co_owner_email.strip()}")
    if payload.member_account_id is not None:
        extra_parts.append(f"子号空间#{payload.member_account_id}")
    if payload.has_seats is not None:
        extra_parts.append(f"空位:{'有' if payload.has_seats else '满'}")
    if payload.pending_invites != "all":
        extra_parts.append(f"待邀:{payload.pending_invites}")
    if payload.dual_owner != "all":
        extra_parts.append(f"双所有者:{payload.dual_owner}")
    if payload.space_count != "all":
        extra_parts.append(f"空间数:{payload.space_count}")
    if payload.workspace_role != "all":
        extra_parts.append(f"空间角色:{payload.workspace_role}")
    extra_txt = f"，筛选: {' / '.join(extra_parts)}" if extra_parts else ""
    write_log(db, "export", f"导出 {count} 条凭证（格式: {payload.format}，角色: {payload.role}{extra_txt}）")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Count": str(count),
        },
    )
