from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any

from backend import database
from backend.config import get_settings

logger = logging.getLogger(__name__)

_BACKUP_PREFIX = "team-rt-"
_BACKUP_SUFFIXES = (".db.gz", ".db")


def resolve_sqlite_db_path() -> Path | None:
    """Resolve the active file-backed SQLite database path from SQLAlchemy engine/settings."""
    eng = database.engine
    url = str(eng.url)
    if not url.startswith("sqlite"):
        return None
    db_file = eng.url.database
    if not db_file or db_file == ":memory:":
        return None
    return Path(db_file)


def default_backup_dir() -> Path:
    return get_settings().data_path / "backups"


def _chmod_owner_only(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _is_backup_file(p: Path) -> bool:
    return p.is_file() and p.name.startswith(_BACKUP_PREFIX) and any(
        p.name.endswith(sfx) for sfx in _BACKUP_SUFFIXES
    )


def list_backups(backup_dir: Path | None = None) -> list[dict[str, Any]]:
    target_dir = backup_dir or default_backup_dir()
    if not target_dir.exists():
        return []
    files = sorted(
        (p for p in target_dir.iterdir() if _is_backup_file(p)),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    items: list[dict[str, Any]] = []
    for p in files:
        st = p.stat()
        dt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        items.append(
            {
                "filename": p.name,
                "size_bytes": int(st.st_size),
                "size_kb": round(st.st_size / 1024.0, 1),
                "created_at": dt,
            }
        )
    return items


def create_sqlite_backup(
    backup_dir: Path | None = None,
    *,
    db_path: Path | None = None,
    keep: int = 14,
    include_secret_key: bool = True,
    compress: bool = True,
) -> dict[str, Any]:
    """
    Create a transaction-safe online SQLite backup using sqlite3.Connection.backup().
    Safe to run while the web app and login worker are actively writing in WAL mode.
    """
    src_db = db_path or resolve_sqlite_db_path()
    if src_db is None or not src_db.exists():
        raise FileNotFoundError("未找到本地 SQLite 数据库文件，无法执行备份")

    target_dir = backup_dir or default_backup_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_dir, 0o700)
    except OSError:
        pass

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = ".db.gz" if compress else ".db"
    final_path = target_dir / f"{_BACKUP_PREFIX}{stamp}{suffix}"
    # Avoid collision if triggered twice in the same second
    seq = 1
    while final_path.exists():
        final_path = target_dir / f"{_BACKUP_PREFIX}{stamp}-{seq}{suffix}"
        seq += 1

    fd, tmp_raw_str = tempfile.mkstemp(prefix=".team-rt-bak-", suffix=".db", dir=str(target_dir))
    os.close(fd)
    tmp_raw = Path(tmp_raw_str)
    try:
        src_conn = sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True, timeout=30.0)
        dst_conn = sqlite3.connect(str(tmp_raw), timeout=30.0)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        if compress:
            tmp_gz = tmp_raw.with_suffix(".db.gz")
            with tmp_raw.open("rb") as fin, gzip.open(tmp_gz, "wb", compresslevel=6) as fout:
                shutil.copyfileobj(fin, fout)
            _chmod_owner_only(tmp_gz)
            os.replace(tmp_gz, final_path)
            tmp_raw.unlink(missing_ok=True)
        else:
            _chmod_owner_only(tmp_raw)
            os.replace(tmp_raw, final_path)
    except Exception:
        tmp_raw.unlink(missing_ok=True)
        tmp_raw.with_suffix(".db.gz").unlink(missing_ok=True)
        raise

    # Keep an owner-only copy of .secret_key alongside backups so DB snapshots remain decryptable
    key_copied = False
    if include_secret_key:
        src_key = src_db.parent / ".secret_key"
        if src_key.exists():
            dst_key = target_dir / ".secret_key"
            if not dst_key.exists() or dst_key.read_bytes() != src_key.read_bytes():
                shutil.copy2(src_key, dst_key)
            _chmod_owner_only(dst_key)
            key_copied = True

    # Prune backups older than keep count
    pruned = 0
    keep_n = max(1, int(keep))
    existing = sorted(
        (p for p in target_dir.iterdir() if _is_backup_file(p)),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in existing[keep_n:]:
        try:
            stale.unlink()
            pruned += 1
        except OSError:
            pass

    st = final_path.stat()
    created_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "filename": final_path.name,
        "path": str(final_path),
        "size_bytes": int(st.st_size),
        "size_kb": round(st.st_size / 1024.0, 1),
        "created_at": created_iso,
        "retained_count": min(len(existing), keep_n),
        "pruned_count": pruned,
        "secret_key_backed_up": key_copied,
    }


def _main() -> None:
    parser = argparse.ArgumentParser(description="Create a transaction-safe online SQLite backup for Team-RT")
    parser.add_argument("--db", type=Path, default=None, help="Source SQLite DB path (defaults to app DB)")
    parser.add_argument("--dest", type=Path, default=None, help="Backup destination directory")
    parser.add_argument("--keep", type=int, default=14, help="Number of recent backups to retain")
    parser.add_argument("--no-compress", action="store_true", help="Store raw .db instead of .db.gz")
    args = parser.parse_args()

    res = create_sqlite_backup(
        backup_dir=args.dest,
        db_path=args.db,
        keep=args.keep,
        include_secret_key=True,
        compress=not args.no_compress,
    )
    print(
        f"backup_ok file={res['filename']} size_kb={res['size_kb']} "
        f"retained={res['retained_count']} pruned={res['pruned_count']} key={res['secret_key_backed_up']}"
    )


if __name__ == "__main__":
    _main()
