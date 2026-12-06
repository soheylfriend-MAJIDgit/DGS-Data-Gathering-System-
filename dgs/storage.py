"""بازرسی سریع پوشه‌های آرشیو DGS در Google Drive یا فضای محلی."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from dgs.utils import fa_digits, fa_number, human_size


def _count_files_shallow(directory: Path, limit: int = 5000) -> tuple[int, int]:
    """شمارش سریع تعداد و حجم فایل‌ها در پوشه خروجی (بدون کندکردن Google Drive)."""
    if not directory.exists() or not directory.is_dir():
        return 0, 0
    count = 0
    total_size = 0
    try:
        for entry in directory.iterdir():
            if count >= limit:
                break
            if entry.is_file() and not entry.name.endswith(".part"):
                count += 1
                try:
                    total_size += entry.stat().st_size
                except OSError:
                    pass
    except OSError:
        pass
    return count, total_size


def list_dgs_archives(storage_root: Path, max_folders: int = 40) -> list[dict[str, Any]]:
    """
    شناسایی سریع پوشه‌های ساخته‌شده توسط DGS (تلگرام یا استخراج لینک) در storage_root.
    پوشه‌های غیرمرتبط در Google Drive اسکن عمیق نمی‌شوند تا سرعت بالا بماند.
    """
    if not storage_root.exists():
        return []

    archives: list[dict[str, Any]] = []
    try:
        entries = list(storage_root.iterdir())
    except OSError:
        return []

    for entry in entries:
        if len(archives) >= max_folders:
            break
        if entry.name.startswith(".") or entry.name == "DGS_Logs" or not entry.is_dir():
            continue

        tg_state = entry / "archiver_state.json"
        tg_db = entry / "archive.sqlite3"
        tg_jsonl = entry / "messages.jsonl"

        link_state = entry / "link_collector_state.json"
        link_db = entry / "links_collector.sqlite3"

        is_tg = tg_state.exists() or tg_db.exists() or tg_jsonl.exists()
        is_link = link_state.exists() or link_db.exists()
        if not is_tg and not is_link:
            continue

        kind = "both" if (is_tg and is_link) else ("telegram" if is_tg else "links")
        kind_label = (
            "تلگرام + لینک"
            if kind == "both"
            else ("آرشیو تلگرام" if kind == "telegram" else "استخراج لینک")
        )

        media_count, media_size = _count_files_shallow(entry / "media") if is_tg else (0, 0)
        file_count, file_size = _count_files_shallow(entry / "files") if is_link else (0, 0)

        resume_available = False
        status_label = "آماده"
        updated_at = ""

        for sf in (tg_state, link_state):
            if sf.exists():
                try:
                    payload = json.loads(sf.read_text(encoding="utf-8"))
                    st = str(payload.get("status") or "")
                    if st in {"archiving", "analyzing", "downloading", "paused", "error", "failed", "completed_with_errors"}:
                        resume_available = True
                        status_label = "نیمه‌تمام / دارای خطا (قابل ادامه)" if st in {"failed", "completed_with_errors"} else "نیمه‌تمام (قابل ادامه)"
                    elif st == "completed" and not resume_available:
                        status_label = "تکمیل‌شده"
                    ts = str(payload.get("updated_at") or "")
                    if ts > updated_at:
                        updated_at = ts
                except Exception:
                    pass

        if not updated_at:
            try:
                mtime = entry.stat().st_mtime
                updated_at = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
            except OSError:
                updated_at = "—"

        total_files = media_count + file_count
        total_bytes = media_size + file_size
        archives.append(
            {
                "name": entry.name,
                "path": str(entry),
                "kind": kind,
                "kind_label": kind_label,
                "file_count": total_files,
                "file_count_fa": fa_number(total_files),
                "total_size": total_bytes,
                "total_size_fa": human_size(total_bytes),
                "resume_available": resume_available,
                "status_label": status_label,
                "updated_at": updated_at.replace("T", " "),
                "updated_at_fa": fa_digits(updated_at.replace("T", " ")),
            }
        )

    archives.sort(key=lambda item: item["updated_at"], reverse=True)
    return archives
