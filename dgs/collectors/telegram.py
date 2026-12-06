"""
موتور Telegram Cloud Archiver (نسخه ارتقایافته بر پایه v1.5 تاییدشده کاربر).
- حلقه asyncio اختصاصی برای Telethon بدون تداخل با FastAPI / Gradio
- SQLite روی دیسک محلی (WAL) + همگام‌سازی دوره‌ای و نهایی به Google Drive
- ذخیره امن نشست در Drive و بازیابی خودکار نشست آسیب‌دیده
- گزارش دقیق نوع محتوا و پسوندها (PDF همیشه در ردیف نخست)
- پشتیبانی از بازه حجم (حداقل و حداکثر MB) یا بدون محدودیت
- بدون ذخیره یا چاپ API HASH، کد ورود یا رمز دومرحله‌ای در لاگ و فایل
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sqlite3
import threading
import traceback
from collections import deque
from concurrent.futures import TimeoutError as FutureTimeoutError
from pathlib import Path
from typing import Any

from dgs.config import StorageConfig, strip_storage_root_prefix
from dgs.utils import (
    ascii_digits,
    fa_digits,
    fa_number,
    human_size,
    normalize_extension_list,
    parse_float_input,
    redact_text_secrets,
    safe_filename,
    safe_folder_name,
    tehran_datetime_str,
    tehran_iso_str,
    tehran_time_str,
)

try:
    from telethon import TelegramClient, errors as tg_errors
    from telethon.tl.types import (
        DocumentAttributeAnimated,
        DocumentAttributeAudio,
        DocumentAttributeVideo,
        MessageMediaPhoto,
    )
    TELETHON_AVAILABLE = True
except Exception:
    TelegramClient = None  # type: ignore
    tg_errors = None  # type: ignore
    TELETHON_AVAILABLE = False


MEDIA_LABELS = {
    "photo": "عکس",
    "video": "ویدیو",
    "document": "فایل / سند",
    "music": "موزیک",
    "voice": "ویس",
    "video_note": "ویدیو پیام",
    "gif": "گیف",
}

STEP_NAMES = {
    "storage": "آماده‌سازی محل ذخیره",
    "telegram": "اتصال به تلگرام",
    "login": "ورود به حساب",
    "channel": "پیداکردن و تحلیل کانال",
    "archive": "آرشیو پیام‌ها",
    "export": "ساخت خروجی JSONL",
}

STEP_LABELS_FA = {
    "pending": "در انتظار",
    "running": "در حال انجام",
    "done": "انجام شد",
    "error": "خطا",
    "skipped": "لازم نبود",
    "paused": "متوقف‌شده",
}


def telegram_error_text(exc: Exception) -> str:
    """ترجمه خطاهای Telethon به پیام فارسی واضح بدون افشای اطلاعات حساس."""
    if TELETHON_AVAILABLE and tg_errors is not None:
        if isinstance(exc, tg_errors.ApiIdInvalidError):
            return "API ID یا API HASH صحیح نیست."
        if isinstance(exc, tg_errors.PhoneNumberInvalidError):
            return "شماره تلفن معتبر نیست. شماره را با کد کشور بنویسید؛ مانند +98912..."
        if isinstance(exc, tg_errors.PhoneNumberBannedError):
            return "این شماره از طرف تلگرام مسدود شده است."
        if isinstance(exc, tg_errors.PhoneCodeInvalidError):
            return "کد ورود صحیح نیست."
        if isinstance(exc, tg_errors.PhoneCodeExpiredError):
            return "کد ورود منقضی شده است؛ دوباره کد بفرستید."
        if isinstance(exc, tg_errors.PasswordHashInvalidError):
            return "رمز دومرحله‌ای صحیح نیست."
        if isinstance(exc, tg_errors.FloodWaitError):
            return f"تلگرام محدودیت موقت اعمال کرده است؛ {fa_number(exc.seconds)} ثانیه صبر کنید."
        if isinstance(exc, tg_errors.ChannelPrivateError):
            return "کانال خصوصی است یا این حساب به آن دسترسی ندارد."
        if isinstance(exc, tg_errors.UsernameNotOccupiedError):
            return "نام کاربری کانال پیدا نشد."
        if isinstance(exc, tg_errors.UsernameInvalidError):
            return "نام کاربری کانال نامعتبر است."
    return redact_text_secrets(f"{type(exc).__name__}: {exc}")


class AsyncLoopThread:
    """Telethon همیشه روی همین loop اختصاصی اجرا می‌شود و با loop سرور وب تداخل ندارد."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True, name="dgs-telegram-loop")
        self.thread.start()
        if not self.ready.wait(timeout=10):
            raise RuntimeError("حلقه اختصاصی تلگرام راه‌اندازی نشد.")

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.ready.set()
        self.loop.run_forever()

    def submit(self, coroutine: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop)

    def call(self, coroutine: Any, timeout: float = 120) -> Any:
        future = self.submit(coroutine)
        return future.result(timeout=timeout)


class TelegramArchiver:
    """موتور کامل آرشیو کانال تلگرام با قابلیت ادامه کار پس از قطع Colab."""

    def __init__(self, config: StorageConfig, diagnostics: Any = None) -> None:
        self.config = config
        self.diagnostics = diagnostics
        self.loop_thread = AsyncLoopThread()
        self.lock = threading.RLock()
        self.logs: deque[str] = deque(maxlen=500)

        self.client: Any = None
        self.entity: Any = None
        self.phone: str | None = None
        self.phone_code_hash: str | None = None
        self.connected = False
        self.authorized = False
        self.need_password = False
        self.awaiting_code = False

        self.folder_name = "Telegram_Archive"
        self.base: Path | None = None
        self.media_dir: Path | None = None
        self.local_dir: Path | None = None
        self.db_path: Path | None = None
        self.jsonl_path: Path | None = None
        self.error_path: Path | None = None
        self.log_path: Path | None = None
        self.state_path: Path | None = None
        self.history_path: Path | None = None
        self.download_report_path: Path | None = None
        self.db: sqlite3.Connection | None = None

        self.resume_state: dict[str, Any] | None = None
        self.current_job_config: dict[str, Any] | None = None
        self.recent_downloads: deque[dict[str, Any]] = deque(maxlen=250)
        self.history_records: deque[dict[str, Any]] = deque(maxlen=300)

        self.archive_future: Any = None
        self.analysis_future: Any = None
        self.stop_event = threading.Event()
        self.status = "برنامه آماده است."
        self.progress = 0.0
        self.analysis_progress = 0.0
        self.counts = {"messages": 0, "downloaded": 0, "skipped": 0, "errors": 0}
        self.steps = {key: "pending" for key in STEP_NAMES}
        self.channel_title = ""
        self.analysis: dict[str, Any] | None = None
        self.goal: dict[str, Any] | None = None

        # در صورت وجود پوشه پیش‌فرض از قبل، فقط گزارش‌ها و checkpoint را خواندن
        default_dir = self.config.storage_root / self.folder_name
        if (default_dir / "archiver_state.json").exists() or (default_dir / "archive.sqlite3").exists():
            try:
                self._bind_paths(self.folder_name, create=False)
                self._load_persistent_reports()
            except Exception:
                pass

        if TELETHON_AVAILABLE:
            self.add_log("موتور آرشیو تلگرام آماده است. ابتدا اطلاعات اتصال را وارد کنید.", "INFO")
        else:
            self.add_log("کتابخانه Telethon نصب نیست؛ برای اتصال به تلگرام pip install telethon لازم است.", "WARN")

    # ---------- وضعیت و لاگ ----------

    def add_log(self, message: str, level: str = "INFO", detail: str | None = None) -> None:
        safe_msg = redact_text_secrets(message)
        stamp = tehran_time_str()
        line = f"{stamp} [{level}] {safe_msg}"
        with self.lock:
            self.logs.append(line)
            log_path = self.log_path
        if log_path:
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                with log_path.open("a", encoding="utf-8") as file:
                    file.write(line + "\n")
                    if detail:
                        file.write(redact_text_secrets(detail).rstrip() + "\n")
            except Exception:
                pass
        if self.diagnostics is not None:
            try:
                self.diagnostics.record_event("telegram", level, safe_msg)
            except Exception:
                pass

    def set_status(self, text: str) -> None:
        with self.lock:
            self.status = text

    def set_step(self, key: str, state: str) -> None:
        with self.lock:
            self.steps[key] = state

    def reset_steps(self) -> None:
        with self.lock:
            self.steps = {key: "pending" for key in STEP_NAMES}

    def archive_is_running(self) -> bool:
        return self.archive_future is not None and not self.archive_future.done()

    def analysis_is_running(self) -> bool:
        return self.analysis_future is not None and not self.analysis_future.done()

    def _current_stage(self) -> int:
        if not self.authorized:
            return 1
        if self.analysis is None:
            return 2
        return 3

    def analysis_type_rows(self) -> list[dict[str, str]]:
        with self.lock:
            data = dict(self.analysis) if self.analysis else None
        if not data:
            return []
        kinds = data.get("kind_counts", {})
        scanned = max(1, int(data.get("scanned", 0)))
        labels = [
            ("text", "پست فقط متنی"),
            ("photo", "عکس"),
            ("video", "ویدئو"),
            ("document", "فایل و سند"),
            ("music", "موسیقی"),
            ("voice", "پیام صوتی"),
            ("video_note", "ویدئو پیام"),
            ("gif", "گیف و انیمیشن"),
            ("other", "سایر محتواها"),
        ]
        rows = []
        for key, label in labels:
            count = int(kinds.get(key, 0))
            rows.append(
                {
                    "type": label,
                    "count": fa_number(count),
                    "share": fa_number(count / scanned * 100, 1) + "٪",
                }
            )
        return rows

    def analysis_extension_rows(self) -> list[dict[str, Any]]:
        with self.lock:
            data = dict(self.analysis) if self.analysis else None
        if not data:
            return []
        counts = dict(data.get("extension_counts", {}))
        sizes = dict(data.get("extension_sizes", {}))
        # حتی اگر PDF وجود نداشته باشد، ردیف آن با مقدار صفر در صدر جدول نمایش داده می‌شود.
        counts.setdefault(".pdf", 0)
        total_files = max(1, sum(int(v) for v in counts.values()))

        ordered = sorted(
            counts.items(),
            key=lambda item: (0 if str(item[0]).lower() == ".pdf" else 1, -int(item[1]), str(item[0])),
        )
        rows = []
        for extension, raw_count in ordered:
            count = int(raw_count)
            total_size = int(sizes.get(extension, 0) or 0)
            average_size = total_size / count if count and total_size else 0
            size_text = human_size(total_size) if total_size else ("۰ B" if count == 0 else "نامشخص")
            average_text = human_size(average_size) if average_size else ("۰ B" if count == 0 else "نامشخص")
            ext_key = str(extension or "بدون پسوند")
            rows.append(
                {
                    "extension": ext_key.upper(),
                    "raw_extension": ext_key.lower(),
                    "is_pdf": ext_key.lower() == ".pdf",
                    "count": fa_number(count),
                    "count_num": count,
                    "total_size": size_text,
                    "avg_size": average_text,
                    "share": fa_number(count / total_files * 100, 1) + "٪",
                }
            )
        return rows

    def snapshot(self) -> dict[str, Any]:
        archive_running = self.archive_is_running()
        analysis_running = self.analysis_is_running()
        with self.lock:
            counts = dict(self.counts)
            steps = [
                {
                    "key": key,
                    "title": title,
                    "state": self.steps.get(key, "pending"),
                    "state_label": STEP_LABELS_FA.get(self.steps.get(key, "pending"), "در انتظار"),
                }
                for key, title in STEP_NAMES.items()
            ]
            analysis_summary = None
            if self.analysis:
                ext_counts = self.analysis.get("extension_counts", {})
                ext_sizes = self.analysis.get("extension_sizes", {})
                pdf_count = int(ext_counts.get(".pdf", 0) or 0)
                pdf_size = int(ext_sizes.get(".pdf", 0) or 0)
                analysis_summary = {
                    "title": self.analysis.get("title", ""),
                    "channel": self.analysis.get("channel", ""),
                    "complete": bool(self.analysis.get("complete")),
                    "total_messages_fa": fa_number(self.analysis.get("total_messages", 0)),
                    "scanned_fa": fa_number(self.analysis.get("scanned", 0)),
                    "with_text_fa": fa_number(self.analysis.get("with_text", 0)),
                    "total_files_fa": fa_number(sum(int(v) for v in ext_counts.values())),
                    "known_size_fa": human_size(self.analysis.get("known_size", 0)),
                    "pdf_count_fa": fa_number(pdf_count),
                    "pdf_size_fa": human_size(pdf_size) if pdf_size else ("۰ B" if pdf_count == 0 else "نامشخص"),
                }
            goal_summary = None
            if self.goal:
                goal_summary = {
                    "complete": bool(self.goal.get("complete")),
                    "target_messages_fa": fa_number(self.goal.get("target_messages", 0)),
                    "target_files_fa": fa_number(self.goal.get("target_files", 0)),
                    "target_size_fa": human_size(self.goal.get("target_size", 0)),
                    "composition": self.goal.get("composition", "نامشخص"),
                    "progress_fa": fa_number(self.progress, 1),
                }
            resume_summary = None
            if self.resume_state:
                rc = self.resume_state.get("counts", {})
                resume_summary = {
                    "channel": self.resume_state.get("channel") or "",
                    "channel_title": self.resume_state.get("channel_title") or self.resume_state.get("channel") or "نامشخص",
                    "status": self.resume_state.get("status", "نامشخص"),
                    "updated_at": fa_digits(str(self.resume_state.get("updated_at", "—")).replace("T", " ")),
                    "progress_fa": fa_number(self.resume_state.get("progress", 0), 1),
                    "messages_fa": fa_number(rc.get("messages", 0)),
                    "downloaded_fa": fa_number(rc.get("downloaded", 0)),
                    "note": self.resume_state.get("note", ""),
                }
            downloads = [
                {
                    "time": fa_digits(r.get("time", "")),
                    "message_id": fa_digits(r.get("message_id", "")),
                    "status": r.get("status", ""),
                    "type": r.get("type", ""),
                    "extension": r.get("extension", ""),
                    "size": r.get("size", ""),
                    "filename": r.get("filename", ""),
                }
                for r in reversed(list(self.recent_downloads))
            ]
            history = [
                {
                    "time": fa_digits(r.get("time", "")),
                    "event": r.get("event", ""),
                    "channel": r.get("channel", ""),
                    "progress": fa_number(r.get("progress", 0), 1) + "٪",
                    "messages": fa_number(r.get("messages", 0)),
                    "files": fa_number(r.get("files", 0)),
                    "errors": fa_number(r.get("errors", 0)),
                    "note": r.get("note", ""),
                }
                for r in reversed(list(self.history_records))
            ]
            logs_text = "\n".join(self.logs)
            can_start = (
                self.authorized
                and self.entity is not None
                and self.analysis is not None
                and not archive_running
                and not analysis_running
            )
            can_analyze = self.authorized and not archive_running and not analysis_running
            can_resume = (
                self.authorized
                and self.resume_state is not None
                and not archive_running
                and not analysis_running
            )
            return {
                "telethon_available": TELETHON_AVAILABLE,
                "has_saved_session": self.config.session_local_file.exists() or self.config.session_drive_file.exists(),
                "stage": self._current_stage(),
                "status": self.status,
                "progress": round(float(self.progress), 1),
                "progress_fa": fa_number(self.progress, 1),
                "analysis_progress": round(float(self.analysis_progress), 1),
                "analysis_progress_fa": fa_number(self.analysis_progress, 0),
                "connected": self.connected,
                "authorized": self.authorized,
                "awaiting_code": self.awaiting_code,
                "need_password": self.need_password,
                "archive_running": archive_running,
                "analysis_running": analysis_running,
                "can_analyze": can_analyze,
                "can_start": can_start,
                "can_resume": can_resume,
                "channel_title": self.channel_title,
                "folder_name": self.folder_name,
                "base_path": str(self.base) if self.base else str(self.config.storage_root / self.folder_name),
                "counts": {
                    **counts,
                    "messages_fa": fa_number(counts["messages"]),
                    "downloaded_fa": fa_number(counts["downloaded"]),
                    "skipped_fa": fa_number(counts["skipped"]),
                    "errors_fa": fa_number(counts["errors"]),
                },
                "steps": steps,
                "analysis": analysis_summary,
                "analysis_type_rows": self.analysis_type_rows(),
                "analysis_extension_rows": self.analysis_extension_rows(),
                "goal": goal_summary,
                "resume": resume_summary,
                "downloads": downloads,
                "history": history,
                "logs": logs_text,
                "has_jsonl": bool(self.jsonl_path and self.jsonl_path.exists()),
                "has_download_report": bool(self.download_report_path and self.download_report_path.exists()),
            }

    # ---------- ذخیره‌سازی ----------

    def _bind_paths(self, folder_name: str, create: bool = True) -> None:
        stripped = strip_storage_root_prefix(folder_name, self.config.storage_root)
        cleaned = safe_folder_name(stripped, fallback="Telegram_Archive")
        self.folder_name = cleaned
        self.base = self.config.storage_root / cleaned
        self.media_dir = self.base / "media"
        self.local_dir = self.config.local_work_root / "telegram" / cleaned
        if create:
            self.media_dir.mkdir(parents=True, exist_ok=True)
            self.local_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.local_dir / "archive.sqlite3"
        self.jsonl_path = self.base / "messages.jsonl"
        self.error_path = self.local_dir / "errors.txt"
        self.log_path = self.local_dir / "archive_log.txt"
        self.state_path = self.base / "archiver_state.json"
        self.history_path = self.base / "archive_history.jsonl"
        self.download_report_path = self.base / "download_report.jsonl"

    def inspect_folder(self, folder_name: str) -> dict[str, Any]:
        """بارگذاری گزارش‌ها و وضعیت ادامه کار یک پوشه موجود بدون شروع اتصال."""
        if self.archive_is_running() or self.analysis_is_running():
            raise RuntimeError("در حین اجرای عملیات نمی‌توان پوشه را تغییر داد.")
        self._bind_paths(folder_name, create=False)
        self._load_persistent_reports()
        return {
            "folder_name": self.folder_name,
            "has_resume": self.resume_state is not None,
            "message": f"پوشه «{self.folder_name}» بررسی شد."
            + (" یک کار نیمه‌تمام پیدا شد." if self.resume_state else ""),
        }

    def prepare_storage(self, folder_name: str) -> bool:
        self._bind_paths(folder_name, create=True)
        assert self.base and self.db_path
        drive_db = self.base / "archive.sqlite3"

        restored = False
        if not self.db_path.exists() and drive_db.exists():
            shutil.copy2(drive_db, self.db_path)
            restored = True

        if self.db is not None:
            try:
                self.db.close()
            except Exception:
                pass

        self.db = sqlite3.connect(self.db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_messages (
                channel_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                date TEXT,
                text TEXT,
                media_path TEXT,
                media_type TEXT,
                media_size_bytes INTEGER,
                media_status TEXT,
                grouped_id INTEGER,
                reply_to INTEGER,
                views INTEGER,
                forwards INTEGER,
                PRIMARY KEY (channel_id, message_id)
            )
            """
        )
        self.db.commit()
        self._load_persistent_reports()
        return restored

    def sync_to_drive(self) -> None:
        if self.db is None or self.base is None or self.db_path is None:
            return
        self.db.commit()
        # Flush WAL before copying so Drive backup is always consistent
        try:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        temp_db = self.base / "archive.sqlite3.tmp"
        shutil.copy2(self.db_path, temp_db)
        os.replace(temp_db, self.base / "archive.sqlite3")
        if self.log_path and self.log_path.exists():
            shutil.copy2(self.log_path, self.base / "archive_log.txt")
        if self.error_path and self.error_path.exists():
            shutil.copy2(self.error_path, self.base / "errors.txt")

    def export_jsonl(self, channel_id: int) -> int:
        assert self.base and self.db and self.jsonl_path
        temporary = self.base / "messages.jsonl.tmp"
        rows = 0
        with temporary.open("w", encoding="utf-8") as output:
            cursor = self.db.execute(
                "SELECT * FROM archive_messages WHERE channel_id = ? ORDER BY message_id",
                (channel_id,),
            )
            for row in cursor:
                output.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
                rows += 1
        os.replace(temporary, self.jsonl_path)
        return rows

    # ---------- ماندگاری، تاریخچه و گزارش دانلود ----------

    def _load_persistent_reports(self) -> None:
        with self.lock:
            self.resume_state = None
            self.current_job_config = None
            self.recent_downloads.clear()
            self.history_records.clear()

        if self.state_path and self.state_path.exists():
            try:
                state = json.loads(self.state_path.read_text(encoding="utf-8"))
                if state.get("status") in {"archiving", "paused", "error", "analyzing"}:
                    with self.lock:
                        self.resume_state = state
                    self.add_log("یک اجرای نیمه‌تمام در محل ذخیره پیدا شد.", "INFO")
            except Exception as exc:
                self.add_log(f"خواندن وضعیت قبلی ممکن نشد: {exc}", "WARN")

        if self.download_report_path and self.download_report_path.exists():
            try:
                lines = self.download_report_path.read_text(encoding="utf-8").splitlines()[-250:]
                with self.lock:
                    for line in lines:
                        if line.strip():
                            self.recent_downloads.append(json.loads(line))
            except Exception:
                pass

        if self.history_path and self.history_path.exists():
            try:
                lines = self.history_path.read_text(encoding="utf-8").splitlines()[-300:]
                with self.lock:
                    for line in lines:
                        if line.strip():
                            self.history_records.append(json.loads(line))
            except Exception:
                pass

    def save_checkpoint(self, status: str, note: str = "") -> None:
        if not self.state_path or not self.current_job_config:
            return
        with self.lock:
            payload = {
                "version": 2,
                "status": status,
                "updated_at": tehran_iso_str(),
                "channel": self.current_job_config.get("channel"),
                "channel_title": self.channel_title,
                "scan_limit": self.current_job_config.get("scan_limit", "1000"),
                "selected_extensions": self.current_job_config.get("selected_extensions", []),
                "custom_extensions": self.current_job_config.get("custom_extensions", ""),
                "unlimited": bool(self.current_job_config.get("unlimited", False)),
                "min_mb": float(self.current_job_config.get("min_mb", 0)),
                "max_mb": float(self.current_job_config.get("max_mb", 20)),
                "progress": float(self.progress),
                "counts": dict(self.counts),
                "goal": dict(self.goal) if self.goal else None,
                "note": note,
            }
        temporary = self.state_path.with_suffix(".json.tmp")
        try:
            temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temporary, self.state_path)
            with self.lock:
                self.resume_state = payload if status in {"archiving", "paused", "error", "analyzing"} else None
        except Exception as exc:
            self.add_log(f"ذخیره نقطه ادامه ناموفق بود: {exc}", "WARN")

    def append_history(self, event: str, note: str = "") -> None:
        if not self.history_path:
            return
        with self.lock:
            record = {
                "time": tehran_datetime_str(),
                "event": event,
                "channel": self.channel_title or (self.current_job_config or {}).get("channel", ""),
                "progress": round(float(self.progress), 1),
                "messages": int(self.counts.get("messages", 0)),
                "files": int(self.counts.get("downloaded", 0)),
                "errors": int(self.counts.get("errors", 0)),
                "note": redact_text_secrets(note),
            }
        try:
            with self.history_path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(record, ensure_ascii=False) + "\n")
            with self.lock:
                self.history_records.append(record)
        except Exception as exc:
            self.add_log(f"ثبت تاریخچه ناموفق بود: {exc}", "WARN")

    def record_download(
        self,
        message: Any,
        kind: str,
        size: int | None,
        media_path: str | None,
        state: str,
    ) -> None:
        if state not in {"downloaded", "already"}:
            return
        extension = self.file_extension(message.file) or "—"
        filename = Path(media_path).name if media_path else (getattr(message.file, "name", None) or "—")
        record = {
            "time": tehran_time_str(),
            "message_id": int(message.id),
            "status": "دانلود شد" if state == "downloaded" else "از قبل موجود بود",
            "type": MEDIA_LABELS.get(kind, kind),
            "extension": extension,
            "size": human_size(size),
            "filename": filename,
        }
        with self.lock:
            self.recent_downloads.append(record)
        if self.download_report_path:
            try:
                with self.download_report_path.open("a", encoding="utf-8") as file:
                    file.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception as exc:
                self.add_log(f"ثبت گزارش دانلود ناموفق بود: {exc}", "WARN")

    # ---------- اتصال و ورود ----------

    def validate_connection_fields(
        self, api_id: Any, api_hash: Any, phone: Any, folder_name: Any
    ) -> tuple[int, str, str, str]:
        api_id_s = ascii_digits(api_id).strip()
        api_hash_s = str(api_hash or "").strip()
        phone_s = ascii_digits(phone).strip().replace(" ", "").replace("-", "")
        folder_s = str(folder_name or "").strip()

        missing = []
        if not api_id_s:
            missing.append("API ID")
        if not api_hash_s:
            missing.append("API HASH")
        if not phone_s:
            missing.append("شماره تلفن")
        if not folder_s:
            missing.append("پوشه مقصد")
        if missing:
            raise ValueError("این فیلدها خالی هستند: " + "، ".join(missing))
        if not api_id_s.isdigit():
            raise ValueError("API ID باید فقط شامل عدد باشد.")
        if not re.fullmatch(r"\+[1-9]\d{7,14}", phone_s):
            raise ValueError("شماره را با کد کشور و بدون فاصله وارد کنید؛ مانند +989121234567")
        if len(api_hash_s) < 20:
            raise ValueError("API HASH معتبر به نظر نمی‌رسد.")
        return int(api_id_s), api_hash_s, phone_s, folder_s

    async def _connect_and_send(self, api_id: int, api_hash: str, phone: str) -> dict[str, Any]:
        if self.client is not None:
            try:
                await self.client.disconnect()
            except Exception:
                pass

        session_path = str(self.config.session_local_base)
        self.config.session_local_base.parent.mkdir(parents=True, exist_ok=True)
        self.config.restore_telegram_session()

        def make_client() -> Any:
            return TelegramClient(
                session_path,
                api_id,
                api_hash,
                flood_sleep_threshold=60,
                request_retries=5,
                connection_retries=5,
                retry_delay=2,
                auto_reconnect=True,
            )

        try:
            self.client = make_client()
            await self.client.connect()
        except sqlite3.DatabaseError:
            self.add_log("فایل نشست قبلی آسیب‌دیده بود؛ نشست محلی تازه ساخته می‌شود.", "WARN")
            for suffix in ("", "-journal", "-wal", "-shm"):
                Path(f"{self.config.session_local_file}{suffix}").unlink(missing_ok=True)
            self.client = make_client()
            await self.client.connect()

        self.connected = True

        if await self.client.is_user_authorized():
            self.authorized = True
            self.awaiting_code = False
            self.client.session.save()
            self.config.sync_telegram_session()
            return {"authorized": True, "where": "نشست ذخیره‌شده"}

        sent = await self.client.send_code_request(phone)
        self.phone = phone
        self.phone_code_hash = sent.phone_code_hash
        self.awaiting_code = True
        kind = type(getattr(sent, "type", None)).__name__
        where = (
            "برنامه تلگرام"
            if kind == "SentCodeTypeApp"
            else "پیامک"
            if kind == "SentCodeTypeSms"
            else "روش تعیین‌شده توسط تلگرام"
        )
        return {"authorized": False, "where": where}

    def send_code(self, api_id: Any, api_hash: Any, phone: Any, folder_name: Any) -> dict[str, Any]:
        if not TELETHON_AVAILABLE:
            raise RuntimeError("کتابخانه Telethon نصب نیست.")
        if self.archive_is_running() or self.analysis_is_running():
            raise RuntimeError("در زمان تحلیل یا آرشیو نمی‌توان اتصال جدید ساخت.")

        api_id_i, api_hash_s, phone_s, folder_s = self.validate_connection_fields(
            api_id, api_hash, phone, folder_name
        )
        self.reset_steps()
        self.authorized = False
        self.need_password = False
        self.awaiting_code = False
        self.entity = None
        self.channel_title = ""
        self.analysis = None
        self.goal = None
        self.set_step("storage", "running")
        self.set_status("در حال آماده‌سازی محل ذخیره ...")
        self.add_log("درخواست اتصال جدید به تلگرام دریافت شد.")

        try:
            restored = self.prepare_storage(folder_s)
            self.set_step("storage", "done")
            if restored:
                self.add_log("پایگاه داده قبلی از محل ذخیره دائمی بازیابی شد.", "OK")
            else:
                self.add_log(f"پوشه «{self.folder_name}» و پایگاه داده آماده شدند.", "OK")

            self.set_step("telegram", "running")
            self.set_status("در حال اتصال به سرور تلگرام ...")
            result = self.loop_thread.call(
                self._connect_and_send(api_id_i, api_hash_s, phone_s),
                timeout=120,
            )
            self.set_step("telegram", "done")

            if result["authorized"]:
                self.set_step("login", "skipped")
                self.set_status("احراز هویت معتبر است؛ اکنون کانال را انتخاب و تحلیل کنید.")
                self.add_log("نشست ذخیره‌شده معتبر بود؛ ورود مجدد لازم نیست.", "OK")
                return {
                    "authorized": True,
                    "message": (
                        "نشست قبلی معتبر است. "
                        + (
                            "یک کار نیمه‌تمام پیدا شد؛ تب «تاریخچه و ادامه کار» را باز کنید."
                            if self.resume_state
                            else "اکنون کانال را در بخش تحلیل وارد کنید."
                        )
                    ),
                }

            self.set_step("login", "running")
            self.set_status("کد ورود ارسال شد؛ کد را در بخش تأیید هویت وارد کنید.")
            self.add_log(f"کد ورود به {result['where']} ارسال شد.", "OK")
            return {
                "authorized": False,
                "message": f"کد ورود به {result['where']} ارسال شد.",
            }
        except FutureTimeoutError as exc:
            self.set_step("telegram", "error")
            self.set_status("اتصال به تلگرام بیش از حد طول کشید.")
            raise RuntimeError("اتصال به تلگرام Timeout شد. اتصال اینترنت Runtime را بررسی کنید.") from exc
        except Exception as exc:
            if self.steps.get("storage") == "running":
                self.set_step("storage", "error")
            else:
                self.set_step("telegram", "error")
            self.set_status("اتصال ناموفق بود.")
            msg = telegram_error_text(exc)
            self.add_log(msg, "ERROR", traceback.format_exc())
            raise RuntimeError(msg) from exc

    async def _verify_code(self, code: str) -> dict[str, Any]:
        try:
            await self.client.sign_in(
                phone=self.phone,
                code=code,
                phone_code_hash=self.phone_code_hash,
            )
        except tg_errors.SessionPasswordNeededError:
            self.need_password = True
            self.awaiting_code = False
            return {"need_password": True}

        self.authorized = True
        self.need_password = False
        self.awaiting_code = False
        self.client.session.save()
        self.config.sync_telegram_session()
        return {"need_password": False}

    def verify_code(self, code: Any) -> dict[str, Any]:
        cleaned_code = re.sub(r"[^0-9]", "", ascii_digits(code))
        if not cleaned_code:
            raise ValueError("کد ورود را وارد کنید.")
        if self.client is None or not self.connected:
            raise RuntimeError("ابتدا دکمه «ارسال کد ورود» را بزنید.")
        try:
            result = self.loop_thread.call(self._verify_code(cleaned_code), timeout=120)
            if result["need_password"]:
                self.set_status("کد صحیح بود؛ رمز دومرحله‌ای را وارد کنید.")
                self.add_log("حساب دارای رمز دومرحله‌ای است.", "INFO")
                return {"need_password": True, "message": "کد صحیح است؛ رمز دومرحله‌ای لازم است."}

            self.set_step("login", "done")
            self.set_status("ورود کامل شد؛ اکنون کانال را انتخاب و تحلیل کنید.")
            self.add_log("کد ورود پذیرفته شد.", "OK")
            message = (
                "ورود انجام شد. یک کار نیمه‌تمام پیدا شد؛ تب «تاریخچه و ادامه کار» را باز کنید."
                if self.resume_state
                else "ورود انجام شد. اکنون کانال را تحلیل کنید."
            )
            return {"need_password": False, "message": message}
        except Exception as exc:
            msg = telegram_error_text(exc)
            self.add_log(msg, "ERROR")
            raise RuntimeError(msg) from exc

    async def _verify_password(self, password: str) -> None:
        await self.client.sign_in(password=password)
        self.authorized = True
        self.need_password = False
        self.client.session.save()
        self.config.sync_telegram_session()

    def verify_password(self, password: Any) -> str:
        pwd = str(password or "")
        if not pwd:
            raise ValueError("رمز دومرحله‌ای را وارد کنید.")
        if not self.need_password:
            raise RuntimeError("تلگرام در حال حاضر رمز دومرحله‌ای درخواست نکرده است.")
        try:
            self.loop_thread.call(self._verify_password(pwd), timeout=120)
            self.set_step("login", "done")
            self.set_status("ورود کامل شد؛ اکنون کانال را انتخاب و تحلیل کنید.")
            self.add_log("رمز دومرحله‌ای پذیرفته شد.", "OK")
            return (
                "رمز پذیرفته شد. یک کار نیمه‌تمام پیدا شد؛ تب «تاریخچه و ادامه کار» را باز کنید."
                if self.resume_state
                else "رمز پذیرفته شد. اکنون کانال را در بخش تحلیل وارد کنید."
            )
        except Exception as exc:
            msg = telegram_error_text(exc)
            self.add_log(msg, "ERROR")
            raise RuntimeError(msg) from exc

    # ---------- تحلیل کانال ----------

    async def _analyze_channel(self, channel: str, scan_limit: str) -> None:
        self.set_step("channel", "running")
        self.set_status("در حال پیداکردن و تحلیل کانال ...")
        with self.lock:
            self.analysis_progress = 0.0
            self.analysis = None
            self.goal = None

        try:
            entity = await self.client.get_entity(channel)
            title = getattr(entity, "title", channel)
            total_result = await self.client.get_messages(entity, limit=0)
            total_messages = int(getattr(total_result, "total", 0) or 0)
            limit = None if str(scan_limit) == "all" else int(scan_limit)

            kind_counts = {
                "text": 0, "photo": 0, "video": 0, "document": 0,
                "music": 0, "voice": 0, "video_note": 0, "gif": 0, "other": 0,
            }
            extension_counts: dict[str, int] = {}
            extension_sizes: dict[str, int] = {}
            scanned = 0
            with_text = 0
            known_size = 0

            async for message in self.client.iter_messages(entity, limit=limit):
                scanned += 1
                if message.message:
                    with_text += 1

                if not message.media:
                    kind_counts["text" if message.message else "other"] += 1
                elif message.file is not None:
                    kind = self.media_type(message)
                    kind_counts[kind] = kind_counts.get(kind, 0) + 1
                    extension = self.file_extension(message.file) or "بدون پسوند"
                    extension_counts[extension] = extension_counts.get(extension, 0) + 1
                    size = getattr(message.file, "size", None)
                    if size is not None:
                        size_i = int(size)
                        known_size += size_i
                        extension_sizes[extension] = extension_sizes.get(extension, 0) + size_i
                else:
                    kind_counts["other"] += 1

                denominator = min(total_messages, limit) if limit and total_messages else total_messages
                if denominator:
                    self.analysis_progress = min(100.0, scanned / denominator * 100.0)
                if scanned % 200 == 0:
                    self.set_status(f"تحلیل کانال «{title}»: {fa_number(scanned)} پیام بررسی شد ...")
                    await asyncio.sleep(0)

            complete = limit is None or scanned >= total_messages
            result = {
                "title": title,
                "channel": channel,
                "scan_limit": str(scan_limit),
                "channel_id": int(entity.id),
                "total_messages": total_messages,
                "scanned": scanned,
                "complete": complete,
                "with_text": with_text,
                "kind_counts": kind_counts,
                "extension_counts": extension_counts,
                "extension_sizes": extension_sizes,
                "known_size": known_size,
            }
            with self.lock:
                self.entity = entity
                self.channel_title = title
                self.analysis = result
                self.analysis_progress = 100.0
            self.set_step("channel", "done")
            scope = "کامل" if complete else f"نمونه {fa_number(scanned)} پیامی"
            self.set_status(f"تحلیل {scope} کانال «{title}» آماده است.")
            self.add_log(f"تحلیل کانال «{title}» کامل شد؛ {scanned:,} پیام بررسی شد.", "OK")
        except Exception as exc:
            with self.lock:
                self.entity = None
                self.analysis = None
            self.set_step("channel", "error")
            self.set_status("تحلیل کانال ناموفق بود.")
            self.add_log(telegram_error_text(exc), "ERROR", traceback.format_exc())

    def start_analysis(self, channel: str, scan_limit: str = "1000") -> str:
        if not self.authorized:
            raise RuntimeError("ابتدا احراز هویت تلگرام را کامل کنید.")
        if self.archive_is_running():
            raise RuntimeError("در زمان آرشیو نمی‌توان کانال را تغییر داد.")
        if self.analysis_is_running():
            raise RuntimeError("تحلیل کانال هم‌اکنون در حال اجرا است.")
        cleaned = str(channel or "").strip()
        if not cleaned:
            raise ValueError("نام کاربری یا لینک کانال را وارد کنید.")
        limit_str = str(scan_limit or "1000").strip().lower()
        if limit_str not in {"1000", "5000", "all"}:
            limit_str = "1000"
        self.analysis_future = self.loop_thread.submit(self._analyze_channel(cleaned, limit_str))
        return "تحلیل کانال شروع شد؛ نتیجه و درصد پیشرفت به‌صورت خودکار نمایش داده می‌شود."

    # ---------- رسانه و آرشیو ----------

    @staticmethod
    def media_type(message: Any) -> str:
        if TELETHON_AVAILABLE and isinstance(message.media, MessageMediaPhoto):
            return "photo"
        attributes = message.document.attributes if message.document else []
        if TELETHON_AVAILABLE and any(isinstance(item, DocumentAttributeAnimated) for item in attributes):
            return "gif"
        if TELETHON_AVAILABLE:
            for item in attributes:
                if isinstance(item, DocumentAttributeVideo):
                    return "video_note" if item.round_message else "video"
            for item in attributes:
                if isinstance(item, DocumentAttributeAudio):
                    return "voice" if item.voice else "music"
        return "document"

    @staticmethod
    def file_extension(info: Any) -> str:
        if info is None:
            return ""
        original_name = getattr(info, "name", None)
        extension = Path(original_name).suffix if original_name else ""
        if not extension:
            extension = getattr(info, "ext", None) or ""
        extension = str(extension).strip().lower()
        if extension and not extension.startswith("."):
            extension = "." + extension
        return extension

    async def _process_media(
        self,
        message: Any,
        existing: Any,
        selected_extensions: set[str],
        unlimited: bool,
        min_bytes: int,
        max_bytes: int,
    ) -> tuple[str, int | None, str | None, str]:
        assert self.media_dir is not None
        kind = self.media_type(message)
        info = message.file
        size = getattr(info, "size", None) if info else None
        extension = self.file_extension(info)

        if "*" not in selected_extensions and extension not in selected_extensions:
            return kind, size, None, "skipped_extension"
        if (
            existing
            and existing["media_status"] in ("downloaded", "already")
            and existing["media_path"]
            and Path(existing["media_path"]).exists()
            and (size is None or Path(existing["media_path"]).stat().st_size == int(size))
        ):
            return kind, size, existing["media_path"], "already"
        if info is None:
            return kind, size, None, "unsupported"
        if not unlimited:
            if size is None:
                return kind, size, None, "unknown_size"
            if size > max_bytes:
                return kind, size, None, "skipped_size"
        if min_bytes > 0 and size is not None and size < min_bytes:
            return kind, size, None, "skipped_min_size"

        original_name = getattr(info, "name", None)
        storage_extension = extension or ".bin"
        filename = (
            f"{message.id}_{safe_filename(original_name)}"
            if original_name
            else f"{message.id}{storage_extension}"
        )
        destination = self.media_dir / filename
        temporary = self.media_dir / (filename + ".part")

        if destination.exists():
            if size is None or destination.stat().st_size == int(size):
                return kind, size, str(destination), "already"
            self.add_log(f"فایل {destination.name} ناقص یا با اندازه متفاوت بود؛ جایگزین می‌شود.", "WARN")
        if temporary.exists():
            temporary.unlink()

        result = await message.download_media(file=str(temporary))
        if not result or not temporary.exists():
            return kind, size, None, "download_failed"
        actual_size = temporary.stat().st_size
        if not unlimited and actual_size > max_bytes:
            temporary.unlink(missing_ok=True)
            return kind, size, None, "skipped_size"
        if min_bytes > 0 and actual_size < min_bytes:
            temporary.unlink(missing_ok=True)
            return kind, size, None, "skipped_min_size"

        os.replace(temporary, destination)
        return kind, size if size is not None else actual_size, str(destination), "downloaded"

    def _log_media(
        self, message_id: int, kind: str, size: int | None, state: str, min_mb: float, max_mb: float
    ) -> None:
        label = MEDIA_LABELS.get(kind, kind)
        if state == "downloaded":
            self.add_log(f"msg #{message_id}: {label} ({human_size(size)}) downloaded.", "OK")
        elif state == "already":
            self.add_log(f"msg #{message_id}: {label} already exists.")
        elif state == "skipped_size":
            self.add_log(f"msg #{message_id}: {label} ({human_size(size)}) exceeded {max_mb:g} MB.", "WARN")
        elif state == "skipped_min_size":
            self.add_log(f"msg #{message_id}: {label} ({human_size(size)}) below {min_mb:g} MB.", "INFO")
        elif state == "unknown_size":
            self.add_log(f"msg #{message_id}: unknown size for {label}; skipped.", "WARN")
        elif state == "unsupported":
            self.add_log(f"msg #{message_id}: unsupported media.", "WARN")
        elif state == "download_failed":
            self.add_log(f"msg #{message_id}: download failed for {label}.", "ERROR")

    async def _archive(
        self, selected_extensions: set[str], unlimited: bool, min_mb: float, max_mb: float
    ) -> None:
        assert self.db is not None and self.error_path is not None
        channel_id = int(self.entity.id)
        min_bytes = int(max(0.0, float(min_mb)) * 1024 * 1024)
        max_bytes = int(float(max_mb) * 1024 * 1024)
        local_counts = {"messages": 0, "downloaded": 0, "skipped": 0, "errors": 0}

        self.set_step("archive", "running")
        self.set_step("export", "pending")
        self.set_status("آرشیو در حال اجرا است ...")
        self.add_log("آرشیو کانال شروع شد.", "INFO")

        try:
            latest = await self.client.get_messages(self.entity, limit=1)
            latest_id = latest[0].id if latest else 0
            self.add_log(f"Latest message ID: {latest_id}")

            async for message in self.client.iter_messages(self.entity, reverse=True):
                if self.stop_event.is_set():
                    break

                local_counts["messages"] += 1
                existing = self.db.execute(
                    "SELECT * FROM archive_messages WHERE channel_id = ? AND message_id = ?",
                    (channel_id, message.id),
                ).fetchone()

                kind = None
                size = None
                media_path = None
                media_state = "no_media"

                if message.media:
                    try:
                        kind, size, media_path, media_state = await self._process_media(
                            message, existing, selected_extensions, unlimited, min_bytes, max_bytes
                        )
                        self._log_media(message.id, kind, size, media_state, min_mb, max_mb)
                        self.record_download(message, kind, size, media_path, media_state)
                    except Exception as exc:
                        media_state = "error"
                        local_counts["errors"] += 1
                        with self.error_path.open("a", encoding="utf-8") as file:
                            file.write(f"{message.id}: {type(exc).__name__}: {exc}\n")
                        self.add_log(f"msg #{message.id}: {telegram_error_text(exc)}", "ERROR")

                if media_state in ("downloaded", "already"):
                    local_counts["downloaded"] += 1
                elif media_state == "download_failed":
                    local_counts["errors"] += 1
                elif media_state not in ("no_media", "error"):
                    local_counts["skipped"] += 1

                reply_to = getattr(message.reply_to, "reply_to_msg_id", None) if message.reply_to else None

                self.db.execute(
                    """
                    INSERT OR REPLACE INTO archive_messages (
                        channel_id, message_id, date, text, media_path, media_type,
                        media_size_bytes, media_status, grouped_id, reply_to, views, forwards
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        channel_id,
                        message.id,
                        message.date.isoformat() if message.date else None,
                        message.message or "",
                        media_path,
                        kind,
                        size,
                        media_state,
                        message.grouped_id,
                        reply_to,
                        message.views,
                        message.forwards,
                    ),
                )

                if local_counts["messages"] % 10 == 0:
                    self.db.commit()
                with self.lock:
                    self.counts = dict(local_counts)
                    target_messages = int((self.goal or {}).get("target_messages", 0))
                    self.progress = min(
                        100.0,
                        (local_counts["messages"] / target_messages * 100.0) if target_messages else 0.0,
                    )

                if local_counts["messages"] % 25 == 0:
                    self.add_log(
                        f"Checked {local_counts['messages']} msgs; {local_counts['downloaded']} files ready."
                    )
                    self.save_checkpoint("archiving", "ذخیره خودکار دوره‌ای")
                    await asyncio.sleep(0)
                if local_counts["messages"] % 200 == 0:
                    self.sync_to_drive()
                    self.add_log("نسخه پشتیبان SQLite در محل ذخیره دائمی همگام شد.", "OK")

            self.db.commit()
            if self.stop_event.is_set():
                self.set_step("archive", "paused")
                self.set_status("آرشیو متوقف شد؛ اجرای بعدی اطلاعات موجود را ادامه می‌دهد.")
                self.add_log("آرشیو به درخواست کاربر متوقف شد.", "WARN")
                self.save_checkpoint("paused", "توقف امن توسط کاربر")
                self.append_history("توقف", "قابل ادامه از همین پوشه")
            else:
                self.set_step("archive", "done")
                with self.lock:
                    self.progress = 100.0
                self.set_status("اسکن کامل شد؛ در حال ساخت خروجی JSONL ...")
                self.add_log("اسکن پیام‌ها کامل شد.", "OK")

            self.set_step("export", "running")
            rows = self.export_jsonl(channel_id)
            self.set_step("export", "done")
            self.sync_to_drive()
            self.add_log(f"messages.jsonl exported ({rows} rows).", "OK")

            if self.stop_event.is_set():
                self.set_status(f"آرشیو متوقف شد؛ خروجی فعلی در «{self.folder_name}» ذخیره شد.")
            else:
                self.set_status(f"آرشیو کامل شد؛ خروجی در «{self.folder_name}» قرار دارد.")
                self.save_checkpoint("completed", "آرشیو با موفقیت کامل شد")
                self.append_history("تکمیل", f"خروجی: {self.folder_name}")
        except asyncio.CancelledError:
            self.set_step("archive", "paused")
            self.set_status("آرشیو لغو شد.")
            self.save_checkpoint("paused", "وظیفه لغو شد")
            self.append_history("لغو", "قابل ادامه")
            raise
        except Exception as exc:
            self.set_step("archive", "error")
            self.set_status("آرشیو با خطا متوقف شد.")
            msg = telegram_error_text(exc)
            self.add_log(msg, "ERROR", traceback.format_exc())
            self.save_checkpoint("error", msg)
            self.append_history("خطا", msg)
        finally:
            try:
                self.db.commit()
                self.sync_to_drive()
            except Exception as exc:
                self.add_log(f"همگام‌سازی نهایی ناموفق بود: {telegram_error_text(exc)}", "ERROR")

    def _prepare_job(
        self,
        selected_extensions: set[str],
        custom_extensions: str,
        unlimited: bool,
        min_mb: float,
        max_mb: float,
    ) -> None:
        analysis = self.analysis or {}
        extension_counts = analysis.get("extension_counts", {})
        extension_sizes = analysis.get("extension_sizes", {})
        if "*" in selected_extensions:
            matched = list(extension_counts.keys())
        else:
            matched = [ext for ext in extension_counts if ext in selected_extensions]
        target_files = sum(int(extension_counts.get(ext, 0)) for ext in matched)
        target_size = sum(int(extension_sizes.get(ext, 0)) for ext in matched)
        composition_items = sorted(
            ((ext, int(extension_counts.get(ext, 0))) for ext in matched),
            key=lambda item: item[1],
            reverse=True,
        )
        composition = (
            "، ".join(f"{ext}: {fa_number(count)}" for ext, count in composition_items[:10])
            or "فایل منطبقی در تحلیل پیدا نشد"
        )

        self.stop_event.clear()
        with self.lock:
            self.progress = 0.0
            self.counts = {"messages": 0, "downloaded": 0, "skipped": 0, "errors": 0}
            self.goal = {
                "target_messages": int(analysis.get("total_messages", 0)),
                "target_files": target_files,
                "target_size": target_size,
                "composition": composition,
                "complete": bool(analysis.get("complete")),
            }
            self.current_job_config = {
                "channel": analysis.get("channel"),
                "scan_limit": analysis.get("scan_limit", "1000"),
                "selected_extensions": sorted(selected_extensions),
                "custom_extensions": str(custom_extensions or ""),
                "unlimited": bool(unlimited),
                "min_mb": float(min_mb),
                "max_mb": float(max_mb),
            }

    def start_archive(
        self,
        selected_extensions: list[str],
        custom_extensions: str = "",
        unlimited: bool = False,
        min_mb: Any = 0,
        max_mb: Any = 20,
    ) -> str:
        if not self.authorized or self.entity is None:
            raise RuntimeError("ابتدا احراز هویت را کامل و کانال را تحلیل کنید.")
        if self.archive_is_running():
            raise RuntimeError("آرشیو هم‌اکنون در حال اجرا است.")

        exts = normalize_extension_list(selected_extensions, custom_extensions)
        if not exts:
            raise ValueError("حداقل یک پسوند انتخاب یا وارد کنید.")
        if "*" in exts:
            exts = {"*"}

        try:
            min_val = parse_float_input(min_mb, 0.0)
            max_val = parse_float_input(max_mb, 20.0)
        except Exception as exc:
            raise ValueError("محدوده حجم باید مقدار عددی معتبر باشد.") from exc
        if min_val < 0:
            raise ValueError("حداقل حجم نمی‌تواند منفی باشد.")
        if not unlimited and max_val <= 0:
            raise ValueError("حداکثر حجم باید بیشتر از صفر باشد.")
        if not unlimited and min_val > max_val:
            raise ValueError("حداقل حجم نمی‌تواند از حداکثر حجم بیشتر باشد.")

        self._prepare_job(exts, custom_extensions, bool(unlimited), min_val, max_val)
        readable = "همه پسوندها" if "*" in exts else "، ".join(sorted(exts))
        self.add_log(f"فیلتر پسوندهای اجرا: {readable}", "INFO")
        self.save_checkpoint("archiving", "شروع آرشیو")
        self.append_history("شروع", f"پسوندها: {readable}")
        self.archive_future = self.loop_thread.submit(
            self._archive(exts, bool(unlimited), min_val, max_val)
        )
        return f"آرشیو شروع شد. پسوندهای مجاز: {readable}"

    async def _resume_saved_job(self, state: dict[str, Any]) -> None:
        channel = str(state.get("channel") or "")
        scan_limit = str(state.get("scan_limit", "1000"))
        self.set_status("در حال بازیابی و تحلیل دوباره کانال برای ادامه کار ...")
        await self._analyze_channel(channel, scan_limit)
        if not self.analysis or self.entity is None:
            self.save_checkpoint("error", "بازیابی کانال ناموفق بود")
            return

        selected = normalize_extension_list(
            state.get("selected_extensions", []), state.get("custom_extensions", "")
        )
        if not selected:
            selected = {".pdf"}
        if "*" in selected:
            selected = {"*"}
        min_mb = float(state.get("min_mb", 0))
        max_mb = float(state.get("max_mb", 20))
        unlimited = bool(state.get("unlimited", False))
        self._prepare_job(selected, str(state.get("custom_extensions", "")), unlimited, min_mb, max_mb)
        self.save_checkpoint("archiving", "ادامه اجرای قبلی")
        self.append_history("ادامه", "اجرای نیمه‌تمام بازیابی شد")
        await self._archive(selected, unlimited, min_mb, max_mb)

    def resume_saved_job(self) -> str:
        if not self.authorized:
            raise RuntimeError("ابتدا احراز هویت تلگرام را کامل کنید.")
        if not self.resume_state:
            raise RuntimeError("کار نیمه‌تمامی برای ادامه پیدا نشد.")
        if self.archive_is_running() or self.analysis_is_running():
            raise RuntimeError("یک عملیات دیگر هم‌اکنون در حال اجرا است.")
        state = dict(self.resume_state)
        if not state.get("channel"):
            raise RuntimeError("نشانی کانال در وضعیت ذخیره‌شده موجود نیست.")
        self.stop_event.clear()
        self.archive_future = self.loop_thread.submit(self._resume_saved_job(state))
        return "ادامه کار قبلی شروع شد؛ فایل‌های کامل موجود دوباره دانلود نمی‌شوند."

    def request_stop(self) -> str:
        if not self.archive_is_running():
            return "در حال حاضر آرشیوی اجرا نمی‌شود."
        self.stop_event.set()
        self.set_status("درخواست توقف ثبت شد؛ پس از پیام جاری متوقف می‌شود.")
        self.add_log("درخواست توقف ثبت شد.", "WARN")
        self.save_checkpoint("paused", "توقف توسط کاربر")
        return "درخواست توقف ثبت شد."

    async def _disconnect(self) -> None:
        if self.client is not None:
            self.client.session.save()
            self.config.sync_telegram_session()
            await self.client.disconnect()

    def disconnect(self) -> str:
        if self.archive_is_running():
            raise RuntimeError("ابتدا آرشیو را متوقف کنید و منتظر پایان آن بمانید.")
        if self.analysis_is_running():
            raise RuntimeError("منتظر پایان تحلیل کانال بمانید، سپس اتصال را قطع کنید.")
        try:
            self.loop_thread.call(self._disconnect(), timeout=30)
        except Exception as exc:
            self.add_log(f"خطا هنگام قطع اتصال: {telegram_error_text(exc)}", "ERROR")
        self.client = None
        self.entity = None
        self.connected = False
        self.authorized = False
        self.awaiting_code = False
        self.need_password = False
        self.channel_title = ""
        self.analysis = None
        self.goal = None
        self.analysis_progress = 0.0
        self.set_status("اتصال تلگرام قطع شد.")
        self.add_log("اتصال تلگرام قطع شد.", "OK")
        return "اتصال تلگرام قطع شد."
