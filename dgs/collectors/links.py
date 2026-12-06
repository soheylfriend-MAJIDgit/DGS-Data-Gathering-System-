"""
موتور هوشمند استخراج، تحلیل فراداده و دانلود قابل ادامه لینک‌ها (Smart Link Collector).

ویژگی‌ها:
- استخراج سریع و کاملاً آفلاین از متن نامرتب (Markdown، HTML، &amp;، علائم فارسی، حذف تکرار با شمارش)
- پایگاه داده SQLite نسخه‌دار با Migration امن روی دیسک محلی (WAL) و همگام‌سازی دوره‌ای به Google Drive
- محافظت سخت‌گیرانه SSRF روی درخواست اصلی و تمام Redirectها (مسدودسازی IP خصوصی/داخلی/متادیتا)
- تایید سخت‌گیرانه گواهی TLS (verify=True همیشه فعال؛ بدون گزینه ناامن)
- تحلیل با HEAD و Fallback خودکار به Range GET (bytes=0-1023) + تشخیص Magic Bytes
- مدیریت لینک کوتاه، پسوند گمراه‌کننده، پاسخ HTML، نام فایل فارسی UTF-8 در Content-Disposition،
  پاسخ Chunked بدون Content-Length، Signed URL منقضی، 401/403، 429 Rate Limit
- دانلود Resumable با پشتیبانی از Range / If-Range، جلوگیری از دانلود تکراری، حل تداخل نام فایل،
  توقف امن بین Chunkها و ادامه خودکار پس از قطع Google Colab
- سانسور کامل Query Token و Secretها در تمام لاگ‌ها و گزارش‌ها
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sqlite3
import ssl
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

from dgs.config import StorageConfig, strip_storage_root_prefix
from dgs.extractor import extract_links_from_text
from dgs.security import DNSResolutionError, SSRFBlockedError, validate_public_url
from dgs.utils import (
    clean_mime_type,
    extract_url_extension,
    extract_url_filename,
    fa_digits,
    fa_number,
    human_size,
    is_html_mime,
    looks_like_signed_url,
    mime_to_extension,
    normalize_extension_list,
    parse_content_disposition_filename,
    parse_float_input,
    parse_int_input,
    redact_text_secrets,
    redact_url,
    safe_filename,
    safe_folder_name,
    sniff_magic_bytes,
    split_name_extension,
    tehran_datetime_str,
    tehran_iso_str,
    tehran_time_str,
)


SCHEMA_VERSION = 1
USER_AGENT = "DGS-DataGatheringSystem/2.0 (+https://github.com/soheylfriend-MAJIDgit/DGS-Data-Gathering-System-)"
CHUNK_SIZE = 65536
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+|\*)/(\d+|\*)$", re.IGNORECASE)

ANALYSIS_STATUS_LABELS: dict[str, str] = {
    "pending": "در انتظار تحلیل",
    "direct": "فایل مستقیم",
    "webpage": "صفحه وب / غیرمستقیم",
    "auth_required": "نیازمند ورود (۴۰۱/۴۰۳)",
    "expired": "یافت نشد / منقضی",
    "rate_limited": "محدودیت نرخ (۴۲۹)",
    "blocked_ssrf": "مسدود (آدرس داخلی)",
    "tls_error": "خطای گواهی TLS",
    "timeout": "اتمام زمان پاسخ",
    "error": "خطا / غیرقابل‌دسترس",
}

DOWNLOAD_STATUS_LABELS: dict[str, str] = {
    "pending": "در صف",
    "downloading": "در حال دانلود",
    "downloaded": "دانلود شد",
    "resumed": "ادامه و تکمیل شد",
    "already": "از قبل موجود بود",
    "paused": "متوقف‌شده (قابل ادامه)",
    "skipped_size": "ردشده (بازه حجم)",
    "skipped_html": "ردشده (پاسخ HTML)",
    "skipped_ext": "ردشده (پسوند غیرمجاز)",
    "blocked_ssrf": "مسدود (آدرس داخلی)",
    "tls_error": "خطای گواهی TLS",
    "rate_limited": "محدودیت نرخ (۴۲۹)",
    "error": "خطا در دانلود",
}

STEP_NAMES = {
    "extract": "استخراج آفلاین لینک‌ها",
    "analyze": "تحلیل فراداده و امنیت (SSRF/TLS)",
    "filter": "فیلتر و انتخاب لینک‌ها",
    "download": "دانلود قابل ادامه در محل ذخیره",
}

STEP_LABELS_FA = {
    "pending": "در انتظار",
    "running": "در حال انجام",
    "done": "انجام شد",
    "error": "خطا",
    "paused": "متوقف‌شده",
}

REDIRECT_CODES = {301, 302, 303, 307, 308}


def _is_tls_error(exc: Exception) -> bool:
    cur: BaseException | None = exc
    visited: set[int] = set()
    while cur is not None and id(cur) not in visited:
        visited.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return True
        msg = str(cur).lower()
        if any(
            k in msg
            for k in (
                "certificate verify failed",
                "ssl:",
                "tls",
                "self-signed certificate",
                "self signed certificate",
                "certificate has expired",
                "hostname mismatch",
            )
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _parse_int_header(value: str | None) -> int | None:
    if not value:
        return None
    raw = value.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _parse_retry_after(value: str | None, max_wait: float) -> float:
    if not value:
        return min(2.0, max_wait)
    raw = value.strip()
    if raw.isdigit():
        return max(0.5, min(float(raw), max_wait))
    return min(2.0, max_wait)


def _parse_content_range(header: str | None) -> tuple[int | None, int | None]:
    """برگرداندن (start_byte, total_size) از هدر Content-Range."""
    if not header:
        return None, None
    match = CONTENT_RANGE_RE.match(header.strip())
    if not match:
        return None, None
    start = int(match.group(1))
    total_s = match.group(3)
    total = int(total_s) if total_s.isdigit() else None
    return start, total


class LinkCollector:
    """موتور کامل استخراج، تحلیل و دانلود لینک‌ها با SQLite نسخه‌دار و ذخیره روی Drive."""

    DOMAIN_FAIL_FAST_THRESHOLD = 5

    def __init__(
        self,
        config: StorageConfig,
        default_folder: str = "Link_Archive",
        ssrf_validator: Callable[[str], list[str]] | None = None,
        diagnostics: Any = None,
        proxy_manager: Any = None,
    ) -> None:
        self.config = config
        # تزریق وابستگی فقط برای تست‌های واحد محلی است و هیچ گزینه‌ای در UI یا API ندارد.
        self._ssrf_validator = ssrf_validator or validate_public_url
        self.diagnostics = diagnostics
        self.proxy_manager = proxy_manager
        self.domain_fail_fast_threshold = self.DOMAIN_FAIL_FAST_THRESHOLD

        self.lock = threading.RLock()
        self.db_lock = threading.RLock()
        self.logs: deque[str] = deque(maxlen=600)
        self._domain_conn_failures: dict[tuple[str, str], int] = {}
        self._unreachable_domains: set[tuple[str, str]] = set()

        self.folder_name = safe_folder_name(default_folder, fallback="Link_Archive")
        self.base: Path | None = None
        self.files_dir: Path | None = None
        self.local_dir: Path | None = None
        self.db_path: Path | None = None
        self.drive_db_path: Path | None = None
        self.log_path: Path | None = None
        self.state_path: Path | None = None
        self.history_path: Path | None = None
        self.download_report_path: Path | None = None
        self.db: sqlite3.Connection | None = None

        self.worker_thread: threading.Thread | None = None
        self.active_mode: str | None = None  # "analyzing" | "downloading" | None
        self.stop_event = threading.Event()

        self.status = "آماده دریافت متن و استخراج لینک‌ها."
        self.progress = 0.0
        self.extraction_stats = {
            "raw_total": 0,
            "unique_count": 0,
            "duplicate_total": 0,
            "invalid_count": 0,
        }
        self.last_filter_config: dict[str, Any] = {
            "selected_extensions": ["pdf"],
            "custom_extensions": "",
            "min_mb": 0.0,
            "max_mb": 50.0,
            "unlimited": False,
            "include_unknown_size": True,
            "direct_only": True,
        }
        self.run_stats = {
            "total": 0,
            "done": 0,
            "downloaded": 0,
            "already": 0,
            "skipped": 0,
            "errors": 0,
            "bytes_downloaded": 0,
            "current_file": "",
        }
        self.steps = {key: "pending" for key in STEP_NAMES}
        self.resume_state: dict[str, Any] | None = None
        self.recent_downloads: deque[dict[str, Any]] = deque(maxlen=400)
        self.history_records: deque[dict[str, Any]] = deque(maxlen=300)

        # شمارنده تغییرات برای جلوگیری از بازنویسی انتخاب‌های کاربر هنگام Polling
        self.links_revision = 1
        self.selection_revision = 1

        self.prepare_storage(self.folder_name, create_if_missing=False)
        self.add_log("موتور استخراج و دانلود لینک آماده است.", "INFO")

    # ---------- مدیریت عملیات و وضعیت ----------

    def is_busy(self) -> bool:
        return self.worker_thread is not None and self.worker_thread.is_alive()

    def is_analyzing(self) -> bool:
        return self.is_busy() and self.active_mode == "analyzing"

    def is_downloading(self) -> bool:
        return self.is_busy() and self.active_mode == "downloading"

    def add_log(self, message: str, level: str = "INFO") -> None:
        safe_msg = redact_text_secrets(message)
        stamp = tehran_time_str()
        line = f"{stamp} [{level}] {safe_msg}"
        with self.lock:
            self.logs.append(line)
            log_path = self.log_path
        if log_path:
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except Exception:
                pass
        if self.diagnostics is not None:
            try:
                self.diagnostics.record_event("links", level, safe_msg)
            except Exception:
                pass

    def _current_proxy_route(self) -> tuple[str | None, str, str]:
        """بازگرداندن (proxy_url, route_tag, safe_label) برای درخواست‌های httpx بدون افشای راز."""
        if self.proxy_manager is None:
            return None, "direct", ""
        try:
            proxy_url = self.proxy_manager.get_httpx_proxy_for_links()
        except Exception:
            proxy_url = None
        if not proxy_url:
            return None, "direct", ""
        label = ""
        try:
            if hasattr(self.proxy_manager, "active_log_label"):
                label = str(self.proxy_manager.active_log_label() or "")
            else:
                label = str(self.proxy_manager.active_label() or "")
        except Exception:
            label = ""
        return proxy_url, "proxy", label

    def _reset_domain_health(self) -> None:
        with self.lock:
            self._domain_conn_failures.clear()
            self._unreachable_domains.clear()

    def _unreachable_domain_names(self) -> list[str]:
        with self.lock:
            return sorted({dom for _, dom in self._unreachable_domains})

    def _is_domain_unreachable(self, domain: str, route: str = "direct") -> bool:
        dom = (domain or "").strip().lower()
        if not dom:
            return False
        with self.lock:
            return (route, dom) in self._unreachable_domains

    def _mark_domain_ok(self, domain: str, elapsed_ms: int | None = None, route: str = "direct") -> None:
        dom = (domain or "").strip().lower()
        if not dom:
            return
        key = (route, dom)
        with self.lock:
            self._domain_conn_failures.pop(key, None)
            self._unreachable_domains.discard(key)
        if self.diagnostics is not None:
            try:
                self.diagnostics.record_domain_success(dom, elapsed_ms=elapsed_ms)
            except Exception:
                pass

    def _mark_domain_conn_failure(self, domain: str, route: str = "direct") -> bool:
        """ثبت خطای متوالی اتصال TCP/DNS (جدا برای مسیر مستقیم و پروکسی)؛ با رسیدن به آستانه True برمی‌گرداند."""
        dom = (domain or "").strip().lower()
        if not dom or self.domain_fail_fast_threshold <= 0:
            return False
        key = (route, dom)
        tripped = False
        with self.lock:
            cnt = self._domain_conn_failures.get(key, 0) + 1
            self._domain_conn_failures[key] = cnt
            if cnt >= self.domain_fail_fast_threshold and key not in self._unreachable_domains:
                self._unreachable_domains.add(key)
                tripped = True
        if tripped:
            via = "active proxy" if route == "proxy" else "direct connection"
            self.add_log(
                f"Domain circuit-breaker tripped ({via}): {dom} unreachable after {self.domain_fail_fast_threshold} "
                "consecutive connect timeouts/failures; remaining links on this host will fast-fail in this run.",
                "WARN",
            )
        return tripped

    def _record_diag_issue(
        self,
        *,
        stage: str,
        exc_type: str,
        message: str,
        domain: str = "",
        url: str = "",
        link_id: int | None = None,
        status_code: int | None = None,
        elapsed_ms: int | None = None,
        fast_failed: bool = False,
    ) -> None:
        if self.diagnostics is None:
            return
        try:
            self.diagnostics.record_issue(
                module="links",
                stage=stage,
                exc_type=exc_type,
                message=message,
                domain=domain,
                url=url,
                link_id=link_id,
                status_code=status_code,
                elapsed_ms=elapsed_ms,
                fast_failed=fast_failed,
            )
        except Exception:
            pass

    def _flush_diagnostics(self, reason: str) -> None:
        if self.diagnostics is None:
            return
        try:
            self.diagnostics.write_snapshot(
                links=self,
                reason=reason,
                folder_copy_dir=self.base if (self.base and self.base.exists()) else None,
            )
        except Exception:
            pass

    def set_status(self, text: str) -> None:
        with self.lock:
            self.status = redact_text_secrets(text)

    def set_step(self, key: str, state: str) -> None:
        with self.lock:
            self.steps[key] = state

    def _bump_links_rev(self) -> None:
        with self.lock:
            self.links_revision += 1

    def _bump_selection_rev(self) -> None:
        with self.lock:
            self.selection_revision += 1

    # ---------- ذخیره‌سازی و Migration پایگاه داده ----------

    def prepare_storage(self, folder_name: str, create_if_missing: bool = True) -> bool:
        """آماده‌سازی پوشه ذخیره و SQLite (با بازیابی خودکار از Drive در صورت قطع Colab)."""
        if self.is_busy():
            raise RuntimeError("در حین تحلیل یا دانلود نمی‌توان پوشه مقصد را تغییر داد.")

        stripped = strip_storage_root_prefix(folder_name, self.config.storage_root)
        cleaned = safe_folder_name(stripped, fallback="Link_Archive")
        base = self.config.storage_root / cleaned
        drive_db = base / "links_collector.sqlite3"
        state_file = base / "link_collector_state.json"

        with self.db_lock:
            if self.db is not None:
                try:
                    self.db.close()
                except Exception:
                    pass
                self.db = None

            self.folder_name = cleaned
            self.base = base
            self.files_dir = base / "files"
            self.local_dir = self.config.local_work_root / "links" / cleaned
            self.db_path = self.local_dir / "links_collector.sqlite3"
            self.drive_db_path = drive_db
            self.log_path = self.local_dir / "link_collector_log.txt"
            self.state_path = state_file
            self.history_path = base / "link_history.jsonl"
            self.download_report_path = base / "download_report.jsonl"

            exists_already = drive_db.exists() or state_file.exists() or self.db_path.exists()
            if not create_if_missing and not exists_already:
                self.resume_state = None
                self.recent_downloads.clear()
                self.history_records.clear()
                self.steps = {key: "pending" for key in STEP_NAMES}
                self._bump_links_rev()
                return False

            self.files_dir.mkdir(parents=True, exist_ok=True)
            self.local_dir.mkdir(parents=True, exist_ok=True)

            restored = False
            if not self.db_path.exists() and drive_db.exists():
                shutil.copy2(drive_db, self.db_path)
                restored = True

            self.db = sqlite3.connect(self.db_path, check_same_thread=False)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self._run_migrations(self.db)
            self._load_persistent_reports()
            self._recompute_steps_from_db()
            self._bump_links_rev()

        if restored:
            self.add_log(f"پایگاه داده پوشه «{cleaned}» از محل ذخیره دائمی بازیابی شد.", "OK")
        return restored

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _run_migrations(self, conn: sqlite3.Connection) -> None:
        """ایجاد و ارتقای امن جداول SQLite (نسخه‌دار برای سازگاری با نسخه‌های قبلی)."""
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL UNIQUE,
                final_url TEXT,
                domain TEXT,
                status_code INTEGER,
                accessible INTEGER NOT NULL DEFAULT 0,
                direct_download INTEGER NOT NULL DEFAULT 0,
                filename TEXT,
                extension TEXT,
                mime_type TEXT,
                content_length INTEGER,
                content_disposition TEXT,
                etag TEXT,
                last_modified TEXT,
                accept_ranges INTEGER NOT NULL DEFAULT 0,
                duplicate_count INTEGER NOT NULL DEFAULT 1,
                redirect_count INTEGER NOT NULL DEFAULT 0,
                analysis_status TEXT NOT NULL DEFAULT 'pending',
                warning TEXT,
                error TEXT,
                first_seen_order INTEGER NOT NULL DEFAULT 0,
                selected INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                link_id INTEGER NOT NULL UNIQUE,
                destination TEXT,
                temporary_path TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                bytes_downloaded INTEGER NOT NULL DEFAULT 0,
                expected_size INTEGER,
                started_at TEXT,
                finished_at TEXT,
                error TEXT,
                FOREIGN KEY (link_id) REFERENCES links(id) ON DELETE CASCADE
            )
            """
        )

        # Migration امن ستون‌های احتمالی جاافتاده از نسخه‌های قدیمی‌تر
        self._ensure_column(conn, "links", "accept_ranges", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "links", "duplicate_count", "INTEGER NOT NULL DEFAULT 1")
        self._ensure_column(conn, "links", "redirect_count", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "links", "warning", "TEXT")
        self._ensure_column(conn, "links", "selected", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column(conn, "links", "updated_at", "TEXT")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_links_order ON links(first_seen_order)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_links_status ON links(analysis_status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_links_ext ON links(extension)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_links_selected ON links(selected)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_downloads_status ON downloads(status)")

        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.commit()

    def _ensure_db(self) -> sqlite3.Connection:
        with self.db_lock:
            if self.db is None:
                self.prepare_storage(self.folder_name, create_if_missing=True)
            assert self.db is not None
            return self.db

    def sync_to_drive(self) -> None:
        """کپی اتمیک SQLite و فایل لاگ به Google Drive / محل ذخیره دائمی."""
        with self.db_lock:
            if self.db is None or self.base is None or self.db_path is None or self.drive_db_path is None:
                return
            self.base.mkdir(parents=True, exist_ok=True)
            self.db.commit()
            try:
                self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except Exception:
                pass
            tmp_db = self.drive_db_path.with_suffix(".sqlite3.tmp")
            shutil.copy2(self.db_path, tmp_db)
            os.replace(tmp_db, self.drive_db_path)

        if self.log_path and self.log_path.exists() and self.base:
            try:
                shutil.copy2(self.log_path, self.base / "link_collector_log.txt")
            except Exception:
                pass

    def _load_persistent_reports(self) -> None:
        with self.lock:
            self.resume_state = None
            self.recent_downloads.clear()
            self.history_records.clear()

        if self.state_path and self.state_path.exists():
            try:
                payload = json.loads(self.state_path.read_text(encoding="utf-8"))
                if payload.get("extraction_stats"):
                    self.extraction_stats.update(payload["extraction_stats"])
                if payload.get("filter_config"):
                    self.last_filter_config.update(payload["filter_config"])
                if payload.get("status") in {"analyzing", "downloading", "paused", "error", "failed", "completed_with_errors"}:
                    with self.lock:
                        self.resume_state = payload
            except Exception as exc:
                self.add_log(f"خواندن وضعیت ذخیره قبلی ناموفق بود: {exc}", "WARN")

        if self.download_report_path and self.download_report_path.exists():
            try:
                lines = self.download_report_path.read_text(encoding="utf-8").splitlines()[-400:]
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

    def _recompute_steps_from_db(self) -> None:
        if self.db is None:
            self.steps = {k: "pending" for k in STEP_NAMES}
            return
        total = self.db.execute("SELECT COUNT(*) FROM links").fetchone()[0]
        analyzed = self.db.execute("SELECT COUNT(*) FROM links WHERE analysis_status != 'pending'").fetchone()[0]
        selected = self.db.execute("SELECT COUNT(*) FROM links WHERE selected = 1").fetchone()[0]
        done_dl = self.db.execute(
            "SELECT COUNT(*) FROM downloads WHERE status IN ('downloaded', 'resumed', 'already')"
        ).fetchone()[0]
        paused_dl = self.db.execute("SELECT COUNT(*) FROM downloads WHERE status = 'paused'").fetchone()[0]

        with self.lock:
            self.steps["extract"] = "done" if total > 0 else "pending"
            if total > 0 and analyzed == total:
                self.steps["analyze"] = "done"
            elif analyzed > 0:
                self.steps["analyze"] = "paused"
            else:
                self.steps["analyze"] = "pending"
            self.steps["filter"] = "done" if selected > 0 else "pending"
            if paused_dl > 0:
                self.steps["download"] = "paused"
            elif done_dl > 0 and selected > 0 and done_dl >= selected:
                self.steps["download"] = "done"
            elif done_dl > 0:
                self.steps["download"] = "paused"
            else:
                self.steps["download"] = "pending"

    def save_checkpoint(self, status: str, mode: str, note: str = "", extra: dict[str, Any] | None = None) -> None:
        if not self.state_path or not self.base:
            return
        self.base.mkdir(parents=True, exist_ok=True)
        with self.lock:
            payload = {
                "version": 1,
                "folder_name": self.folder_name,
                "status": status,
                "mode": mode,  # "analyzing" | "downloading"
                "updated_at": tehran_iso_str(),
                "progress": round(float(self.progress), 1),
                "run_stats": dict(self.run_stats),
                "extraction_stats": dict(self.extraction_stats),
                "filter_config": dict(self.last_filter_config),
                "note": redact_text_secrets(note),
            }
            if extra:
                payload.update(extra)

        tmp = self.state_path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_path)
            with self.lock:
                self.resume_state = (
                    payload
                    if status in {"analyzing", "downloading", "paused", "error", "failed", "completed_with_errors"}
                    else None
                )
        except Exception as exc:
            self.add_log(f"ذخیره checkpoint ناموفق بود: {exc}", "WARN")

    def append_history(self, event: str, mode: str, note: str = "") -> None:
        if not self.history_path or not self.base:
            return
        self.base.mkdir(parents=True, exist_ok=True)
        with self.lock:
            rs = dict(self.run_stats)
            record = {
                "time": tehran_datetime_str(),
                "event": event,
                "mode": mode,
                "folder": self.folder_name,
                "progress": round(float(self.progress), 1),
                "done": int(rs.get("done", 0)),
                "total": int(rs.get("total", 0)),
                "downloaded": int(rs.get("downloaded", 0)) + int(rs.get("already", 0)),
                "errors": int(rs.get("errors", 0)),
                "note": redact_text_secrets(note),
            }
        try:
            with self.history_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            with self.lock:
                self.history_records.append(record)
        except Exception as exc:
            self.add_log(f"ثبت تاریخچه ناموفق بود: {exc}", "WARN")

    def _record_download_event(
        self,
        link_id: int,
        status: str,
        extension: str,
        bytes_downloaded: int,
        expected_size: int | None,
        filename: str,
        domain: str,
        error: str = "",
    ) -> None:
        record = {
            "time": tehran_time_str(),
            "link_id": int(link_id),
            "status_code": status,
            "status": DOWNLOAD_STATUS_LABELS.get(status, status),
            "extension": (extension or "—").upper(),
            "bytes_downloaded": int(bytes_downloaded),
            "expected_size": expected_size,
            "size_display": (
                f"{human_size(bytes_downloaded)} / {human_size(expected_size)}"
                if expected_size is not None and status in {"paused", "downloading", "error"}
                else human_size(bytes_downloaded if bytes_downloaded else expected_size)
            ),
            "filename": filename or "—",
            "domain": domain or "—",
            "error": redact_text_secrets(error),
        }
        with self.lock:
            self.recent_downloads.append(record)
        if self.download_report_path and self.base:
            try:
                self.base.mkdir(parents=True, exist_ok=True)
                with self.download_report_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception:
                pass

    # ---------- مرحله ۱: استخراج سریع و آفلاین ----------

    def extract_text(
        self,
        text: str,
        folder_name: str | None = None,
        append: bool = False,
    ) -> dict[str, Any]:
        """استخراج سریع و بدون شبکه از متن نامرتب و ذخیره در SQLite."""
        if self.is_busy():
            raise RuntimeError("در زمان اجرای تحلیل یا دانلود نمی‌توان استخراج جدید انجام داد.")
        if not text or not text.strip():
            raise ValueError("متن ورودی خالی است؛ ابتدا متن حاوی لینک‌ها را وارد یا فایل متنی بارگذاری کنید.")

        target_folder = safe_folder_name(folder_name or self.folder_name, fallback="Link_Archive")
        if target_folder != self.folder_name or self.db is None:
            self.prepare_storage(target_folder, create_if_missing=True)

        conn = self._ensure_db()
        res = extract_links_from_text(text)
        now_iso = tehran_iso_str()

        added = 0
        merged_existing = 0

        with self.db_lock:
            if not append:
                conn.execute("DELETE FROM downloads")
                conn.execute("DELETE FROM links")
                next_order = 1
            else:
                row = conn.execute("SELECT COALESCE(MAX(first_seen_order), 0) FROM links").fetchone()
                next_order = int(row[0]) + 1

            for item in res.items:
                existing = conn.execute(
                    "SELECT id, duplicate_count FROM links WHERE normalized_url = ?",
                    (item.normalized_url,),
                ).fetchone()
                if existing is not None:
                    conn.execute(
                        "UPDATE links SET duplicate_count = ?, updated_at = ? WHERE id = ?",
                        (int(existing["duplicate_count"]) + item.duplicate_count, now_iso, existing["id"]),
                    )
                    merged_existing += item.duplicate_count
                    continue

                conn.execute(
                    """
                    INSERT INTO links (
                        original_url, normalized_url, final_url, domain,
                        filename, extension, duplicate_count,
                        analysis_status, first_seen_order, selected, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, 0, ?)
                    """,
                    (
                        item.original_url,
                        item.normalized_url,
                        None,
                        item.domain,
                        item.guessed_filename or None,
                        item.guessed_extension or None,
                        item.duplicate_count,
                        next_order,
                        now_iso,
                    ),
                )
                next_order += 1
                added += 1

            conn.commit()
            total_unique_db = int(conn.execute("SELECT COUNT(*) FROM links").fetchone()[0])

        with self.lock:
            if append:
                self.extraction_stats["raw_total"] += res.raw_total
                self.extraction_stats["unique_count"] = total_unique_db
                self.extraction_stats["duplicate_total"] += res.duplicate_total + merged_existing
                self.extraction_stats["invalid_count"] += res.invalid_count
            else:
                self.extraction_stats = {
                    "raw_total": res.raw_total,
                    "unique_count": res.unique_count,
                    "duplicate_total": res.duplicate_total,
                    "invalid_count": res.invalid_count,
                }
            self.progress = 0.0
            self.steps["extract"] = "done" if total_unique_db > 0 else "pending"
            if not append:
                self.steps["analyze"] = "pending"
                self.steps["filter"] = "pending"
                self.steps["download"] = "pending"
                self.resume_state = None

        self.sync_to_drive()
        self._bump_links_rev()

        total_dups = res.duplicate_total + merged_existing
        msg = (
            f"استخراج آفلاین انجام شد: {fa_number(res.raw_total)} لینک خام، "
            f"{fa_number(added)} لینک یکتای جدید"
            + (f"، {fa_number(total_dups)} مورد تکراری ادغام شد" if total_dups else "")
            + (f"، {fa_number(res.invalid_count)} مورد نامعتبر رد شد" if res.invalid_count else "")
            + "."
        )
        self.set_status(msg)
        self.add_log(
            f"Offline extract: raw={res.raw_total}, added={added}, duplicates={total_dups}, invalid={res.invalid_count}",
            "OK",
        )
        self.append_history("استخراج", "آفلاین", f"یکتا: {total_unique_db} · تکراری: {total_dups}")
        return {
            "message": msg,
            "raw_total": res.raw_total,
            "added": added,
            "unique_count": total_unique_db,
            "duplicate_total": total_dups,
            "invalid_count": res.invalid_count,
        }

    def clear_results(self, confirmed: bool = False, delete_files: bool = False) -> str:
        """پاک‌کردن نتایج با تأیید صریح درون‌خطی (بدون Modal)."""
        if not confirmed:
            raise ValueError("برای پاک‌کردن نتایج، تأیید صریح لازم است.")
        if self.is_busy():
            raise RuntimeError("ابتدا عملیات در حال اجرا را متوقف کنید.")

        with self.db_lock:
            if self.db is not None:
                self.db.execute("DELETE FROM downloads")
                self.db.execute("DELETE FROM links")
                self.db.commit()

        if delete_files and self.files_dir and self.files_dir.exists():
            for item in self.files_dir.iterdir():
                if item.is_file():
                    try:
                        item.unlink()
                    except OSError:
                        pass

        if self.state_path and self.state_path.exists():
            try:
                self.state_path.unlink()
            except OSError:
                pass

        with self.lock:
            self.resume_state = None
            self.progress = 0.0
            self.extraction_stats = {
                "raw_total": 0,
                "unique_count": 0,
                "duplicate_total": 0,
                "invalid_count": 0,
            }
            self.run_stats = {
                "total": 0,
                "done": 0,
                "downloaded": 0,
                "already": 0,
                "skipped": 0,
                "errors": 0,
                "bytes_downloaded": 0,
                "current_file": "",
            }
            self.steps = {k: "pending" for k in STEP_NAMES}

        self.sync_to_drive()
        self._bump_links_rev()
        self._bump_selection_rev()
        msg = (
            "تمام نتایج و فایل‌های دانلودشده پوشه پاک شدند."
            if delete_files
            else "فهرست لینک‌ها و وضعیت تحلیل پاک شد (فایل‌های دانلودشده روی دیسک حفظ شدند)."
        )
        self.set_status(msg)
        self.add_log(msg, "WARN")
        self.append_history("پاک‌سازی", "مدیریت", "با حذف فایل‌ها" if delete_files else "حفظ فایل‌ها")
        return msg

    # ---------- مرحله ۲: تحلیل امن فراداده (HEAD + Range GET + SSRF + TLS) ----------

    def _follow_redirects_probe(
        self,
        client: httpx.Client,
        url: str,
        method: str,
        max_redirects: int,
        headers: dict[str, str],
        read_sample: bool = False,
    ) -> tuple[httpx.Response | None, str, int, bytes]:
        """
        اجرای درخواست HTTP با کنترل دستی Redirectها و بررسی SSRF در هر Hop.
        اگر read_sample=True باشد، حداکثر 1024 بایت از بدنه خوانده و فوراً بسته می‌شود.
        """
        current_url = url
        redirects = 0
        seen: set[str] = set()

        while True:
            self._ssrf_validator(current_url)
            if current_url in seen:
                raise RuntimeError("حلقه بی‌پایان Redirect تشخیص داده شد.")
            seen.add(current_url)

            if read_sample:
                with client.stream(method, current_url, headers=headers) as resp:
                    if resp.status_code in REDIRECT_CODES:
                        loc = resp.headers.get("location")
                        if not loc:
                            return resp, current_url, redirects, b""
                        if redirects >= max_redirects:
                            raise RuntimeError(f"تعداد Redirect بیش از حد مجاز ({fa_number(max_redirects)}) بود.")
                        current_url = urljoin(current_url, loc.strip())
                        redirects += 1
                        continue
                    sample = bytearray()
                    for chunk in resp.iter_bytes(chunk_size=1024):
                        sample.extend(chunk[: 1024 - len(sample)])
                        if len(sample) >= 1024:
                            break
                    # ساخت آبجکت پاسخ سبک شامل کد و هدرها (بدنه بسته می‌شود)
                    return resp, current_url, redirects, bytes(sample)
            else:
                resp = client.request(method, current_url, headers=headers)
                if resp.status_code in REDIRECT_CODES:
                    loc = resp.headers.get("location")
                    if not loc:
                        return resp, current_url, redirects, b""
                    if redirects >= max_redirects:
                        raise RuntimeError(f"تعداد Redirect بیش از حد مجاز ({fa_number(max_redirects)}) بود.")
                    current_url = urljoin(current_url, loc.strip())
                    redirects += 1
                    continue
                return resp, current_url, redirects, b""

    def _probe_single_link(
        self,
        link_id: int,
        original_url: str,
        timeout: float,
        max_redirects: int,
    ) -> dict[str, Any]:
        """تحلیل کامل یک URL بدون دانلود کل فایل."""
        t_start = time.monotonic()
        orig_domain = (urlsplit(original_url).hostname or "").lower()
        base_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        }
        result: dict[str, Any] = {
            "id": link_id,
            "final_url": original_url,
            "status_code": None,
            "accessible": 0,
            "direct_download": 0,
            "filename": extract_url_filename(original_url) or None,
            "extension": extract_url_extension(original_url) or None,
            "mime_type": None,
            "content_length": None,
            "content_disposition": None,
            "etag": None,
            "last_modified": None,
            "accept_ranges": 0,
            "redirect_count": 0,
            "analysis_status": "error",
            "warning": None,
            "error": None,
        }

        proxy_url, route_tag, _proxy_label = self._current_proxy_route()

        if self._is_domain_unreachable(orig_domain, route=route_tag):
            if route_tag == "proxy":
                err = (
                    f"دامنه {orig_domain} از طریق پروکسی فعال پس از {fa_number(self.domain_fail_fast_threshold)} "
                    "خطای اتصال متوالی در دسترس نبود؛ وضعیت کانفیگ را در تب «پروکسی و اتصال» تست کنید."
                )
            else:
                err = (
                    f"دامنه {orig_domain} پس از {fa_number(self.domain_fail_fast_threshold)} خطای اتصال متوالی "
                    "در این اجرا غیرقابل‌دسترس تشخیص داده شد (احتمال محدودیت IP Google Colab — "
                    "می‌توانید از تب «پروکسی و اتصال» پروکسی اختیاری را فعال کنید)."
                )
            result["analysis_status"] = "timeout"
            result["error"] = err
            self._record_diag_issue(
                stage="probe",
                exc_type="DomainFastFail",
                message=err,
                domain=orig_domain,
                url=original_url,
                link_id=link_id,
                elapsed_ms=0,
                fast_failed=True,
            )
            return result

        # verify=True همیشه فعال است — هیچ گزینه ناامن TLS وجود ندارد.
        client_kwargs: dict[str, Any] = {
            "verify": True,
            "follow_redirects": False,
            "timeout": httpx.Timeout(timeout, connect=min(timeout, 15.0 if proxy_url else 8.0)),
            "http2": False,
        }
        if proxy_url:
            client_kwargs["proxy"] = proxy_url
        with httpx.Client(**client_kwargs) as client:
            resp: httpx.Response | None = None
            final_url = original_url
            redirects = 0
            sample = b""
            used_get_fallback = False

            try:
                for attempt in range(2):
                    if self.stop_event.is_set():
                        result["analysis_status"] = "pending"
                        return result
                    try:
                        resp, final_url, redirects, _ = self._follow_redirects_probe(
                            client, original_url, "HEAD", max_redirects, base_headers, read_sample=False
                        )
                    except httpx.RemoteProtocolError:
                        # برخی سرورها اتصال را در پاسخ HEAD می‌بندند -> fallback به Range GET
                        resp = None
                        used_get_fallback = True
                        break

                    if resp is not None and resp.status_code == 429 and attempt == 0:
                        wait_s = _parse_retry_after(resp.headers.get("retry-after"), 4.0)
                        if self.stop_event.wait(wait_s):
                            result["analysis_status"] = "pending"
                            return result
                        continue
                    break

                need_range_get = used_get_fallback or resp is None
                if resp is not None:
                    sc = resp.status_code
                    head_mime = clean_mime_type(resp.headers.get("content-type"))
                    head_disp = resp.headers.get("content-disposition")
                    head_len = _parse_int_header(resp.headers.get("content-length"))
                    if sc in {405, 501, 400, 403, 404}:
                        # بسیاری از سرورها یا Signed URLها فقط GET را قبول می‌کنند
                        need_range_get = True
                    elif sc == 200 and (
                        not head_mime
                        or head_mime in {"application/octet-stream", "binary/octet-stream"}
                        or (is_html_mime(head_mime) and bool(extract_url_extension(final_url)))
                        or (head_len is None and not head_disp and not extract_url_extension(final_url))
                    ):
                        need_range_get = True

                if need_range_get and not self.stop_event.is_set():
                    range_headers = {**base_headers, "Range": "bytes=0-1023"}
                    for attempt in range(2):
                        try:
                            g_resp, g_final, g_redirs, g_sample = self._follow_redirects_probe(
                                client, original_url, "GET", max_redirects, range_headers, read_sample=True
                            )
                        except SSRFBlockedError:
                            raise
                        except Exception:
                            # اگر HEAD موفق بوده (مثلاً 200 یا 403/404) و Range GET خطا داد، همان HEAD را حفظ کن
                            if resp is not None:
                                break
                            raise

                        if g_resp is not None and g_resp.status_code == 429 and attempt == 0:
                            wait_s = _parse_retry_after(g_resp.headers.get("retry-after"), 4.0)
                            if self.stop_event.wait(wait_s):
                                result["analysis_status"] = "pending"
                                return result
                            continue

                        if g_resp is not None and g_resp.status_code == 416:
                            # فایل خالی یا سرور Range را رد کرد -> GET ساده استریم (فقط 1KB)
                            g_resp, g_final, g_redirs, g_sample = self._follow_redirects_probe(
                                client, original_url, "GET", max_redirects, base_headers, read_sample=True
                            )

                        if g_resp is not None:
                            # اگر HEAD کد 200 داده بود و GET مثلاً 405 نداد، اطلاعات GET کامل‌تر است
                            if resp is None or resp.status_code != 200 or g_resp.status_code in {200, 206}:
                                resp = g_resp
                                final_url = g_final
                                redirects = g_redirs
                                sample = g_sample
                        break

            except SSRFBlockedError as exc:
                result["analysis_status"] = "blocked_ssrf"
                result["error"] = str(exc)
                result["final_url"] = final_url
                result["redirect_count"] = redirects
                self._record_diag_issue(
                    stage="probe",
                    exc_type="SSRFBlockedError",
                    message=str(exc),
                    domain=orig_domain,
                    url=original_url,
                    link_id=link_id,
                    elapsed_ms=int((time.monotonic() - t_start) * 1000),
                )
                return result
            except DNSResolutionError as exc:
                result["analysis_status"] = "error"
                result["error"] = redact_text_secrets(str(exc))
                self._mark_domain_conn_failure(orig_domain, route=route_tag)
                self._record_diag_issue(
                    stage="probe",
                    exc_type="DNSResolutionError",
                    message=result["error"],
                    domain=orig_domain,
                    url=original_url,
                    link_id=link_id,
                    elapsed_ms=int((time.monotonic() - t_start) * 1000),
                )
                return result
            except httpx.ProxyError as exc:
                result["analysis_status"] = "error"
                elapsed_ms = int((time.monotonic() - t_start) * 1000)
                self._mark_domain_conn_failure(orig_domain, route=route_tag)
                result["error"] = redact_text_secrets(
                    f"خطا در ارتباط از طریق پروکسی (تب «پروکسی و اتصال» را بررسی کنید): {exc}"
                )
                self._record_diag_issue(
                    stage="probe",
                    exc_type="ProxyError",
                    message=result["error"],
                    domain=orig_domain,
                    url=original_url,
                    link_id=link_id,
                    elapsed_ms=elapsed_ms,
                )
                return result
            except httpx.TimeoutException as exc:
                result["analysis_status"] = "timeout"
                elapsed_ms = int((time.monotonic() - t_start) * 1000)
                if isinstance(exc, httpx.ConnectTimeout):
                    self._mark_domain_conn_failure(orig_domain, route=route_tag)
                    if route_tag == "proxy":
                        result["error"] = (
                            "اتصال از طریق پروکسی برقرار نشد (Timeout) — وضعیت کانفیگ را در تب «پروکسی و اتصال» بررسی کنید."
                        )
                    else:
                        result["error"] = (
                            "اتصال به سرور برقرار نشد (Timeout) — ممکن است سرور کند باشد "
                            "یا دسترسی از IP Google Colab را مسدود کرده باشد."
                        )
                else:
                    result["error"] = f"پاسخ سرور بیش از {fa_number(int(timeout))} ثانیه طول کشید."
                self._record_diag_issue(
                    stage="probe",
                    exc_type=type(exc).__name__,
                    message=result["error"],
                    domain=orig_domain,
                    url=original_url,
                    link_id=link_id,
                    elapsed_ms=elapsed_ms,
                )
                return result
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - t_start) * 1000)
                if _is_tls_error(exc):
                    result["analysis_status"] = "tls_error"
                    result["error"] = "گواهی امنیتی TLS نامعتبر است و به‌صورت ایمن رد شد."
                    et = "TLSError"
                else:
                    result["analysis_status"] = "error"
                    result["error"] = redact_text_secrets(f"خطای اتصال: {exc}")
                    et = type(exc).__name__
                    if isinstance(exc, httpx.ConnectError):
                        self._mark_domain_conn_failure(orig_domain, route=route_tag)
                self._record_diag_issue(
                    stage="probe",
                    exc_type=et,
                    message=result["error"],
                    domain=orig_domain,
                    url=original_url,
                    link_id=link_id,
                    elapsed_ms=elapsed_ms,
                )
                return result

        if resp is None:
            result["analysis_status"] = "error"
            result["error"] = "پاسخی از سرور دریافت نشد."
            return result

        self._mark_domain_ok(orig_domain, elapsed_ms=int((time.monotonic() - t_start) * 1000), route=route_tag)

        headers = resp.headers
        status_code = int(resp.status_code)
        result["status_code"] = status_code
        result["final_url"] = final_url
        result["redirect_count"] = redirects
        result["etag"] = headers.get("etag")
        result["last_modified"] = headers.get("last-modified")
        result["content_disposition"] = headers.get("content-disposition")

        accept_ranges_hdr = (headers.get("accept-ranges") or "").strip().lower()
        content_range_hdr = headers.get("content-range")
        if accept_ranges_hdr == "bytes" or status_code == 206 or content_range_hdr:
            result["accept_ranges"] = 1

        # محاسبه حجم کل فایل (Content-Range یا Content-Length)
        content_length: int | None = None
        if status_code == 206 and content_range_hdr:
            _, total = _parse_content_range(content_range_hdr)
            content_length = total
        elif status_code == 200:
            content_length = _parse_int_header(headers.get("content-length"))
        result["content_length"] = content_length

        # خطاهای HTTP مشخص
        if status_code in {401, 403}:
            result["analysis_status"] = "auth_required"
            if status_code == 403 and looks_like_signed_url(original_url):
                result["error"] = "دسترسی رد شد (۴۰۳) — احتمالاً لینک امضاشده (Signed URL) منقضی شده است."
                result["warning"] = "Signed URL منقضی یا نامعتبر"
            elif status_code == 401:
                result["error"] = "نیازمند احراز هویت / ورود (۴۰۱)."
            else:
                result["error"] = "دسترسی محدود یا نیازمند مجوز/کوکی (۴۰۳)."
            return result

        if status_code in {404, 410}:
            result["analysis_status"] = "expired"
            result["error"] = (
                "فایل حذف یا منقضی شده است (۴۱۰)."
                if status_code == 410
                else "نشانی یافت نشد (۴۰۴)."
            )
            return result

        if status_code == 429:
            result["analysis_status"] = "rate_limited"
            ra = headers.get("retry-after")
            suffix = f" (Retry-After: {ra})" if ra else ""
            result["error"] = f"محدودیت نرخ درخواست از سوی سرور (۴۲۹){suffix}."
            return result

        if status_code not in {200, 206}:
            result["analysis_status"] = "error"
            result["error"] = f"کد پاسخ ناموفق HTTP {fa_digits(status_code)}."
            return result

        # پاسخ موفق (200 یا 206) -> تشخیص دقیق MIME، پسوند، نام فایل و پسوند گمراه‌کننده
        result["accessible"] = 1
        header_mime = clean_mime_type(headers.get("content-type"))
        sniff_mime, sniff_ext = sniff_magic_bytes(sample)

        cd_name = parse_content_disposition_filename(headers.get("content-disposition"))
        is_attachment = "attachment" in (headers.get("content-disposition") or "").lower()
        final_url_name = extract_url_filename(final_url)
        orig_url_name = extract_url_filename(original_url)

        url_ext = extract_url_extension(final_url) or extract_url_extension(original_url)
        cd_ext = split_name_extension(cd_name)[1] if cd_name else ""

        effective_mime = header_mime
        if (not effective_mime or effective_mime in {"application/octet-stream", "binary/octet-stream"}) and sniff_mime:
            effective_mime = sniff_mime
        elif sniff_mime == "text/html" and not is_html_mime(effective_mime):
            # پاسخ در ظاهر مثلاً octet-stream یا pdf است ولی محتوا HTML است!
            effective_mime = "text/html"
        elif sniff_mime == "application/pdf":
            effective_mime = "application/pdf"

        result["mime_type"] = effective_mime or None
        mime_ext = mime_to_extension(effective_mime)

        warnings: list[str] = []
        if redirects > 0:
            warnings.append(f"{fa_number(redirects)} بار تغییر مسیر")
        if content_length is None:
            warnings.append("حجم نامشخص (بدون Content-Length)")

        # تشخیص صفحه وب (HTML) در برابر فایل مستقیم — هرگز صفحه وب را Crawl نمی‌کنیم!
        claimed_non_html_ext = (cd_ext or url_ext) not in {"", ".html", ".htm", ".php", ".asp", ".aspx", ".jsp"}
        if is_html_mime(effective_mime) and not (is_attachment and cd_ext in {".html", ".htm"}):
            result["direct_download"] = 0
            result["analysis_status"] = "webpage"
            result["extension"] = ".html"
            chosen_name = cd_name or final_url_name or orig_url_name or f"page_{link_id}.html"
            result["filename"] = safe_filename(chosen_name, fallback=f"page_{link_id}.html")
            if claimed_non_html_ext:
                warnings.insert(
                    0,
                    f"پسوند گمراه‌کننده: نشانی «{(cd_ext or url_ext).upper()}» دارد اما پاسخ HTML است",
                )
            else:
                warnings.insert(0, "صفحه وب (بدون Crawl خودکار)")
            result["warning"] = " · ".join(warnings)
            return result

        # انتخاب پسوند واقعی فایل (اولویت با MIME/Magic دقیق برای جلوگیری از پسوند گمراه‌کننده)
        # استثنا: ZIP magic برای docx/xlsx/pptx/epub/apk که در باطن ZIP هستند
        zip_based_exts = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".apk", ".jar", ".whl"}
        if sniff_ext == ".zip" and (cd_ext in zip_based_exts or url_ext in zip_based_exts):
            real_ext = cd_ext or url_ext
        elif mime_ext and mime_ext not in {".bin", ".html"}:
            if mime_ext == ".zip" and (cd_ext in zip_based_exts or url_ext in zip_based_exts):
                real_ext = cd_ext or url_ext
            else:
                real_ext = mime_ext
                if url_ext and url_ext not in {".php", ".asp", ".aspx", ".jsp", ".cgi", ".do"} and url_ext != mime_ext:
                    # مثلاً jpeg در برابر jpg را گمراه‌کننده اعلام نکنیم
                    norm_pair = frozenset({url_ext, mime_ext})
                    if norm_pair not in (
                        frozenset({".jpg", ".jpeg"}),
                        frozenset({".tif", ".tiff"}),
                        frozenset({".mpg", ".mpeg"}),
                        frozenset({".htm", ".html"}),
                    ):
                        warnings.insert(
                            0,
                            f"پسوند گمراه‌کننده: در نشانی «{url_ext.upper()}» ولی نوع واقعی «{mime_ext.upper()}» است",
                        )
        elif sniff_ext and sniff_ext != ".html":
            real_ext = sniff_ext
        else:
            real_ext = cd_ext or url_ext

        # تشخیص نام فایل نهایی با پشتیبانی کامل از فارسی
        chosen_name = cd_name or final_url_name or orig_url_name or ""
        chosen_name = safe_filename(chosen_name, fallback="") if chosen_name else ""
        if not chosen_name or chosen_name.lower() in {"download", "get", "file", "index", "dl"}:
            base_label = chosen_name or f"file_{link_id}"
            chosen_name = f"{base_label}{real_ext}" if real_ext and not base_label.lower().endswith(real_ext) else base_label
        else:
            stem, cur_ext = split_name_extension(chosen_name)
            if real_ext:
                if not cur_ext or cur_ext in {".php", ".asp", ".aspx", ".jsp", ".cgi"}:
                    chosen_name = f"{stem if cur_ext in {'.php', '.asp', '.aspx', '.jsp', '.cgi'} else chosen_name}{real_ext}"
                elif cur_ext != real_ext and frozenset({cur_ext, real_ext}) not in (
                    frozenset({".jpg", ".jpeg"}),
                    frozenset({".tif", ".tiff"}),
                ):
                    chosen_name = f"{stem}{real_ext}"

        result["filename"] = safe_filename(chosen_name, fallback=f"file_{link_id}{real_ext}")
        result["extension"] = real_ext or None
        result["direct_download"] = 1
        result["analysis_status"] = "direct"
        if warnings:
            result["warning"] = " · ".join(warnings)
        return result

    def _run_analysis_worker(
        self,
        link_rows: list[tuple[int, str]],
        concurrency: int,
        timeout: float,
        max_redirects: int,
        is_resume: bool = False,
    ) -> None:
        conn = self._ensure_db()
        total = len(link_rows)
        done = 0
        errors = 0
        self._reset_domain_health()

        with self.lock:
            self.active_mode = "analyzing"
            self.progress = 0.0
            self.run_stats = {
                "total": total,
                "done": 0,
                "downloaded": 0,
                "already": 0,
                "skipped": 0,
                "errors": 0,
                "bytes_downloaded": 0,
                "current_file": "",
            }
        self.set_step("analyze", "running")
        _p_url, _p_route, _p_lbl = self._current_proxy_route()
        route_note = f" (از طریق پروکسی: {_p_lbl})" if _p_route == "proxy" else ""
        self.set_status(f"در حال تحلیل {fa_number(total)} لینک{route_note} ...")
        self.add_log(
            f"Analysis started: {total} links via {'proxy ' + _p_lbl if _p_route == 'proxy' else 'direct connection'}",
            "INFO",
        )
        self.save_checkpoint(
            "analyzing",
            "analyzing",
            "ادامه تحلیل لینک‌ها" if is_resume else "شروع تحلیل لینک‌ها",
            extra={"analysis_params": {"concurrency": concurrency, "timeout": timeout, "max_redirects": max_redirects}},
        )
        self.append_history("ادامه تحلیل" if is_resume else "شروع تحلیل", "تحلیل", f"{fa_number(total)} لینک")
        self.add_log(
            f"Metadata analysis started: count={total}, concurrency={concurrency}, timeout={timeout}s",
            "INFO",
        )

        try:
            with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="dgs-probe") as pool:
                future_map = {}
                iterator = iter(link_rows)

                # ارسال مرحله‌ای کارها تا با Stop سریع متوقف شود
                def submit_next() -> bool:
                    if self.stop_event.is_set():
                        return False
                    try:
                        lid, url = next(iterator)
                    except StopIteration:
                        return False
                    fut = pool.submit(self._probe_single_link, lid, url, timeout, max_redirects)
                    future_map[fut] = (lid, url)
                    return True

                for _ in range(min(concurrency * 2, total)):
                    if not submit_next():
                        break

                while future_map:
                    completed_batch = []
                    for fut in as_completed(list(future_map.keys())):
                        completed_batch.append(fut)
                        break
                    for fut in completed_batch:
                        lid, orig_url = future_map.pop(fut)
                        try:
                            info = fut.result()
                        except Exception as exc:
                            info = {
                                "id": lid,
                                "final_url": orig_url,
                                "status_code": None,
                                "accessible": 0,
                                "direct_download": 0,
                                "filename": extract_url_filename(orig_url) or None,
                                "extension": extract_url_extension(orig_url) or None,
                                "mime_type": None,
                                "content_length": None,
                                "content_disposition": None,
                                "etag": None,
                                "last_modified": None,
                                "accept_ranges": 0,
                                "redirect_count": 0,
                                "analysis_status": "error",
                                "warning": None,
                                "error": redact_text_secrets(str(exc)),
                            }

                        if info["analysis_status"] != "pending":
                            now_iso = tehran_iso_str()
                            final_domain = (urlsplit(info["final_url"] or orig_url).hostname or "").lower()
                            with self.db_lock:
                                conn.execute(
                                    """
                                    UPDATE links SET
                                        final_url = ?,
                                        domain = COALESCE(NULLIF(domain, ''), ?),
                                        status_code = ?,
                                        accessible = ?,
                                        direct_download = ?,
                                        filename = COALESCE(?, filename),
                                        extension = ?,
                                        mime_type = ?,
                                        content_length = ?,
                                        content_disposition = ?,
                                        etag = ?,
                                        last_modified = ?,
                                        accept_ranges = ?,
                                        redirect_count = ?,
                                        analysis_status = ?,
                                        warning = ?,
                                        error = ?,
                                        updated_at = ?
                                    WHERE id = ?
                                    """,
                                    (
                                        info["final_url"],
                                        final_domain,
                                        info["status_code"],
                                        info["accessible"],
                                        info["direct_download"],
                                        info["filename"],
                                        info["extension"],
                                        info["mime_type"],
                                        info["content_length"],
                                        info["content_disposition"],
                                        info["etag"],
                                        info["last_modified"],
                                        info["accept_ranges"],
                                        info["redirect_count"],
                                        info["analysis_status"],
                                        info["warning"],
                                        info["error"],
                                        now_iso,
                                        lid,
                                    ),
                                )
                                if (done + 1) % 5 == 0 or (done + 1) == total:
                                    conn.commit()

                            done += 1
                            if info["analysis_status"] in {"error", "blocked_ssrf", "tls_error", "timeout", "auth_required", "expired", "rate_limited"}:
                                errors += 1
                            safe_preview = redact_url(orig_url)
                            level = (
                                "OK"
                                if info["analysis_status"] == "direct"
                                else ("WARN" if info["analysis_status"] in {"webpage", "blocked_ssrf", "rate_limited", "auth_required"} else "ERROR")
                            )
                            self.add_log(
                                f"[#{lid}] {info['analysis_status']} ({info['status_code'] or '-'}) "
                                f"ext={info['extension'] or '-'} size={info['content_length']} url={safe_preview}",
                                level,
                            )

                            with self.lock:
                                self.run_stats["done"] = done
                                self.run_stats["errors"] = errors
                                self.run_stats["current_file"] = info.get("filename") or ""
                                self.progress = min(100.0, done / max(1, total) * 100.0)

                            self._bump_links_rev()
                            if done % 15 == 0:
                                self.save_checkpoint(
                                    "analyzing",
                                    "analyzing",
                                    "ذخیره خودکار حین تحلیل",
                                    extra={"analysis_params": {"concurrency": concurrency, "timeout": timeout, "max_redirects": max_redirects}},
                                )
                                self.sync_to_drive()

                            self.set_status(
                                f"تحلیل لینک‌ها: {fa_number(done)} از {fa_number(total)} "
                                f"({fa_number(self.progress, 0)}٪) ..."
                            )

                        submit_next()

            with self.db_lock:
                conn.commit()

            if self.stop_event.is_set():
                self.set_step("analyze", "paused")
                self.set_status(f"تحلیل متوقف شد ({fa_number(done)} از {fa_number(total)} بررسی شد؛ قابل ادامه).")
                self.add_log("تحلیل لینک‌ها به درخواست کاربر متوقف شد.", "WARN")
                self.save_checkpoint(
                    "paused",
                    "analyzing",
                    "توقف تحلیل توسط کاربر",
                    extra={"analysis_params": {"concurrency": concurrency, "timeout": timeout, "max_redirects": max_redirects}},
                )
                self.append_history("توقف تحلیل", "تحلیل", f"{fa_number(done)} از {fa_number(total)}")
            else:
                with self.lock:
                    self.progress = 100.0
                self.set_step("analyze", "done")
                self.set_status(f"تحلیل {fa_number(done)} لینک کامل شد؛ اکنون فیلتر و انتخاب کنید.")
                self.add_log(f"تحلیل کامل شد: total={done}, issues={errors}.", "OK")
                self.save_checkpoint("completed", "analyzing", "تحلیل لینک‌ها کامل شد")
                self.append_history("تکمیل تحلیل", "تحلیل", f"{fa_number(done)} لینک بررسی شد")
        except Exception as exc:
            self.set_step("analyze", "error")
            msg = redact_text_secrets(str(exc))
            self.set_status(f"تحلیل با خطا متوقف شد: {msg}")
            self.add_log(f"Analysis fatal error: {msg}", "ERROR")
            self.save_checkpoint("error", "analyzing", msg)
            self.append_history("خطای تحلیل", "تحلیل", msg)
        finally:
            try:
                self.sync_to_drive()
            except Exception as exc:
                self.add_log(f"همگام‌سازی Drive ناموفق بود: {exc}", "WARN")
            with self.lock:
                self.active_mode = None
            self._flush_diagnostics("analysis_finished")
            self._bump_links_rev()

    def start_analysis(
        self,
        reanalyze_all: bool = False,
        concurrency: Any = 4,
        timeout: Any = 15,
        max_redirects: Any = 8,
    ) -> str:
        """شروع تحلیل فراداده شبکه‌ای لینک‌ها."""
        if self.is_busy():
            raise RuntimeError("یک عملیات دیگر (تحلیل یا دانلود) هم‌اکنون در حال اجرا است.")

        conn = self._ensure_db()
        conc = max(1, min(10, parse_int_input(concurrency, 4)))
        tout = max(3.0, min(60.0, parse_float_input(timeout, 15.0)))
        mred = max(1, min(15, parse_int_input(max_redirects, 8)))

        with self.db_lock:
            if reanalyze_all:
                rows = conn.execute(
                    "SELECT id, original_url FROM links ORDER BY first_seen_order ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, original_url FROM links WHERE analysis_status = 'pending' ORDER BY first_seen_order ASC"
                ).fetchall()

        if not rows:
            total = conn.execute("SELECT COUNT(*) FROM links").fetchone()[0]
            if total == 0:
                raise ValueError("هیچ لینکی برای تحلیل وجود ندارد؛ ابتدا متن را استخراج کنید.")
            raise ValueError("همه لینک‌ها قبلاً تحلیل شده‌اند. برای بررسی مجدد، گزینه «تحلیل مجدد همه» را بزنید.")

        pairs = [(int(r["id"]), str(r["original_url"])) for r in rows]
        self.stop_event.clear()
        self.worker_thread = threading.Thread(
            target=self._run_analysis_worker,
            args=(pairs, conc, tout, mred, False),
            daemon=True,
            name="dgs-link-analyzer",
        )
        self.worker_thread.start()
        return f"تحلیل فراداده {fa_number(len(pairs))} لینک شروع شد (هم‌زمانی: {fa_number(conc)})."

    # ---------- مرحله ۳: فیلتر و انتخاب پایدار ----------

    def apply_filter_selection(
        self,
        selected_extensions: list[str],
        custom_extensions: str = "",
        min_mb: Any = 0,
        max_mb: Any = 50,
        unlimited: bool = False,
        include_unknown_size: bool = True,
        direct_only: bool = True,
    ) -> dict[str, Any]:
        """اعمال فیلتر پسوند و بازه حجم روی ستون selected در SQLite."""
        if self.is_downloading():
            raise RuntimeError("در حین دانلود نمی‌توان انتخاب‌ها را به‌صورت گروهی تغییر داد.")
        conn = self._ensure_db()

        exts = normalize_extension_list(selected_extensions, custom_extensions)
        min_val = max(0.0, parse_float_input(min_mb, 0.0))
        max_val = parse_float_input(max_mb, 50.0)
        if not unlimited and max_val <= 0:
            raise ValueError("حداکثر حجم باید بیشتر از صفر باشد.")
        if not unlimited and min_val > max_val:
            raise ValueError("حداقل حجم نمی‌تواند از حداکثر حجم بیشتر باشد.")

        min_bytes = int(min_val * 1024 * 1024)
        max_bytes = int(max_val * 1024 * 1024)

        with self.db_lock:
            rows = conn.execute(
                "SELECT id, extension, content_length, direct_download, analysis_status FROM links"
            ).fetchall()
            matched_ids: list[int] = []
            for row in rows:
                status = row["analysis_status"]
                if status in {"blocked_ssrf", "tls_error", "auth_required", "expired"}:
                    continue
                if direct_only:
                    if status != "pending" and not int(row["direct_download"]):
                        continue
                ext = (row["extension"] or "").strip().lower()
                if exts and "*" not in exts:
                    if ext not in exts:
                        continue
                elif not exts:
                    continue

                cl = row["content_length"]
                if cl is None:
                    if not include_unknown_size:
                        continue
                else:
                    size_i = int(cl)
                    if size_i < min_bytes:
                        continue
                    if not unlimited and size_i > max_bytes:
                        continue
                matched_ids.append(int(row["id"]))

            conn.execute("UPDATE links SET selected = 0")
            if matched_ids:
                for start in range(0, len(matched_ids), 500):
                    chunk = matched_ids[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    conn.execute(f"UPDATE links SET selected = 1 WHERE id IN ({placeholders})", chunk)
            conn.commit()

        with self.lock:
            self.last_filter_config = {
                "selected_extensions": sorted(exts) if "*" not in exts else ["*"],
                "custom_extensions": str(custom_extensions or ""),
                "min_mb": min_val,
                "max_mb": max_val,
                "unlimited": bool(unlimited),
                "include_unknown_size": bool(include_unknown_size),
                "direct_only": bool(direct_only),
            }
            self.steps["filter"] = "done" if matched_ids else "pending"

        self._bump_links_rev()
        self._bump_selection_rev()
        self.sync_to_drive()

        msg = f"فیلتر اعمال شد: {fa_number(len(matched_ids))} لینک انتخاب شدند."
        self.set_status(msg)
        self.add_log(f"Filter applied: matched={len(matched_ids)}, exts={sorted(exts)}", "INFO")
        return {"selected_count": len(matched_ids), "message": msg}

    @staticmethod
    def _build_link_filter_clauses(
        search: str = "",
        status_filter: str = "all",
        extension_filter: str = "all",
        only_selected: bool = False,
        table_alias: str = "l.",
    ) -> tuple[list[str], list[Any], bool]:
        """ساخت شرط‌های WHERE مشترک برای جدول لینک‌ها و انتخاب گروهی مطابق فیلتر."""
        clauses: list[str] = []
        params: list[Any] = []
        has_active_filter = False
        p = table_alias

        if status_filter and status_filter != "all":
            has_active_filter = True
            if status_filter == "issues":
                clauses.append(
                    f"{p}analysis_status IN ('auth_required','expired','rate_limited','blocked_ssrf','tls_error','timeout','error')"
                )
            else:
                clauses.append(f"{p}analysis_status = ?")
                params.append(status_filter)

        if extension_filter and extension_filter != "all":
            has_active_filter = True
            if extension_filter == "none":
                clauses.append(f"({p}extension IS NULL OR {p}extension = '')")
            else:
                ext_norm = extension_filter if extension_filter.startswith(".") else f".{extension_filter}"
                clauses.append(f"LOWER({p}extension) = ?")
                params.append(ext_norm.lower())

        if only_selected:
            clauses.append(f"{p}selected = 1")

        if search and search.strip():
            has_active_filter = True
            needle = f"%{search.strip().lower()}%"
            clauses.append(
                f"(LOWER(COALESCE({p}domain,'')) LIKE ? OR LOWER(COALESCE({p}filename,'')) LIKE ? "
                f"OR LOWER(COALESCE({p}normalized_url,'')) LIKE ? OR LOWER(COALESCE({p}mime_type,'')) LIKE ? "
                f"OR LOWER(COALESCE({p}error,'')) LIKE ?)"
            )
            params.extend([needle, needle, needle, needle, needle])

        return clauses, params, has_active_filter

    def update_selection(
        self,
        ids: list[int] | None = None,
        selected: bool = True,
        mode: str = "ids",  # "ids" | "all" | "none" | "direct"
        search: str = "",
        status_filter: str = "all",
        extension_filter: str = "all",
    ) -> dict[str, Any]:
        """به‌روزرسانی انتخاب ردیف‌ها با احترام به فیلتر فعال جدول و بدون تداخل با Polling."""
        conn = self._ensure_db()
        val = 1 if selected else 0
        clauses, params, filtered = self._build_link_filter_clauses(
            search=search,
            status_filter=status_filter,
            extension_filter=extension_filter,
            only_selected=False,
            table_alias="",
        )
        with self.db_lock:
            if mode == "all":
                all_clauses = [*clauses, "analysis_status NOT IN ('blocked_ssrf', 'tls_error')"]
                where_sql = " AND ".join(all_clauses)
                conn.execute("UPDATE links SET selected = 0")
                conn.execute(f"UPDATE links SET selected = 1 WHERE {where_sql}", params)
            elif mode == "none":
                if filtered:
                    where_sql = " AND ".join(clauses)
                    conn.execute(f"UPDATE links SET selected = 0 WHERE {where_sql}", params)
                else:
                    conn.execute("UPDATE links SET selected = 0")
            elif mode == "direct":
                dir_clauses = [*clauses, "direct_download = 1"]
                where_sql = " AND ".join(dir_clauses)
                conn.execute("UPDATE links SET selected = 0")
                conn.execute(f"UPDATE links SET selected = 1 WHERE {where_sql}", params)
            elif ids:
                clean_ids = [int(i) for i in ids]
                for start in range(0, len(clean_ids), 500):
                    chunk = clean_ids[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    conn.execute(
                        f"UPDATE links SET selected = ? WHERE id IN ({placeholders})",
                        [val, *chunk],
                    )
            conn.commit()
            sel_count = int(conn.execute("SELECT COUNT(*) FROM links WHERE selected = 1").fetchone()[0])

        with self.lock:
            self.steps["filter"] = "done" if sel_count > 0 else "pending"
        self._bump_selection_rev()
        return {"selected_count": sel_count, "filtered": filtered}

    # ---------- مرحله ۴: دانلود هوشمند و قابل ادامه (Resumable) ----------

    def _allocate_destination(self, link_id: int, filename: str, extension: str | None) -> Path:
        """تخصیص اتمیک نام فایل یکتا بدون تداخل (حفظ مسیر قبلی در Resume)."""
        assert self.files_dir is not None
        conn = self._ensure_db()
        with self.db_lock:
            prev = conn.execute(
                "SELECT destination FROM downloads WHERE link_id = ?", (link_id,)
            ).fetchone()
            if prev and prev["destination"]:
                prev_path = Path(prev["destination"])
                if prev_path.parent.resolve() == self.files_dir.resolve():
                    return prev_path

            used_paths = {
                Path(r["destination"]).name.lower()
                for r in conn.execute(
                    "SELECT destination FROM downloads WHERE link_id != ? AND destination IS NOT NULL",
                    (link_id,),
                ).fetchall()
            }

            ext = extension or ""
            base_name = safe_filename(filename or f"file_{link_id}{ext}", fallback=f"file_{link_id}{ext}")
            stem, cur_ext = split_name_extension(base_name)
            if not cur_ext and ext:
                base_name = safe_filename(f"{base_name}{ext}", fallback=f"file_{link_id}{ext}")
                stem, cur_ext = split_name_extension(base_name)

            candidate = self.files_dir / base_name
            counter = 2
            while candidate.name.lower() in used_paths:
                numbered = safe_filename(f"{stem}_{counter}{cur_ext}", fallback=f"file_{link_id}_{counter}{cur_ext}")
                candidate = self.files_dir / numbered
                counter += 1

            # ثبت رزرو فوری داخل همان lock تا دو Worker هم‌زمان نام یکسان برندارند
            conn.execute(
                """
                INSERT INTO downloads (link_id, destination, temporary_path, status, bytes_downloaded, started_at)
                VALUES (?, ?, ?, 'pending', 0, ?)
                ON CONFLICT(link_id) DO UPDATE SET
                    destination = excluded.destination,
                    temporary_path = excluded.temporary_path
                """,
                (
                    link_id,
                    str(candidate),
                    str(candidate.with_name(candidate.name + ".part")),
                    tehran_iso_str(),
                ),
            )
            conn.commit()
            return candidate

    def _update_download_row(
        self,
        link_id: int,
        status: str,
        bytes_downloaded: int,
        expected_size: int | None,
        destination: Path,
        temp_path: Path,
        error: str | None = None,
        finished: bool = False,
    ) -> None:
        conn = self._ensure_db()
        now_iso = tehran_iso_str()
        with self.db_lock:
            conn.execute(
                """
                INSERT INTO downloads (
                    link_id, destination, temporary_path, status,
                    bytes_downloaded, expected_size, started_at, finished_at, error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(link_id) DO UPDATE SET
                    destination = excluded.destination,
                    temporary_path = excluded.temporary_path,
                    status = excluded.status,
                    bytes_downloaded = excluded.bytes_downloaded,
                    expected_size = COALESCE(excluded.expected_size, downloads.expected_size),
                    finished_at = CASE WHEN ? THEN excluded.finished_at ELSE downloads.finished_at END,
                    error = excluded.error
                """,
                (
                    link_id,
                    str(destination),
                    str(temp_path),
                    status,
                    int(bytes_downloaded),
                    expected_size,
                    now_iso,
                    now_iso if finished else None,
                    redact_text_secrets(error) if error else None,
                    1 if finished else 0,
                ),
            )
            conn.commit()

    def _download_single_link(
        self,
        row: dict[str, Any],
        timeout: float,
        max_redirects: int,
        min_bytes: int,
        max_bytes: int,
        unlimited: bool,
        direct_only: bool,
        allowed_exts: set[str] | None = None,
    ) -> tuple[str, int]:
        """دانلود امن، اتمیک و قابل ادامه یک لینک."""
        t_start = time.monotonic()
        link_id = int(row["id"])
        url = str(row["final_url"] or row["original_url"])
        domain = str(row["domain"] or urlsplit(url).hostname or "").strip().lower()
        ext = (row["extension"] or extract_url_extension(url) or "").strip().lower()
        fname = row["filename"] or extract_url_filename(url) or f"file_{link_id}{ext}"
        expected_size = int(row["content_length"]) if row["content_length"] is not None else None
        etag = row["etag"]
        last_modified = row["last_modified"]
        prev_dl_status = row.get("dl_status") or ""
        enforce_ext = bool(allowed_exts and "*" not in allowed_exts)
        allowed_label = "، ".join(e.upper() for e in sorted(allowed_exts)) if enforce_ext and allowed_exts else ""

        # 0) بررسی اولیه پسوند مجاز پیش از تخصیص فایل یا تماس شبکه
        if enforce_ext and allowed_exts is not None:
            row_status = str(row.get("analysis_status") or "pending")
            if ext and ext not in allowed_exts:
                err = f"پسوند {ext.upper()} جزو پسوندهای مجاز ({allowed_label}) نیست؛ رد شد."
                self._record_download_event(link_id, "skipped_ext", ext, 0, expected_size, fname, domain, err)
                self.add_log(f"[#{link_id}] Skipped (disallowed ext {ext}): {fname}", "INFO")
                return "skipped_ext", 0
            if not ext and row_status != "pending":
                err = f"فایل بدون پسوند معتبر با فیلتر ({allowed_label}) همخوانی ندارد؛ رد شد."
                self._record_download_event(link_id, "skipped_ext", "", 0, expected_size, fname, domain, err)
                self.add_log(f"[#{link_id}] Skipped (no ext matching filter): {fname}", "INFO")
                return "skipped_ext", 0

        dest = self._allocate_destination(link_id, fname, ext)
        temp_path = dest.with_name(dest.name + ".part")

        proxy_url, route_tag, _proxy_label = self._current_proxy_route()

        # 0.5) Fast-Fail در صورت غیرقابل‌دسترس بودن دامنه در همین اجرا (جلوگیری از معطلی طولانی!)
        if self._is_domain_unreachable(domain, route=route_tag):
            # فقط اگر فایل کامل روی دیسک از قبل وجود ندارد fast-fail کن
            already_complete = (
                dest.exists()
                and dest.is_file()
                and (
                    (expected_size is not None and dest.stat().st_size == expected_size)
                    or (expected_size is None and prev_dl_status in {"downloaded", "resumed", "already"} and dest.stat().st_size > 0)
                )
            )
            if not already_complete:
                if route_tag == "proxy":
                    err = (
                        f"رد سریع: دامنه {domain} از طریق پروکسی فعال نیز پس از {fa_number(self.domain_fail_fast_threshold)} "
                        "خطای اتصال متوالی در دسترس نبود. وضعیت کانفیگ را در تب «پروکسی و اتصال» تست کنید."
                    )
                else:
                    err = (
                        f"رد سریع: دامنه {domain} پس از {fa_number(self.domain_fail_fast_threshold)} خطای اتصال متوالی "
                        "از این سرور در دسترس نیست (احتمال مسدودیت IP Google Colab). "
                        "می‌توانید از تب «پروکسی و اتصال» پروکسی اختیاری را روشن کرده و دوباره ادامه دهید."
                    )
                cur_part = temp_path.stat().st_size if temp_path.exists() else 0
                self._update_download_row(link_id, "error", cur_part, expected_size, dest, temp_path, error=err, finished=True)
                self._record_download_event(link_id, "error", ext, cur_part, expected_size, dest.name, domain, err)
                self._record_diag_issue(
                    stage="download",
                    exc_type="DomainFastFail",
                    message=err,
                    domain=domain,
                    url=url,
                    link_id=link_id,
                    elapsed_ms=0,
                    fast_failed=True,
                )
                return "error", 0

        # 1) بررسی فایل کامل موجود روی دیسک — هرگز دوباره دانلود نمی‌شود
        if dest.exists() and dest.is_file():
            disk_size = dest.stat().st_size
            if expected_size is not None and disk_size == expected_size:
                self._update_download_row(
                    link_id, "already", disk_size, expected_size, dest, temp_path, finished=True
                )
                self._record_download_event(link_id, "already", ext, disk_size, expected_size, dest.name, domain)
                self.add_log(f"[#{link_id}] Skipped (already exists): {dest.name} ({human_size(disk_size)})", "INFO")
                return "already", 0
            if expected_size is None and prev_dl_status in {"downloaded", "resumed", "already"} and disk_size > 0:
                self._update_download_row(
                    link_id, "already", disk_size, disk_size, dest, temp_path, finished=True
                )
                self._record_download_event(link_id, "already", ext, disk_size, disk_size, dest.name, domain)
                self.add_log(f"[#{link_id}] Skipped (already exists): {dest.name}", "INFO")
                return "already", 0
            # فایل ناقص یا اندازه متفاوت در مسیر نهایی -> دانلود مجدد به .part و جایگزینی اتمیک
            self.add_log(f"[#{link_id}] Existing file size mismatch ({disk_size} != {expected_size}); re-downloading.", "WARN")

        # 2) بررسی اولیه بازه حجم
        if expected_size is not None:
            if not unlimited and expected_size > max_bytes:
                err = f"حجم فایل ({human_size(expected_size)}) از حداکثر مجاز بیشتر است."
                self._update_download_row(link_id, "skipped_size", 0, expected_size, dest, temp_path, error=err, finished=True)
                self._record_download_event(link_id, "skipped_size", ext, 0, expected_size, dest.name, domain, err)
                return "skipped_size", 0
            if min_bytes > 0 and expected_size < min_bytes:
                err = f"حجم فایل ({human_size(expected_size)}) از حداقل مجاز کمتر است."
                self._update_download_row(link_id, "skipped_size", 0, expected_size, dest, temp_path, error=err, finished=True)
                self._record_download_event(link_id, "skipped_size", ext, 0, expected_size, dest.name, domain, err)
                return "skipped_size", 0

        # 3) بررسی فایل ناقص .part برای Resume
        resume_from = 0
        if temp_path.exists() and temp_path.is_file():
            part_size = temp_path.stat().st_size
            if expected_size is not None and part_size == expected_size and part_size > 0:
                os.replace(temp_path, dest)
                self._update_download_row(link_id, "resumed", part_size, expected_size, dest, temp_path, finished=True)
                self._record_download_event(link_id, "resumed", ext, part_size, expected_size, dest.name, domain)
                self.add_log(f"[#{link_id}] Completed from existing .part: {dest.name}", "OK")
                return "downloaded", 0
            if expected_size is not None and part_size > expected_size:
                temp_path.unlink(missing_ok=True)
                resume_from = 0
            elif part_size > 0:
                resume_from = part_size

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        }
        if resume_from > 0:
            headers["Range"] = f"bytes={resume_from}-"
            if etag:
                headers["If-Range"] = str(etag)
            elif last_modified:
                headers["If-Range"] = str(last_modified)

        session_bytes = 0
        was_resumed = False

        # verify=True همیشه فعال است — هیچ گزینه ناامن TLS ساخته نمی‌شود.
        dl_client_kwargs: dict[str, Any] = {
            "verify": True,
            "follow_redirects": False,
            "timeout": httpx.Timeout(timeout, connect=min(timeout, 15.0 if proxy_url else 8.0), read=max(timeout, 30.0)),
            "http2": False,
        }
        if proxy_url:
            dl_client_kwargs["proxy"] = proxy_url
        with httpx.Client(**dl_client_kwargs) as client:
            for attempt in range(3):
                if self.stop_event.is_set():
                    self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                    return "paused", session_bytes

                current_url = url
                redirects = 0
                seen: set[str] = set()
                try:
                    # پیگیری دستی Redirect با بررسی SSRF در هر گام
                    while True:
                        self._ssrf_validator(current_url)
                        if current_url in seen:
                            raise RuntimeError("حلقه بی‌پایان Redirect.")
                        seen.add(current_url)

                        with client.stream("GET", current_url, headers=headers) as resp:
                            if resp.status_code in REDIRECT_CODES:
                                loc = resp.headers.get("location")
                                if not loc:
                                    raise RuntimeError(f"پاسخ تغییر مسیر ({resp.status_code}) بدون هدر Location.")
                                if redirects >= max_redirects:
                                    raise RuntimeError("تعداد Redirect بیش از حد مجاز بود.")
                                current_url = urljoin(current_url, loc.strip())
                                redirects += 1
                                continue

                            sc = int(resp.status_code)
                            # اتصال TCP به سرور با موفقیت برقرار شد -> شمارنده خطای متوالی دامنه صفر شود
                            self._mark_domain_ok(domain, elapsed_ms=int((time.monotonic() - t_start) * 1000), route=route_tag)
                            if sc == 429:
                                if attempt < 2:
                                    wait_s = _parse_retry_after(resp.headers.get("retry-after"), 10.0)
                                    self.add_log(f"[#{link_id}] 429 rate limited; waiting {wait_s:.1f}s...", "WARN")
                                    if self.stop_event.wait(wait_s):
                                        self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                        return "paused", session_bytes
                                    break  # retry outer loop
                                err = "محدودیت نرخ درخواست از سوی سرور (۴۲۹)."
                                self._update_download_row(link_id, "rate_limited", resume_from, expected_size, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "rate_limited", ext, resume_from, expected_size, dest.name, domain, err)
                                self._record_diag_issue(
                                    stage="download",
                                    exc_type="HTTP429",
                                    message=err,
                                    domain=domain,
                                    url=current_url,
                                    link_id=link_id,
                                    status_code=429,
                                    elapsed_ms=int((time.monotonic() - t_start) * 1000),
                                )
                                return "error", session_bytes

                            if sc in {500, 502, 503, 504} and attempt < 2:
                                wait_s = 1.5 * (attempt + 1)
                                if self.stop_event.wait(wait_s):
                                    self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                    return "paused", session_bytes
                                break

                            if sc == 416 and resume_from > 0:
                                # فایل تغییر کرده یا Range پذیرفته نشد -> شروع دوباره از 0
                                temp_path.unlink(missing_ok=True)
                                resume_from = 0
                                headers.pop("Range", None)
                                headers.pop("If-Range", None)
                                break

                            if sc not in {200, 206}:
                                err = (
                                    "نیازمند ورود یا دسترسی محدود (۴۰۱/۴۰۳)."
                                    if sc in {401, 403}
                                    else f"کد پاسخ ناموفق HTTP {fa_digits(sc)}."
                                )
                                self._update_download_row(link_id, "error", resume_from, expected_size, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "error", ext, resume_from, expected_size, dest.name, domain, err)
                                self._record_diag_issue(
                                    stage="download",
                                    exc_type=f"HTTP{sc}",
                                    message=err,
                                    domain=domain,
                                    url=current_url,
                                    link_id=link_id,
                                    status_code=sc,
                                    elapsed_ms=int((time.monotonic() - t_start) * 1000),
                                )
                                return "error", session_bytes

                            # بررسی مجدد پاسخ HTML هنگام دانلود واقعی
                            resp_mime = clean_mime_type(resp.headers.get("content-type"))
                            if direct_only and is_html_mime(resp_mime) and ext not in {".html", ".htm"}:
                                err = "سرور به‌جای فایل، صفحه HTML برگرداند؛ دانلود رد شد."
                                self._update_download_row(link_id, "skipped_html", 0, expected_size, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "skipped_html", ext, 0, expected_size, dest.name, domain, err)
                                return "skipped_html", session_bytes

                            # تشخیص پسوند واقعی از هدرهای پاسخ برای محافظت در برابر دانلود فرمت غیرمجاز
                            cd_name = parse_content_disposition_filename(resp.headers.get("content-disposition"))
                            cd_ext = split_name_extension(cd_name)[1].lower() if cd_name else ""
                            url_final_ext = (extract_url_extension(current_url) or "").lower()
                            mime_ext = (mime_to_extension(resp_mime) or "").lower()
                            generic_mime = resp_mime in {"", "application/octet-stream", "binary/octet-stream", "application/download"}
                            detected_ext = (
                                (mime_ext if (mime_ext and not generic_mime) else "")
                                or cd_ext
                                or url_final_ext
                                or ext
                            )
                            if enforce_ext and allowed_exts is not None:
                                if detected_ext and detected_ext not in allowed_exts and not (generic_mime and not cd_ext):
                                    temp_path.unlink(missing_ok=True)
                                    err = f"نوع واقعی پاسخ سرور ({detected_ext.upper()}) با فیلتر ({allowed_label}) مطابقت ندارد؛ رد شد."
                                    self._update_download_row(link_id, "skipped_ext", 0, expected_size, dest, temp_path, error=err, finished=True)
                                    self._record_download_event(link_id, "skipped_ext", detected_ext, 0, expected_size, dest.name, domain, err)
                                    self.add_log(f"[#{link_id}] Skipped (server ext {detected_ext}, mime={resp_mime}): {dest.name}", "INFO")
                                    return "skipped_ext", session_bytes
                                if resp_mime and not generic_mime and not mime_ext:
                                    # MIME مشخص ولی غیرمرتبط (مثل text/css یا application/javascript اگر در جدول نبود)
                                    if resp_mime.startswith(("text/", "image/", "audio/", "video/", "font/")):
                                        temp_path.unlink(missing_ok=True)
                                        err = f"نوع محتوای سرور ({resp_mime}) با فیلتر ({allowed_label}) مطابقت ندارد؛ رد شد."
                                        self._update_download_row(link_id, "skipped_ext", 0, expected_size, dest, temp_path, error=err, finished=True)
                                        self._record_download_event(link_id, "skipped_ext", ext, 0, expected_size, dest.name, domain, err)
                                        return "skipped_ext", session_bytes

                            # اگر لینک بدون پسوند بود و پسوند واقعی معتبر پیدا شد، ext را به‌روز کن
                            if not ext and detected_ext:
                                ext = detected_ext

                            # تشخیص Append (206 معتبر) در برابر Write از ابتدا (200)
                            mode = "wb"
                            written = 0
                            total_expected = expected_size
                            if sc == 206 and resume_from > 0:
                                cr_start, cr_total = _parse_content_range(resp.headers.get("content-range"))
                                if cr_start == resume_from:
                                    mode = "ab"
                                    written = resume_from
                                    was_resumed = True
                                    if cr_total is not None:
                                        total_expected = cr_total
                                else:
                                    # Content-Range با offset ما همخوان نیست -> شروع تازه
                                    mode = "wb"
                                    written = 0
                            else:
                                cl = _parse_int_header(resp.headers.get("content-length"))
                                if cl is not None:
                                    total_expected = cl

                            if total_expected is not None and not unlimited and total_expected > max_bytes:
                                temp_path.unlink(missing_ok=True)
                                err = f"حجم فایل ({human_size(total_expected)}) از حداکثر مجاز بیشتر است."
                                self._update_download_row(link_id, "skipped_size", 0, total_expected, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "skipped_size", ext, 0, total_expected, dest.name, domain, err)
                                return "skipped_size", session_bytes

                            self._update_download_row(link_id, "downloading", written, total_expected, dest, temp_path)
                            with self.lock:
                                self.run_stats["current_file"] = dest.name

                            dest.parent.mkdir(parents=True, exist_ok=True)
                            first_chunk_checked = (written > 0)
                            last_db_flush = time.monotonic()

                            with temp_path.open(mode) as out_fh:
                                for chunk in resp.iter_bytes(chunk_size=CHUNK_SIZE):
                                    if self.stop_event.is_set():
                                        out_fh.flush()
                                        self._update_download_row(link_id, "paused", written, total_expected, dest, temp_path)
                                        self._record_download_event(
                                            link_id, "paused", ext, written, total_expected, dest.name, domain, "متوقف‌شده (فایل .part برای ادامه حفظ شد)"
                                        )
                                        return "paused", session_bytes
                                    if not chunk:
                                        continue
                                    if not first_chunk_checked:
                                        first_chunk_checked = True
                                        sm, sm_ext = sniff_magic_bytes(chunk)
                                        if direct_only and sm == "text/html" and ext not in {".html", ".htm"}:
                                            out_fh.close()
                                            temp_path.unlink(missing_ok=True)
                                            err = "محتوای فایل صفحه HTML تشخیص داده شد؛ دانلود رد شد."
                                            self._update_download_row(link_id, "skipped_html", 0, total_expected, dest, temp_path, error=err, finished=True)
                                            self._record_download_event(link_id, "skipped_html", ext, 0, total_expected, dest.name, domain, err)
                                            return "skipped_html", session_bytes
                                        if enforce_ext and allowed_exts is not None:
                                            zip_family = {".docx", ".xlsx", ".pptx", ".epub", ".odt", ".ods", ".odp", ".apk", ".jar"}
                                            eff_ext = (sm_ext or ext or detected_ext or "").lower()
                                            if sm_ext == ".zip" and (ext in zip_family or bool(allowed_exts & zip_family)) and ext in allowed_exts:
                                                eff_ext = ext
                                            if not eff_ext or eff_ext not in allowed_exts:
                                                out_fh.close()
                                                temp_path.unlink(missing_ok=True)
                                                shown = eff_ext.upper() if eff_ext else "نامشخص"
                                                err = f"محتوای واقعی فایل ({shown}) با فیلتر ({allowed_label}) مطابقت ندارد؛ رد شد."
                                                self._update_download_row(link_id, "skipped_ext", 0, total_expected, dest, temp_path, error=err, finished=True)
                                                self._record_download_event(link_id, "skipped_ext", eff_ext, 0, total_expected, dest.name, domain, err)
                                                return "skipped_ext", session_bytes
                                            if not ext and sm_ext:
                                                ext = sm_ext

                                    written += len(chunk)
                                    session_bytes += len(chunk)

                                    if not unlimited and written > max_bytes:
                                        out_fh.close()
                                        temp_path.unlink(missing_ok=True)
                                        err = f"حجم فایل هنگام دریافت از حد {human_size(max_bytes)} عبور کرد."
                                        self._update_download_row(link_id, "skipped_size", written, total_expected, dest, temp_path, error=err, finished=True)
                                        self._record_download_event(link_id, "skipped_size", ext, written, total_expected, dest.name, domain, err)
                                        return "skipped_size", session_bytes

                                    out_fh.write(chunk)
                                    with self.lock:
                                        self.run_stats["bytes_downloaded"] += len(chunk)

                                    now_t = time.monotonic()
                                    if now_t - last_db_flush >= 1.5:
                                        self._update_download_row(link_id, "downloading", written, total_expected, dest, temp_path)
                                        last_db_flush = now_t

                            if self.stop_event.is_set():
                                self._update_download_row(link_id, "paused", written, total_expected, dest, temp_path)
                                self._record_download_event(link_id, "paused", ext, written, total_expected, dest.name, domain, "متوقف‌شده")
                                return "paused", session_bytes

                            # بررسی تکمیل حجم در صورت وجود Content-Length
                            if total_expected is not None and written != total_expected:
                                resume_from = written
                                if attempt < 2:
                                    headers["Range"] = f"bytes={resume_from}-"
                                    break
                                err = f"دانلود ناقص ({human_size(written)} از {human_size(total_expected)})؛ فایل .part برای ادامه ذخیره شد."
                                self._update_download_row(link_id, "error", written, total_expected, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "error", ext, written, total_expected, dest.name, domain, err)
                                return "error", session_bytes

                            if min_bytes > 0 and written < min_bytes:
                                temp_path.unlink(missing_ok=True)
                                err = f"حجم نهایی ({human_size(written)}) از حداقل مجاز کمتر بود."
                                self._update_download_row(link_id, "skipped_size", written, total_expected, dest, temp_path, error=err, finished=True)
                                self._record_download_event(link_id, "skipped_size", ext, written, total_expected, dest.name, domain, err)
                                return "skipped_size", session_bytes

                            # انتقال اتمیک فایل کامل به مسیر نهایی
                            os.replace(temp_path, dest)
                            final_status = "resumed" if was_resumed else "downloaded"
                            self._update_download_row(link_id, final_status, written, written, dest, temp_path, finished=True)
                            self._record_download_event(link_id, final_status, ext, written, written, dest.name, domain)
                            self.add_log(
                                f"[#{link_id}] {final_status}: {dest.name} ({human_size(written)})",
                                "OK",
                            )
                            return "downloaded", session_bytes

                except SSRFBlockedError as exc:
                    err = str(exc)
                    elapsed_ms = int((time.monotonic() - t_start) * 1000)
                    self._update_download_row(link_id, "blocked_ssrf", resume_from, expected_size, dest, temp_path, error=err, finished=True)
                    self._record_download_event(link_id, "blocked_ssrf", ext, resume_from, expected_size, dest.name, domain, err)
                    self._record_diag_issue(
                        stage="download",
                        exc_type="SSRFBlockedError",
                        message=err,
                        domain=domain,
                        url=current_url,
                        link_id=link_id,
                        elapsed_ms=elapsed_ms,
                    )
                    self.add_log(f"[#{link_id}] [{domain}] SSRF blocked: {err}", "WARN")
                    return "error", session_bytes
                except Exception as exc:
                    elapsed_ms = int((time.monotonic() - t_start) * 1000)
                    if _is_tls_error(exc):
                        err = "گواهی امنیتی TLS نامعتبر است و دانلود مسدود شد."
                        self._update_download_row(link_id, "tls_error", resume_from, expected_size, dest, temp_path, error=err, finished=True)
                        self._record_download_event(link_id, "tls_error", ext, resume_from, expected_size, dest.name, domain, err)
                        self._record_diag_issue(
                            stage="download",
                            exc_type="TLSError",
                            message=f"{err} ({exc})",
                            domain=domain,
                            url=current_url,
                            link_id=link_id,
                            elapsed_ms=elapsed_ms,
                        )
                        self.add_log(f"[#{link_id}] [{domain}] TLS rejected: {redact_url(url)}", "ERROR")
                        return "error", session_bytes
                    exc_name = type(exc).__name__
                    if isinstance(exc, httpx.ProxyError):
                        if attempt < 1 and not self.stop_event.is_set() and not self._is_domain_unreachable(domain, route=route_tag):
                            if self.stop_event.wait(1.0):
                                self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                return "paused", session_bytes
                            continue
                        self._mark_domain_conn_failure(domain, route=route_tag)
                        err = redact_text_secrets(
                            f"خطا در ارتباط از طریق پروکسی (تب «پروکسی و اتصال» را بررسی کنید): {exc}"
                        )
                    elif isinstance(exc, httpx.ConnectTimeout):
                        # در صورت عدم پاسخ TCP (مثلاً محدودیت IP سرور در Colab)، فقط یک بار تلاش مجدد انجام شود
                        if attempt < 1 and not self.stop_event.is_set() and not self._is_domain_unreachable(domain, route=route_tag):
                            if self.stop_event.wait(1.0):
                                self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                return "paused", session_bytes
                            continue
                        self._mark_domain_conn_failure(domain, route=route_tag)
                        if route_tag == "proxy":
                            err = (
                                "اتصال از طریق پروکسی برقرار نشد (Timeout) — "
                                "وضعیت کانفیگ را در تب «پروکسی و اتصال» تست کنید."
                            )
                        else:
                            err = (
                                "اتصال به سرور برقرار نشد (Timeout) — ممکن است سرور کند باشد "
                                "یا دسترسی از IP Google Colab را مسدود کرده باشد."
                            )
                    elif isinstance(exc, DNSResolutionError):
                        self._mark_domain_conn_failure(domain, route=route_tag)
                        err = redact_text_secrets(str(exc))
                    elif isinstance(exc, httpx.ReadTimeout):
                        if attempt < 2 and not self.stop_event.is_set():
                            if self.stop_event.wait(1.0 * (attempt + 1)):
                                self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                return "paused", session_bytes
                            continue
                        err = "مهلت دریافت پاسخ از سرور به پایان رسید (Read Timeout)."
                    else:
                        if attempt < 2 and not self.stop_event.is_set() and not self._is_domain_unreachable(domain, route=route_tag):
                            if self.stop_event.wait(1.0 * (attempt + 1)):
                                self._update_download_row(link_id, "paused", resume_from, expected_size, dest, temp_path)
                                return "paused", session_bytes
                            continue
                        if isinstance(exc, httpx.ConnectError):
                            self._mark_domain_conn_failure(domain, route=route_tag)
                            err = redact_text_secrets(f"خطا در برقراری اتصال به سرور: {exc}")
                        else:
                            err = redact_text_secrets(f"خطای دانلود: {exc}")
                    cur_part = temp_path.stat().st_size if temp_path.exists() else resume_from
                    self._update_download_row(link_id, "error", cur_part, expected_size, dest, temp_path, error=err, finished=True)
                    self._record_download_event(link_id, "error", ext, cur_part, expected_size, dest.name, domain, err)
                    self._record_diag_issue(
                        stage="download",
                        exc_type=exc_name,
                        message=err,
                        domain=domain,
                        url=current_url,
                        link_id=link_id,
                        elapsed_ms=elapsed_ms,
                    )
                    self.add_log(
                        f"[#{link_id}] [{domain}] [{exc_name} {elapsed_ms}ms] Download failed: {err}",
                        "ERROR",
                    )
                    return "error", session_bytes

        return "error", session_bytes

    def _run_download_worker(
        self,
        rows: list[dict[str, Any]],
        concurrency: int,
        timeout: float,
        max_redirects: int,
        min_mb: float,
        max_mb: float,
        unlimited: bool,
        direct_only: bool,
        is_resume: bool = False,
        allowed_exts: set[str] | None = None,
    ) -> None:
        total = len(rows)
        min_bytes = int(max(0.0, min_mb) * 1024 * 1024)
        max_bytes = int(max(0.0, max_mb) * 1024 * 1024)
        self._reset_domain_health()
        dl_params = {
            "concurrency": concurrency,
            "timeout": timeout,
            "max_redirects": max_redirects,
            "min_mb": min_mb,
            "max_mb": max_mb,
            "unlimited": unlimited,
            "direct_only": direct_only,
            "enforce_extension_filter": bool(allowed_exts and "*" not in allowed_exts),
            "selected_extensions": sorted(allowed_exts) if allowed_exts else [],
        }

        with self.lock:
            self.active_mode = "downloading"
            self.progress = 0.0
            self.run_stats = {
                "total": total,
                "done": 0,
                "downloaded": 0,
                "already": 0,
                "skipped": 0,
                "errors": 0,
                "bytes_downloaded": 0,
                "current_file": "",
            }
        self.set_step("download", "running")
        _p_url, _p_route, _p_lbl = self._current_proxy_route()
        route_note = f" (از طریق پروکسی: {_p_lbl})" if _p_route == "proxy" else ""
        self.set_status(f"در حال دانلود {fa_number(total)} فایل انتخاب‌شده{route_note} ...")
        self.save_checkpoint(
            "downloading",
            "downloading",
            "ادامه دانلود فایل‌ها" if is_resume else "شروع دانلود فایل‌ها",
            extra={"download_params": dl_params},
        )
        self.append_history("ادامه دانلود" if is_resume else "شروع دانلود", "دانلود", f"{fa_number(total)} فایل")
        self.add_log(
            f"Download batch started: count={total}, concurrency={concurrency}, "
            f"via={'proxy ' + _p_lbl if _p_route == 'proxy' else 'direct'}",
            "INFO",
        )

        done = 0
        try:
            with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="dgs-dl") as pool:
                future_map = {}
                iterator = iter(rows)

                def submit_next() -> bool:
                    if self.stop_event.is_set():
                        return False
                    try:
                        item = next(iterator)
                    except StopIteration:
                        return False
                    fut = pool.submit(
                        self._download_single_link,
                        item,
                        timeout,
                        max_redirects,
                        min_bytes,
                        max_bytes,
                        unlimited,
                        direct_only,
                        allowed_exts,
                    )
                    future_map[fut] = item
                    return True

                for _ in range(min(concurrency, total)):
                    if not submit_next():
                        break

                while future_map:
                    finished_fut = None
                    for fut in as_completed(list(future_map.keys())):
                        finished_fut = fut
                        break
                    if finished_fut is None:
                        break
                    future_map.pop(finished_fut)
                    try:
                        outcome, _ = finished_fut.result()
                    except Exception as exc:
                        outcome = "error"
                        self.add_log(f"Worker error: {redact_text_secrets(str(exc))}", "ERROR")

                    done += 1
                    with self.lock:
                        self.run_stats["done"] = done
                        if outcome == "downloaded":
                            self.run_stats["downloaded"] += 1
                        elif outcome == "already":
                            self.run_stats["already"] += 1
                        elif outcome in {"skipped_size", "skipped_html", "skipped_ext"}:
                            self.run_stats["skipped"] += 1
                        elif outcome == "error":
                            self.run_stats["errors"] += 1
                        self.progress = min(100.0, done / max(1, total) * 100.0)

                    self._bump_links_rev()
                    if done % 5 == 0:
                        self.save_checkpoint(
                            "downloading",
                            "downloading",
                            "ذخیره دوره‌ای حین دانلود",
                            extra={"download_params": dl_params},
                        )
                        self.sync_to_drive()

                    self.set_status(
                        f"دانلود فایل‌ها: {fa_number(done)} از {fa_number(total)} "
                        f"({fa_number(self.progress, 0)}٪) ..."
                    )
                    submit_next()

            if self.stop_event.is_set():
                self.set_step("download", "paused")
                self.set_status(
                    f"دانلود به‌صورت امن متوقف شد ({fa_number(done)} از {fa_number(total)}). "
                    "فایل‌های .part برای ادامه حفظ شدند."
                )
                self.add_log("دانلود به درخواست کاربر به‌صورت امن متوقف شد.", "WARN")
                self.save_checkpoint(
                    "paused",
                    "downloading",
                    "توقف امن توسط کاربر",
                    extra={"download_params": dl_params},
                )
                self.append_history("توقف دانلود", "دانلود", f"{fa_number(done)} از {fa_number(total)}")
            else:
                with self.lock:
                    self.progress = 100.0
                    rs = dict(self.run_stats)
                unr_domains = self._unreachable_domain_names()
                _, _end_route, _ = self._current_proxy_route()
                ok_total = int(rs["downloaded"]) + int(rs["already"])
                err_total = int(rs["errors"])
                if unr_domains:
                    if _end_route == "proxy":
                        unr_hint = (
                            f" دامنه‌های غیرقابل‌دسترس از طریق پروکسی: {', '.join(unr_domains)} "
                            "(وضعیت کانفیگ را در تب «پروکسی و اتصال» تست کنید)."
                        )
                    else:
                        unr_hint = (
                            f" دامنه‌های غیرقابل‌دسترس از این سرور: {', '.join(unr_domains)} "
                            "(می‌توانید از تب «پروکسی و اتصال» پروکسی اختیاری را فعال کرده و ادامه دهید)."
                        )
                else:
                    unr_hint = ""
                if err_total > 0 and ok_total == 0:
                    self.set_step("download", "error")
                    summary_msg = (
                        f"دانلود ناموفق بود: ۰ موفق، {fa_number(rs['skipped'])} ردشده، "
                        f"{fa_number(err_total)} خطا.{unr_hint}"
                    )
                    self.set_status(summary_msg)
                    self.add_log(
                        f"Download failed: new=0, already=0, skipped={rs['skipped']}, errors={err_total}",
                        "ERROR",
                    )
                    self.save_checkpoint(
                        "failed",
                        "downloading",
                        f"همه {fa_number(err_total)} فایل با خطا مواجه شدند (۰ موفق)",
                        extra={"download_params": dl_params, "unreachable_domains": unr_domains},
                    )
                    self.append_history("پایان با خطا", "دانلود", f"۰ موفق · {fa_number(err_total)} خطا")
                elif err_total > 0:
                    self.set_step("download", "done")
                    summary_msg = (
                        f"دانلود با خطا پایان یافت: {fa_number(rs['downloaded'])} جدید، "
                        f"{fa_number(rs['already'])} موجود، {fa_number(rs['skipped'])} ردشده، "
                        f"{fa_number(err_total)} خطا.{unr_hint}"
                    )
                    self.set_status(summary_msg)
                    self.add_log(
                        f"Download completed with errors: new={rs['downloaded']}, already={rs['already']}, skipped={rs['skipped']}, errors={err_total}",
                        "WARN",
                    )
                    self.save_checkpoint(
                        "completed_with_errors",
                        "downloading",
                        f"{fa_number(ok_total)} موفق · {fa_number(err_total)} خطا",
                        extra={"download_params": dl_params, "unreachable_domains": unr_domains},
                    )
                    self.append_history(
                        "تکمیل با خطا",
                        "دانلود",
                        f"{fa_number(ok_total)} موفق · {fa_number(err_total)} خطا",
                    )
                else:
                    self.set_step("download", "done")
                    self.set_status(
                        f"دانلود کامل شد: {fa_number(rs['downloaded'])} جدید، "
                        f"{fa_number(rs['already'])} موجود، {fa_number(rs['skipped'])} ردشده، "
                        f"۰ خطا."
                    )
                    self.add_log(
                        f"Download completed: new={rs['downloaded']}, already={rs['already']}, skipped={rs['skipped']}, errors=0",
                        "OK",
                    )
                    self.save_checkpoint("completed", "downloading", "دانلود با موفقیت کامل شد")
                    self.append_history("تکمیل دانلود", "دانلود", f"پوشه: {self.folder_name}")
        except Exception as exc:
            self.set_step("download", "error")
            msg = redact_text_secrets(str(exc))
            self.set_status(f"دانلود با خطا متوقف شد: {msg}")
            self.add_log(f"Download fatal error: {msg}", "ERROR")
            self.save_checkpoint("error", "downloading", msg, extra={"download_params": dl_params})
            self.append_history("خطای دانلود", "دانلود", msg)
        finally:
            try:
                self.sync_to_drive()
            except Exception as exc:
                self.add_log(f"همگام‌سازی Drive ناموفق بود: {exc}", "WARN")
            with self.lock:
                self.active_mode = None
            self._flush_diagnostics("download_finished")
            self._bump_links_rev()

    def start_download(
        self,
        concurrency: Any = 3,
        timeout: Any = 30,
        max_redirects: Any = 8,
        min_mb: Any = 0,
        max_mb: Any = 50,
        unlimited: bool = False,
        direct_only: bool = True,
        only_incomplete: bool = False,
        selected_extensions: list[str] | None = None,
        custom_extensions: str = "",
        enforce_extension_filter: bool = False,
    ) -> str:
        """شروع دانلود لینک‌های انتخاب‌شده (با امکان اعمال سخت‌گیرانه فیلتر پسوند)."""
        if self.is_busy():
            raise RuntimeError("یک عملیات دیگر هم‌اکنون در حال اجرا است.")
        conn = self._ensure_db()

        conc = max(1, min(6, parse_int_input(concurrency, 3)))
        tout = max(5.0, min(120.0, parse_float_input(timeout, 30.0)))
        mred = max(1, min(15, parse_int_input(max_redirects, 8)))
        min_val = max(0.0, parse_float_input(min_mb, 0.0))
        max_val = parse_float_input(max_mb, 50.0)
        if not unlimited and max_val <= 0:
            raise ValueError("حداکثر حجم باید بیشتر از صفر باشد.")

        allowed_exts: set[str] | None = None
        if enforce_extension_filter:
            allowed_exts = normalize_extension_list(selected_extensions, custom_extensions)
            if not allowed_exts:
                raise ValueError("هیچ پسوندی در فیلتر انتخاب نشده است؛ حداقل یک پسوند (یا همه *) انتخاب کنید.")
            if "*" in allowed_exts:
                allowed_exts = None

        with self.db_lock:
            query = """
                SELECT l.*, d.status AS dl_status, d.destination AS dl_destination
                FROM links l
                LEFT JOIN downloads d ON d.link_id = l.id
                WHERE l.selected = 1
                ORDER BY l.first_seen_order ASC
            """
            raw_rows = [dict(r) for r in conn.execute(query).fetchall()]

        if not raw_rows:
            raise ValueError("هیچ لینکی انتخاب نشده است؛ ابتدا از جدول یا با دکمه «اعمال فیلتر روی انتخاب‌ها» لینک‌ها را انتخاب کنید.")

        excluded_by_ext = 0
        if allowed_exts is not None:
            kept: list[dict[str, Any]] = []
            for r in raw_rows:
                row_ext = (r.get("extension") or extract_url_extension(str(r.get("final_url") or r.get("original_url") or "")) or "").strip().lower()
                row_status = str(r.get("analysis_status") or "pending")
                if row_ext:
                    if row_ext in allowed_exts:
                        kept.append(r)
                    else:
                        excluded_by_ext += 1
                else:
                    # لینک‌های تحلیل‌نشده و بدون پسوند (مثل لینک‌های کوتاه) فقط هنگام دریافت هدر واقعی بررسی می‌شوند؛
                    # لینک‌های تحلیل‌شده بدون پسوند معتبر کنار گذاشته می‌شوند.
                    if row_status == "pending":
                        kept.append(r)
                    else:
                        excluded_by_ext += 1
            raw_rows = kept
            if not raw_rows:
                allowed_label = "، ".join(e.upper() for e in sorted(allowed_exts))
                raise ValueError(
                    f"هیچ‌کدام از لینک‌های انتخاب‌شده با پسوندهای مجاز ({allowed_label}) همخوانی ندارند "
                    f"({fa_number(excluded_by_ext)} مورد غیرمجاز کنار گذاشته شد)."
                )

        if only_incomplete:
            filtered = []
            for r in raw_rows:
                st = r.get("dl_status") or ""
                dst = r.get("dl_destination")
                if st in {"downloaded", "resumed", "already"} and dst and Path(dst).exists():
                    continue
                filtered.append(r)
            raw_rows = filtered
            if not raw_rows:
                self.save_checkpoint("completed", "downloading", "همه فایل‌های انتخاب‌شده از قبل کامل هستند")
                return "همه فایل‌های انتخاب‌شده قبلاً به‌طور کامل دانلود شده‌اند."

        self.stop_event.clear()
        self.worker_thread = threading.Thread(
            target=self._run_download_worker,
            args=(raw_rows, conc, tout, mred, min_val, max_val, bool(unlimited), bool(direct_only), only_incomplete, allowed_exts),
            daemon=True,
            name="dgs-link-downloader",
        )
        self.worker_thread.start()
        extra_note = (
            f" ({fa_number(excluded_by_ext)} لینک با پسوند خارج از فیلتر کنار گذاشته شد)"
            if excluded_by_ext > 0
            else ""
        )
        return f"دانلود {fa_number(len(raw_rows))} لینک انتخاب‌شده در پوشه «{self.folder_name}/files» شروع شد{extra_note}."

    def resume_saved_job(self) -> str:
        """ادامه آخرین کار نیمه‌تمام ذخیره‌شده در Google Drive / محل ذخیره."""
        if self.is_busy():
            raise RuntimeError("یک عملیات دیگر هم‌اکنون در حال اجرا است.")
        if not self.resume_state:
            raise RuntimeError("کار نیمه‌تمامی برای ادامه در این پوشه پیدا نشد.")

        state = dict(self.resume_state)
        mode = state.get("mode", "downloading")
        if mode == "analyzing":
            ap = state.get("analysis_params", {})
            conn = self._ensure_db()
            with self.db_lock:
                rows = conn.execute(
                    "SELECT id, original_url FROM links WHERE analysis_status = 'pending' ORDER BY first_seen_order ASC"
                ).fetchall()
            if not rows:
                self.save_checkpoint("completed", "analyzing", "همه لینک‌ها تحلیل شده بودند")
                return "همه لینک‌های این پوشه قبلاً تحلیل شده‌اند."
            pairs = [(int(r["id"]), str(r["original_url"])) for r in rows]
            self.stop_event.clear()
            self.worker_thread = threading.Thread(
                target=self._run_analysis_worker,
                args=(pairs, int(ap.get("concurrency", 4)), float(ap.get("timeout", 15)), int(ap.get("max_redirects", 8)), True),
                daemon=True,
                name="dgs-link-analyzer-resume",
            )
            self.worker_thread.start()
            return f"ادامه تحلیل {fa_number(len(pairs))} لینک باقی‌مانده شروع شد."

        dp = state.get("download_params", {})
        fc = state.get("filter_config", self.last_filter_config)
        return self.start_download(
            concurrency=dp.get("concurrency", 3),
            timeout=dp.get("timeout", 30),
            max_redirects=dp.get("max_redirects", 8),
            min_mb=dp.get("min_mb", fc.get("min_mb", 0)),
            max_mb=dp.get("max_mb", fc.get("max_mb", 50)),
            unlimited=bool(dp.get("unlimited", fc.get("unlimited", False))),
            direct_only=bool(dp.get("direct_only", fc.get("direct_only", True))),
            only_incomplete=True,
            selected_extensions=dp.get("selected_extensions") or None,
            enforce_extension_filter=bool(dp.get("enforce_extension_filter", False)),
        )

    def request_stop(self) -> str:
        """درخواست توقف امن پس از Chunk یا درخواست جاری."""
        if not self.is_busy():
            return "در حال حاضر عملیاتی در حال اجرا نیست."
        self.stop_event.set()
        mode_fa = "تحلیل" if self.active_mode == "analyzing" else "دانلود"
        self.set_status(f"درخواست توقف امن {mode_fa} ثبت شد؛ پس از بخش جاری متوقف می‌شود...")
        self.add_log(f"Safe stop requested ({self.active_mode}).", "WARN")
        return f"درخواست توقف امن {mode_fa} ثبت شد."

    # ---------- گزارش‌ها، جدول‌ها و خروجی ----------

    def _query_aggregates(self) -> dict[str, Any]:
        if self.db is None:
            return {
                "total_unique": 0,
                "duplicates_in_db": 0,
                "analyzed": 0,
                "pending": 0,
                "direct": 0,
                "webpage": 0,
                "issues": 0,
                "selected": 0,
                "selected_size": 0,
                "selected_unknown": 0,
                "selected_ext_counts": {},
                "known_size": 0,
                "pdf_count": 0,
                "pdf_size": 0,
                "status_rows": [],
                "extension_rows": [],
                "discovered_extensions": [],
            }

        with self.db_lock:
            rows = self.db.execute(
                """
                SELECT analysis_status, direct_download, extension, content_length, selected, duplicate_count
                FROM links
                """
            ).fetchall()

        total = len(rows)
        status_counts: dict[str, int] = {}
        ext_counts: dict[str, int] = {}
        ext_sizes: dict[str, int] = {}
        ext_unknown: dict[str, int] = {}

        analyzed = 0
        direct = 0
        webpage = 0
        issues = 0
        selected = 0
        selected_size = 0
        selected_unknown = 0
        selected_ext_counts: dict[str, int] = {}
        known_size = 0
        total_dups_in_db = 0

        for r in rows:
            st = r["analysis_status"] or "pending"
            status_counts[st] = status_counts.get(st, 0) + 1
            if st != "pending":
                analyzed += 1
            if st == "direct":
                direct += 1
            elif st == "webpage":
                webpage += 1
            elif st != "pending":
                issues += 1

            dup = max(1, int(r["duplicate_count"] or 1))
            total_dups_in_db += dup - 1

            cl = r["content_length"]
            size_i = int(cl) if cl is not None else None
            if size_i is not None:
                known_size += size_i

            if int(r["selected"] or 0) == 1:
                selected += 1
                sel_ext_key = (r["extension"] or "").strip().lower() or "بدون پسوند"
                selected_ext_counts[sel_ext_key] = selected_ext_counts.get(sel_ext_key, 0) + 1
                if size_i is not None:
                    selected_size += size_i
                else:
                    selected_unknown += 1

            # برای جدول پسوندها، لینک‌های مسدود/خطای تحلیل‌نشده را جدا یا فایل‌های واقعی را بشماریم
            if st in {"direct", "pending"} or (r["extension"] and st not in {"webpage"}):
                ext = (r["extension"] or "بدون پسوند").lower()
                if st in {"direct", "pending"}:
                    ext_counts[ext] = ext_counts.get(ext, 0) + 1
                    if size_i is not None:
                        ext_sizes[ext] = ext_sizes.get(ext, 0) + size_i
                    else:
                        ext_unknown[ext] = ext_unknown.get(ext, 0) + 1

        # جدول وضعیت‌ها
        status_order = [
            "direct", "webpage", "auth_required", "expired",
            "rate_limited", "blocked_ssrf", "tls_error", "timeout", "error", "pending",
        ]
        denom_links = max(1, total)
        status_rows = []
        for sk in status_order:
            cnt = status_counts.get(sk, 0)
            if cnt > 0 or sk in {"direct", "webpage", "pending"}:
                status_rows.append(
                    {
                        "key": sk,
                        "label": ANALYSIS_STATUS_LABELS.get(sk, sk),
                        "count": fa_number(cnt),
                        "count_num": cnt,
                        "share": fa_number(cnt / denom_links * 100, 1) + "٪",
                    }
                )

        # جدول پیشرفته پسوندها — PDF همیشه ردیف اول است (حتی با مقدار صفر!)
        ext_rows = []
        discovered = sorted(k.lstrip(".") for k in ext_counts.keys() if k.startswith("."))
        if total > 0:
            ext_counts_with_pdf = dict(ext_counts)
            ext_counts_with_pdf.setdefault(".pdf", 0)
            total_ext_items = max(1, sum(ext_counts_with_pdf.values()))
            ordered = sorted(
                ext_counts_with_pdf.items(),
                key=lambda item: (0 if item[0] == ".pdf" else 1, -item[1], item[0]),
            )
            for ext_key, cnt in ordered:
                tot_s = ext_sizes.get(ext_key, 0)
                unk = ext_unknown.get(ext_key, 0)
                known_cnt = max(0, cnt - unk)
                avg_s = tot_s / known_cnt if known_cnt > 0 and tot_s > 0 else 0
                if cnt == 0:
                    size_txt = "۰ B"
                    avg_txt = "۰ B"
                elif known_cnt == 0:
                    size_txt = "نامشخص"
                    avg_txt = "نامشخص"
                else:
                    size_txt = human_size(tot_s) + (f" (+{fa_number(unk)} نامشخص)" if unk else "")
                    avg_txt = human_size(avg_s)
                ext_rows.append(
                    {
                        "extension": ext_key.upper(),
                        "raw_extension": ext_key,
                        "is_pdf": ext_key == ".pdf",
                        "count": fa_number(cnt),
                        "count_num": cnt,
                        "total_size": size_txt,
                        "avg_size": avg_txt,
                        "share": fa_number(cnt / total_ext_items * 100, 1) + "٪",
                    }
                )

        pdf_count = int(ext_counts.get(".pdf", 0))
        pdf_size = int(ext_sizes.get(".pdf", 0))

        return {
            "total_unique": total,
            "duplicates_in_db": total_dups_in_db,
            "analyzed": analyzed,
            "pending": total - analyzed,
            "direct": direct,
            "webpage": webpage,
            "issues": issues,
            "selected": selected,
            "selected_size": selected_size,
            "selected_unknown": selected_unknown,
            "selected_ext_counts": dict(
                sorted(selected_ext_counts.items(), key=lambda kv: (0 if kv[0] == ".pdf" else 1, -kv[1], kv[0]))
            ),
            "known_size": known_size,
            "pdf_count": pdf_count,
            "pdf_size": pdf_size,
            "status_rows": status_rows,
            "extension_rows": ext_rows,
            "discovered_extensions": discovered,
        }

    def query_links(
        self,
        search: str = "",
        status_filter: str = "all",
        extension_filter: str = "all",
        only_selected: bool = False,
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        """دریافت صفحه‌بندی‌شده لینک‌ها با URL سانسورشده برای نمایش امن در جدول."""
        if self.db is None:
            return {
                "items": [],
                "total": 0,
                "page": 1,
                "page_size": page_size,
                "total_pages": 1,
                "links_revision": self.links_revision,
                "selection_revision": self.selection_revision,
            }

        page = max(1, int(page))
        page_size = max(10, min(500, int(page_size)))
        clauses, params, _ = self._build_link_filter_clauses(
            search=search,
            status_filter=status_filter,
            extension_filter=extension_filter,
            only_selected=only_selected,
            table_alias="l.",
        )

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        offset = (page - 1) * page_size

        with self.db_lock:
            total = int(
                self.db.execute(f"SELECT COUNT(*) FROM links l {where_sql}", params).fetchone()[0]
            )
            rows = self.db.execute(
                f"""
                SELECT l.*,
                       d.status AS dl_status,
                       d.bytes_downloaded AS dl_bytes,
                       d.destination AS dl_destination,
                       d.error AS dl_error
                FROM links l
                LEFT JOIN downloads d ON d.link_id = l.id
                {where_sql}
                ORDER BY l.first_seen_order ASC
                LIMIT ? OFFSET ?
                """,
                [*params, page_size, offset],
            ).fetchall()

        items = []
        for r in rows:
            st = r["analysis_status"] or "pending"
            dl_st = r["dl_status"] or ""
            ext_val = (r["extension"] or "").lower()
            cl = r["content_length"]
            safe_url = redact_url(r["final_url"] or r["original_url"])
            safe_orig = redact_url(r["original_url"])
            items.append(
                {
                    "id": int(r["id"]),
                    "order": int(r["first_seen_order"]),
                    "order_fa": fa_number(r["first_seen_order"]),
                    "selected": bool(r["selected"]),
                    "status": st,
                    "status_label": ANALYSIS_STATUS_LABELS.get(st, st),
                    "dl_status": dl_st,
                    "dl_status_label": DOWNLOAD_STATUS_LABELS.get(dl_st, "") if dl_st else "",
                    "dl_bytes": int(r["dl_bytes"] or 0),
                    "status_code": r["status_code"],
                    "status_code_fa": fa_digits(r["status_code"]) if r["status_code"] is not None else "—",
                    "accessible": bool(r["accessible"]),
                    "direct_download": bool(r["direct_download"]),
                    "filename": r["filename"] or "—",
                    "extension": ext_val.upper() if ext_val else "—",
                    "is_pdf": ext_val == ".pdf",
                    "mime_type": r["mime_type"] or "—",
                    "content_length": int(cl) if cl is not None else None,
                    "size_fa": human_size(cl),
                    "domain": r["domain"] or "—",
                    "duplicate_count": int(r["duplicate_count"] or 1),
                    "duplicate_fa": fa_number(r["duplicate_count"] or 1),
                    "redirect_count": int(r["redirect_count"] or 0),
                    "accept_ranges": bool(r["accept_ranges"]),
                    "warning": r["warning"] or "",
                    "error": redact_text_secrets(r["error"] or r["dl_error"] or ""),
                    "url_safe": safe_url,
                    "original_url_safe": safe_orig,
                }
            )

        total_pages = max(1, (total + page_size - 1) // page_size)
        return {
            "items": items,
            "total": total,
            "total_fa": fa_number(total),
            "page": page,
            "page_fa": fa_number(page),
            "page_size": page_size,
            "total_pages": total_pages,
            "total_pages_fa": fa_number(total_pages),
            "links_revision": self.links_revision,
            "selection_revision": self.selection_revision,
        }

    def snapshot(self) -> dict[str, Any]:
        """نمای لحظه‌ای سبک برای Polling (بدون ارسال کل ردیف‌های جدول)."""
        agg = self._query_aggregates()
        busy = self.is_busy()
        analyzing = self.is_analyzing()
        downloading = self.is_downloading()

        if agg["total_unique"] == 0:
            stage = 1
        elif agg["analyzed"] == 0:
            stage = 2
        elif agg["selected"] > 0 or downloading:
            stage = 3
        else:
            stage = 2

        with self.lock:
            steps = [
                {
                    "key": k,
                    "title": title,
                    "state": self.steps.get(k, "pending"),
                    "state_label": STEP_LABELS_FA.get(self.steps.get(k, "pending"), "در انتظار"),
                }
                for k, title in STEP_NAMES.items()
            ]
            resume_summary = None
            if self.resume_state:
                rs = self.resume_state.get("run_stats", {})
                mode = self.resume_state.get("mode", "downloading")
                resume_summary = {
                    "folder_name": self.resume_state.get("folder_name", self.folder_name),
                    "mode": mode,
                    "mode_label": "تحلیل لینک‌ها" if mode == "analyzing" else "دانلود فایل‌ها",
                    "status": self.resume_state.get("status", "paused"),
                    "updated_at": fa_digits(str(self.resume_state.get("updated_at", "—")).replace("T", " ")),
                    "progress_fa": fa_number(self.resume_state.get("progress", 0), 1),
                    "done_fa": fa_number(rs.get("done", 0)),
                    "total_fa": fa_number(rs.get("total", 0)),
                    "downloaded_fa": fa_number(int(rs.get("downloaded", 0)) + int(rs.get("already", 0))),
                    "note": self.resume_state.get("note", ""),
                }
            downloads = [
                {
                    **r,
                    "time": fa_digits(r.get("time", "")),
                    "link_id_fa": fa_digits(r.get("link_id", "")),
                }
                for r in reversed(list(self.recent_downloads))
            ]
            history = [
                {
                    "time": fa_digits(r.get("time", "")),
                    "event": r.get("event", ""),
                    "mode": r.get("mode", ""),
                    "folder": r.get("folder", ""),
                    "progress": fa_number(r.get("progress", 0), 1) + "٪",
                    "done_total": f"{fa_number(r.get('done', 0))} / {fa_number(r.get('total', 0))}" if r.get("total") else "—",
                    "downloaded": fa_number(r.get("downloaded", 0)),
                    "errors": fa_number(r.get("errors", 0)),
                    "note": r.get("note", ""),
                }
                for r in reversed(list(self.history_records))
            ]
            ex = dict(self.extraction_stats)
            rs_now = dict(self.run_stats)
            logs_text = "\n".join(self.logs)
            return {
                "stage": stage,
                "folder_name": self.folder_name,
                "base_path": str(self.base) if self.base else str(self.config.storage_root / self.folder_name),
                "status": self.status,
                "progress": round(float(self.progress), 1),
                "progress_fa": fa_number(self.progress, 1),
                "busy": busy,
                "analyzing": analyzing,
                "downloading": downloading,
                "active_mode": self.active_mode,
                "links_revision": self.links_revision,
                "selection_revision": self.selection_revision,
                "can_analyze": (not busy) and agg["total_unique"] > 0,
                "can_download": (not busy) and agg["selected"] > 0,
                "can_resume": (not busy) and self.resume_state is not None,
                "extraction": {
                    "raw_total": ex["raw_total"],
                    "raw_total_fa": fa_number(max(ex["raw_total"], agg["total_unique"] + agg["duplicates_in_db"])),
                    "unique_count": agg["total_unique"],
                    "unique_count_fa": fa_number(agg["total_unique"]),
                    "duplicate_total": max(ex["duplicate_total"], agg["duplicates_in_db"]),
                    "duplicate_total_fa": fa_number(max(ex["duplicate_total"], agg["duplicates_in_db"])),
                    "invalid_count": ex["invalid_count"],
                    "invalid_count_fa": fa_number(ex["invalid_count"]),
                },
                "summary": {
                    "total_unique": agg["total_unique"],
                    "total_unique_fa": fa_number(agg["total_unique"]),
                    "analyzed": agg["analyzed"],
                    "analyzed_fa": fa_number(agg["analyzed"]),
                    "pending": agg["pending"],
                    "pending_fa": fa_number(agg["pending"]),
                    "direct": agg["direct"],
                    "direct_fa": fa_number(agg["direct"]),
                    "webpage": agg["webpage"],
                    "webpage_fa": fa_number(agg["webpage"]),
                    "issues": agg["issues"],
                    "issues_fa": fa_number(agg["issues"]),
                    "selected": agg["selected"],
                    "selected_fa": fa_number(agg["selected"]),
                    "selected_size_fa": human_size(agg["selected_size"]),
                    "selected_unknown": agg["selected_unknown"],
                    "selected_unknown_fa": fa_number(agg["selected_unknown"]),
                    "selected_ext_counts": agg["selected_ext_counts"],
                    "known_size_fa": human_size(agg["known_size"]),
                    "pdf_count": agg["pdf_count"],
                    "pdf_count_fa": fa_number(agg["pdf_count"]),
                    "pdf_size_fa": human_size(agg["pdf_size"]) if agg["pdf_size"] else ("۰ B" if agg["pdf_count"] == 0 else "نامشخص"),
                },
                "run_stats": {
                    **rs_now,
                    "done_fa": fa_number(rs_now["done"]),
                    "total_fa": fa_number(rs_now["total"]),
                    "downloaded_fa": fa_number(rs_now["downloaded"]),
                    "already_fa": fa_number(rs_now["already"]),
                    "skipped_fa": fa_number(rs_now["skipped"]),
                    "errors_fa": fa_number(rs_now["errors"]),
                    "bytes_fa": human_size(rs_now["bytes_downloaded"]),
                },
                "filter_config": dict(self.last_filter_config),
                "unreachable_domains": self._unreachable_domain_names(),
                "proxy_active": bool(self._current_proxy_route()[0]),
                "proxy_label": self._current_proxy_route()[2],
                "discovered_extensions": agg["discovered_extensions"],
                "status_rows": agg["status_rows"],
                "extension_rows": agg["extension_rows"],
                "steps": steps,
                "resume": resume_summary,
                "downloads": downloads,
                "history": history,
                "logs": logs_text,
                "has_download_report": bool(self.download_report_path and self.download_report_path.exists()),
            }

    def export_csv(self) -> bytes:
        """خروجی CSV (UTF-8 با BOM برای نمایش صحیح فارسی در Excel) بدون افشای توکن‌های حساس."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id", "order", "selected", "status", "status_code", "direct_download",
                "extension", "filename", "content_length", "mime_type", "domain",
                "duplicate_count", "redirect_count", "accept_ranges",
                "warning", "error", "url_redacted", "final_url_redacted", "updated_at",
            ]
        )
        if self.db is not None:
            with self.db_lock:
                rows = self.db.execute("SELECT * FROM links ORDER BY first_seen_order ASC").fetchall()
            for r in rows:
                writer.writerow(
                    [
                        r["id"], r["first_seen_order"], r["selected"], r["analysis_status"],
                        r["status_code"], r["direct_download"], r["extension"] or "",
                        r["filename"] or "", r["content_length"] if r["content_length"] is not None else "",
                        r["mime_type"] or "", r["domain"] or "", r["duplicate_count"],
                        r["redirect_count"], r["accept_ranges"], r["warning"] or "",
                        redact_text_secrets(r["error"] or ""),
                        redact_url(r["original_url"]),
                        redact_url(r["final_url"] or ""),
                        r["updated_at"] or "",
                    ]
                )
        return buf.getvalue().encode("utf-8-sig")

    def export_json(self) -> bytes:
        """خروجی JSON لینک‌های تحلیل‌شده با URL سانسورشده."""
        records = []
        if self.db is not None:
            with self.db_lock:
                rows = self.db.execute("SELECT * FROM links ORDER BY first_seen_order ASC").fetchall()
            for r in rows:
                records.append(
                    {
                        "id": r["id"],
                        "first_seen_order": r["first_seen_order"],
                        "selected": bool(r["selected"]),
                        "analysis_status": r["analysis_status"],
                        "status_code": r["status_code"],
                        "accessible": bool(r["accessible"]),
                        "direct_download": bool(r["direct_download"]),
                        "filename": r["filename"],
                        "extension": r["extension"],
                        "mime_type": r["mime_type"],
                        "content_length": r["content_length"],
                        "domain": r["domain"],
                        "duplicate_count": r["duplicate_count"],
                        "redirect_count": r["redirect_count"],
                        "accept_ranges": bool(r["accept_ranges"]),
                        "etag": r["etag"],
                        "last_modified": r["last_modified"],
                        "warning": r["warning"],
                        "error": redact_text_secrets(r["error"] or ""),
                        "original_url_redacted": redact_url(r["original_url"]),
                        "final_url_redacted": redact_url(r["final_url"] or ""),
                        "updated_at": r["updated_at"],
                    }
                )
        return json.dumps(records, ensure_ascii=False, indent=2).encode("utf-8")

    def export_txt(self, only_selected: bool = True) -> bytes:
        """خروجی TXT (هر خط یک لینک سانسورشده) مناسب دانلود با IDM / aria2 / wget روی اینترنت دیگر."""
        if self.db is None:
            return b""
        where = "WHERE selected = 1" if only_selected else ""
        with self.db_lock:
            rows = self.db.execute(
                f"SELECT original_url, final_url FROM links {where} ORDER BY first_seen_order ASC"
            ).fetchall()
        lines = []
        for r in rows:
            raw = str(r["final_url"] or r["original_url"] or "").strip()
            if raw:
                lines.append(redact_url(raw))
        return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
