"""
سیستم لاگ‌گیری و عیب‌یابی خودکار DGS روی Google Drive (یا فضای محلی).

تمام فایل‌ها با پسوندهای متنی استاندارد (.json و .txt) در پوشه:
    <storage_root>/DGS_Logs/
ذخیره می‌شوند تا هم توسط کاربر و هم مستقیم از طریق Google Drive قابل خواندن باشند:
  - latest_diagnostics.json : گزارش ساختاریافته آخرین وضعیت، تفکیک خطای دامنه‌ها و جزئیات فنی
  - latest_diagnostics.txt  : گزارش خلاصه و خوانا برای بررسی سریع
  - dgs_events.log.txt      : لاگ پیوسته رویدادها و خطاها با ساعت تهران و چرخش خودکار (۲MB)

اصول امنیتی:
  - هیچ کلید، API HASH، کد ورود، رمز 2FA، شماره تلفن، کوکی یا Query Token در فایل‌ها ذخیره نمی‌شود.
  - تمام متن‌ها و URLها پیش از ذخیره از redact_text_secrets / redact_url عبور داده می‌شوند.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path
from typing import Any

from dgs import __app_name__, __version__
from dgs.config import REPO_ROOT, StorageConfig
from dgs.utils import redact_text_secrets, redact_url, tehran_datetime_str, tehran_iso_str


LOG_DIR_NAME = "DGS_Logs"
MAX_EVENT_LOG_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_ISSUES_IN_MEMORY = 300
MAX_API_ERRORS_IN_MEMORY = 80


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except Exception:
        return "not-installed"


def _git_short_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return out.decode("ascii", errors="ignore").strip() or "unknown"
    except Exception:
        return "unknown"


class DiagnosticsLogger:
    """ثبت‌کننده thread-safe و سانسورشده گزارش‌های عیب‌یابی روی Drive/دیسک."""

    def __init__(self, config: StorageConfig) -> None:
        self.config = config
        self.logs_dir = config.storage_root / LOG_DIR_NAME
        self.events_log_path = self.logs_dir / "dgs_events.log.txt"
        self.latest_json_path = self.logs_dir / "latest_diagnostics.json"
        self.latest_txt_path = self.logs_dir / "latest_diagnostics.txt"

        self._lock = threading.Lock()
        self._issues: deque[dict[str, Any]] = deque(maxlen=MAX_ISSUES_IN_MEMORY)
        self._api_errors: deque[dict[str, Any]] = deque(maxlen=MAX_API_ERRORS_IN_MEMORY)
        self._domain_stats: dict[str, dict[str, Any]] = {}
        self._last_flush_iso: str | None = None
        self._last_reason: str = "init"
        self._started_at: str = tehran_iso_str()
        self._git_commit: str = _git_short_commit()
        self._env_info: dict[str, Any] = {
            "app_name": __app_name__,
            "app_version": __version__,
            "git_commit": self._git_commit,
            "in_colab": bool(config.in_colab),
            "drive_mounted": bool(config.drive_mounted),
            "storage_label": config.storage_label,
            "python": platform.python_version(),
            "platform": platform.platform(terse=True),
            "packages": {
                "fastapi": _pkg_version("fastapi"),
                "uvicorn": _pkg_version("uvicorn"),
                "httpx": _pkg_version("httpx"),
                "socksio": _pkg_version("socksio"),
                "gradio": _pkg_version("gradio"),
                "telethon": _pkg_version("telethon"),
            },
        }
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

    @property
    def drive_hint_path(self) -> str:
        if self.config.drive_mounted:
            parts = self.config.storage_root.parts
            if "MyDrive" in parts:
                idx = parts.index("MyDrive")
                rel = "/".join(parts[idx:])
                return f"{rel}/{LOG_DIR_NAME}/latest_diagnostics.json"
            return f"MyDrive/{self.config.storage_root.name}/{LOG_DIR_NAME}/latest_diagnostics.json"
        return str(self.latest_json_path)

    def _rotate_if_needed(self) -> None:
        try:
            if self.events_log_path.exists() and self.events_log_path.stat().st_size >= MAX_EVENT_LOG_BYTES:
                backup = self.logs_dir / "dgs_events.prev.log.txt"
                os.replace(self.events_log_path, backup)
        except Exception:
            pass

    def record_event(self, module: str, level: str, message: str) -> None:
        """ثبت یک خط رویداد سانسورشده در dgs_events.log.txt."""
        safe_msg = redact_text_secrets(message).replace("\r", " ").replace("\n", " | ")
        line = f"{tehran_datetime_str()} [{module.upper()}] [{level.upper()}] {safe_msg}\n"
        with self._lock:
            try:
                self.logs_dir.mkdir(parents=True, exist_ok=True)
                self._rotate_if_needed()
                with self.events_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except Exception:
                pass

    def record_issue(
        self,
        *,
        module: str,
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
        """ثبت خطای فنی ساختاریافته با تفکیک دامنه و زمان پاسخ."""
        dom = (domain or "").strip().lower() or "unknown"
        safe_msg = redact_text_secrets(message)
        safe_url = redact_url(url) if url else ""
        rec: dict[str, Any] = {
            "time": tehran_iso_str(),
            "module": module,
            "stage": stage,
            "domain": dom,
            "link_id": link_id,
            "exc_type": str(exc_type or "Unknown"),
            "status_code": status_code,
            "elapsed_ms": elapsed_ms,
            "fast_failed": bool(fast_failed),
            "message": safe_msg[:500],
            "url_safe": safe_url[:300],
        }
        with self._lock:
            self._issues.append(rec)
            ds = self._domain_stats.setdefault(
                dom,
                {
                    "domain": dom,
                    "ok_count": 0,
                    "error_count": 0,
                    "fast_failed_count": 0,
                    "elapsed_total_ms": 0,
                    "elapsed_samples": 0,
                    "error_types": {},
                    "last_error": "",
                    "last_seen": "",
                    "sample_url_safe": "",
                },
            )
            ds["error_count"] += 1
            if fast_failed:
                ds["fast_failed_count"] += 1
            if elapsed_ms is not None and elapsed_ms >= 0:
                ds["elapsed_total_ms"] += int(elapsed_ms)
                ds["elapsed_samples"] += 1
            et_key = f"{stage}:{exc_type}"
            ds["error_types"][et_key] = int(ds["error_types"].get(et_key, 0)) + 1
            ds["last_error"] = safe_msg[:260]
            ds["last_seen"] = rec["time"]
            if safe_url and not ds["sample_url_safe"]:
                ds["sample_url_safe"] = safe_url[:240]

    def record_domain_success(self, domain: str, elapsed_ms: int | None = None) -> None:
        dom = (domain or "").strip().lower()
        if not dom:
            return
        with self._lock:
            ds = self._domain_stats.setdefault(
                dom,
                {
                    "domain": dom,
                    "ok_count": 0,
                    "error_count": 0,
                    "fast_failed_count": 0,
                    "elapsed_total_ms": 0,
                    "elapsed_samples": 0,
                    "error_types": {},
                    "last_error": "",
                    "last_seen": "",
                    "sample_url_safe": "",
                },
            )
            ds["ok_count"] += 1
            if elapsed_ms is not None and elapsed_ms >= 0:
                ds["elapsed_total_ms"] += int(elapsed_ms)
                ds["elapsed_samples"] += 1
            ds["last_seen"] = tehran_iso_str()

    def record_api_error(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        exc_type: str,
        message: str,
        traceback_tail: str = "",
    ) -> None:
        rec = {
            "time": tehran_iso_str(),
            "method": method,
            "path": redact_text_secrets(path),
            "status_code": int(status_code),
            "exc_type": str(exc_type),
            "message": redact_text_secrets(message)[:500],
            "traceback_tail": redact_text_secrets(traceback_tail)[-1200:] if traceback_tail else "",
        }
        with self._lock:
            self._api_errors.append(rec)
        self.record_event("api", "ERROR", f"{method} {path} -> {status_code} ({exc_type}): {message}")

    def build_report(
        self,
        *,
        telegram: Any = None,
        links: Any = None,
        proxy: Any = None,
        reason: str = "manual",
    ) -> dict[str, Any]:
        """ساخت گزارش کامل JSON بدون هیچ‌گونه اطلاعات محرمانه یا شخصی."""
        now_iso = tehran_iso_str()
        with self._lock:
            domain_summary = []
            for ds in sorted(
                self._domain_stats.values(),
                key=lambda x: (-int(x["error_count"]), -int(x["ok_count"]), x["domain"]),
            ):
                samples = int(ds["elapsed_samples"])
                avg_ms = round(int(ds["elapsed_total_ms"]) / samples) if samples > 0 else None
                domain_summary.append(
                    {
                        "domain": ds["domain"],
                        "ok_count": ds["ok_count"],
                        "error_count": ds["error_count"],
                        "fast_failed_count": ds["fast_failed_count"],
                        "avg_elapsed_ms": avg_ms,
                        "error_types": dict(ds["error_types"]),
                        "last_error": ds["last_error"],
                        "last_seen": ds["last_seen"],
                        "sample_url_safe": ds["sample_url_safe"],
                    }
                )
            recent_issues = list(self._issues)[-120:]
            recent_api_errors = list(self._api_errors)[-40:]

        links_block: dict[str, Any] | None = None
        if links is not None:
            try:
                ls = links.snapshot()
                raw_logs = str(ls.get("logs") or "").splitlines()
                links_block = {
                    "folder_name": ls.get("folder_name"),
                    "status": ls.get("status"),
                    "busy": ls.get("busy"),
                    "active_mode": ls.get("active_mode"),
                    "progress": ls.get("progress"),
                    "extraction": {
                        k: ls["extraction"].get(k)
                        for k in ("raw_total", "unique_count", "duplicate_total", "invalid_count")
                    },
                    "summary": {
                        k: ls["summary"].get(k)
                        for k in (
                            "total_unique", "analyzed", "pending", "direct",
                            "webpage", "issues", "selected", "selected_unknown",
                            "selected_ext_counts", "pdf_count",
                        )
                    },
                    "run_stats": {
                        k: ls["run_stats"].get(k)
                        for k in ("total", "done", "downloaded", "already", "skipped", "errors", "bytes_downloaded")
                    },
                    "filter_config": ls.get("filter_config"),
                    "unreachable_domains": ls.get("unreachable_domains", []),
                    "proxy_active": bool(ls.get("proxy_active")),
                    "recent_history": (ls.get("history") or [])[:15],
                    "recent_logs": [redact_text_secrets(x) for x in raw_logs[-150:]],
                }
            except Exception as exc:
                links_block = {"snapshot_error": redact_text_secrets(str(exc))}

        telegram_block: dict[str, Any] | None = None
        if telegram is not None:
            try:
                ts = telegram.snapshot()
                raw_logs = str(ts.get("logs") or "").splitlines()
                # عمداً شماره تلفن/نام حساب/کلیدها در گزارش تشخیصی ثبت نمی‌شوند
                telegram_block = {
                    "folder_name": ts.get("folder_name"),
                    "authorized": bool(ts.get("authorized")),
                    "status": ts.get("status"),
                    "busy": bool(ts.get("busy")),
                    "progress": ts.get("progress"),
                    "recent_logs": [redact_text_secrets(x) for x in raw_logs[-80:]],
                }
            except Exception as exc:
                telegram_block = {"snapshot_error": redact_text_secrets(str(exc))}

        proxy_block: dict[str, Any] | None = None
        if proxy is not None:
            try:
                ps = proxy.snapshot()
                parsed_safe = ps.get("parsed_safe") or {}
                lt = ps.get("last_test") or {}
                # عمداً هیچ UUID، رمز، URI خام یا پارامتر حساس پروکسی ثبت نمی‌شود
                proxy_block = {
                    "configured": bool(ps.get("configured")),
                    "enabled": bool(ps.get("enabled")),
                    "running": bool(ps.get("running")),
                    "apply_to_links": bool(ps.get("apply_to_links")),
                    "active_for_links": bool(ps.get("active_for_links")),
                    "kind": ps.get("kind"),
                    "protocol": parsed_safe.get("protocol"),
                    "network": parsed_safe.get("network"),
                    "security": parsed_safe.get("security"),
                    "tls_strict": True,
                    "xray_available": bool(ps.get("xray_available")),
                    "xray_version": ps.get("xray_version"),
                    "last_error": redact_text_secrets(ps.get("last_error")) if ps.get("last_error") else None,
                    "last_test": (
                        {
                            "ok": bool(lt.get("ok")),
                            "tested_at": lt.get("tested_at"),
                            "status_code": lt.get("status_code"),
                            "elapsed_ms": lt.get("elapsed_ms"),
                            "url_safe": lt.get("url_safe"),
                        }
                        if lt
                        else None
                    ),
                }
            except Exception as exc:
                proxy_block = {"snapshot_error": redact_text_secrets(str(exc))}

        return {
            "schema": "dgs-diagnostics/v1",
            "generated_at": now_iso,
            "server_started_at": self._started_at,
            "reason": reason,
            "environment": dict(self._env_info),
            "domain_summary": domain_summary,
            "links_module": links_block,
            "telegram_module": telegram_block,
            "proxy_module": proxy_block,
            "recent_issues": recent_issues,
            "recent_api_errors": recent_api_errors,
            "files": {
                "logs_dir": str(self.logs_dir),
                "latest_json": str(self.latest_json_path),
                "latest_txt": str(self.latest_txt_path),
                "events_log": str(self.events_log_path),
            },
        }

    @staticmethod
    def format_text_report(report: dict[str, Any]) -> str:
        """تبدیل گزارش JSON به فایل متنی خوانا برای مرور سریع در Google Drive."""
        env = report.get("environment") or {}
        pkgs = env.get("packages") or {}
        lines = [
            "========================================================================",
            f"DGS Diagnostics Report — v{env.get('app_version')} (commit: {env.get('git_commit')})",
            f"Generated (Tehran): {report.get('generated_at')}   |   Reason: {report.get('reason')}",
            f"Server started:     {report.get('server_started_at')}",
            f"Environment:        in_colab={env.get('in_colab')}  drive_mounted={env.get('drive_mounted')}  "
            f"python={env.get('python')}  ({env.get('platform')})",
            f"Packages:           fastapi={pkgs.get('fastapi')}  httpx={pkgs.get('httpx')}  "
            f"gradio={pkgs.get('gradio')}  telethon={pkgs.get('telethon')}",
            "Security note:      Secrets, API hashes, phones, proxy UUIDs/passwords & URL tokens are redacted.",
            "========================================================================",
            "",
        ]

        lm = report.get("links_module")
        if isinstance(lm, dict):
            rs = lm.get("run_stats") or {}
            sm = lm.get("summary") or {}
            lines.extend(
                [
                    "[LINKS MODULE]",
                    f"  Folder:      {lm.get('folder_name')}",
                    f"  Status:      {lm.get('status')}",
                    f"  Progress:    {lm.get('progress')}% (busy={lm.get('busy')}, mode={lm.get('active_mode')})",
                    f"  Summary:     unique={sm.get('total_unique')} analyzed={sm.get('analyzed')} "
                    f"direct={sm.get('direct')} webpage={sm.get('webpage')} selected={sm.get('selected')} pdf={sm.get('pdf_count')}",
                    f"  SelectedExt: {json.dumps(sm.get('selected_ext_counts') or {}, ensure_ascii=False)}",
                    f"  RunStats:    done={rs.get('done')}/{rs.get('total')} downloaded={rs.get('downloaded')} "
                    f"already={rs.get('already')} skipped={rs.get('skipped')} errors={rs.get('errors')} bytes={rs.get('bytes_downloaded')}",
                    f"  Filter:      {json.dumps(lm.get('filter_config') or {}, ensure_ascii=False)}",
                ]
            )
            unr = lm.get("unreachable_domains") or []
            if unr:
                lines.append(f"  Unreachable: {', '.join(unr)}")
            lines.append("")

        ds_list = report.get("domain_summary") or []
        if ds_list:
            lines.append("[DOMAIN BREAKDOWN (current session)]")
            for ds in ds_list[:30]:
                avg_txt = f"{ds['avg_elapsed_ms']}ms" if ds.get("avg_elapsed_ms") is not None else "-"
                et = ", ".join(f"{k}={v}" for k, v in (ds.get("error_types") or {}).items())
                lines.append(
                    f"  - {ds['domain']}: ok={ds['ok_count']} err={ds['error_count']} "
                    f"fast_failed={ds['fast_failed_count']} avg={avg_txt}"
                    + (f" [{et}]" if et else "")
                )
                if ds.get("last_error"):
                    lines.append(f"      last_error: {ds['last_error']}")
            lines.append("")

        api_errs = report.get("recent_api_errors") or []
        if api_errs:
            lines.append(f"[API ERRORS ({len(api_errs)})]")
            for ae in api_errs[-15:]:
                lines.append(
                    f"  - {ae['time']} {ae['method']} {ae['path']} -> {ae['status_code']} "
                    f"({ae['exc_type']}): {ae['message']}"
                )
            lines.append("")

        issues = report.get("recent_issues") or []
        if issues:
            lines.append(f"[RECENT ISSUES (last {min(len(issues), 30)} of {len(issues)})]")
            for it in issues[-30:]:
                ff = " [FAST-FAIL]" if it.get("fast_failed") else ""
                ms = f" {it['elapsed_ms']}ms" if it.get("elapsed_ms") is not None else ""
                lid = f" #{it['link_id']}" if it.get("link_id") is not None else ""
                sc = f" HTTP={it['status_code']}" if it.get("status_code") is not None else ""
                lines.append(
                    f"  - {it['time']} [{it['stage']}{lid}] {it['domain']} "
                    f"({it['exc_type']}{sc}{ms}{ff}): {it['message']}"
                )
            lines.append("")

        pm = report.get("proxy_module")
        if isinstance(pm, dict):
            lt = pm.get("last_test") or {}
            lt_txt = (
                f"ok={lt.get('ok')} http={lt.get('status_code')} {lt.get('elapsed_ms')}ms"
                if lt
                else "none"
            )
            lines.extend(
                [
                    "[PROXY MODULE (OPTIONAL, REDACTED)]",
                    f"  Configured: {pm.get('configured')} | enabled={pm.get('enabled')} | running={pm.get('running')} | apply_to_links={pm.get('apply_to_links')}",
                    f"  Transport:  kind={pm.get('kind')} protocol={pm.get('protocol')} net={pm.get('network')} sec={pm.get('security')} tls_strict={pm.get('tls_strict')}",
                    f"  Xray-core:  available={pm.get('xray_available')} version={pm.get('xray_version')}",
                    f"  Last test:  {lt_txt}",
                    "",
                ]
            )

        tm = report.get("telegram_module")
        if isinstance(tm, dict):
            lines.extend(
                [
                    "[TELEGRAM MODULE]",
                    f"  Folder:     {tm.get('folder_name')}",
                    f"  Authorized: {tm.get('authorized')} | busy={tm.get('busy')} | progress={tm.get('progress')}%",
                    f"  Status:     {tm.get('status')}",
                    "",
                ]
            )

        if isinstance(lm, dict) and lm.get("recent_logs"):
            lines.append("[LINKS RECENT LOGS (tail 50)]")
            lines.extend(f"  {ln}" for ln in lm["recent_logs"][-50:])
            lines.append("")

        if isinstance(tm, dict) and tm.get("recent_logs"):
            lines.append("[TELEGRAM RECENT LOGS (tail 30)]")
            lines.extend(f"  {ln}" for ln in tm["recent_logs"][-30:])
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"

    def write_snapshot(
        self,
        *,
        telegram: Any = None,
        links: Any = None,
        proxy: Any = None,
        reason: str = "auto",
        folder_copy_dir: Path | None = None,
    ) -> dict[str, Any]:
        """ذخیره اتمیک latest_diagnostics.json و latest_diagnostics.txt در Google Drive / مسیر محلی."""
        report = self.build_report(telegram=telegram, links=links, proxy=proxy, reason=reason)
        json_text = json.dumps(report, ensure_ascii=False, indent=2)
        txt_text = self.format_text_report(report)

        with self._lock:
            self._last_flush_iso = report["generated_at"]
            self._last_reason = reason

        try:
            _atomic_write_text(self.latest_json_path, json_text)
            _atomic_write_text(self.latest_txt_path, txt_text)
        except Exception as exc:
            print(f"[DGS] diagnostics write error: {exc}", file=sys.stderr)

        if folder_copy_dir is not None:
            try:
                _atomic_write_text(folder_copy_dir / "diagnostics_report.json", json_text)
                _atomic_write_text(folder_copy_dir / "diagnostics_report.txt", txt_text)
            except Exception:
                pass

        return report

    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "logs_dir": str(self.logs_dir),
                "display_path": self.drive_hint_path,
                "latest_json_exists": self.latest_json_path.exists(),
                "latest_txt_exists": self.latest_txt_path.exists(),
                "events_log_exists": self.events_log_path.exists(),
                "last_flush_at": self._last_flush_iso,
                "last_reason": self._last_reason,
                "issues_recorded": len(self._issues),
                "api_errors_recorded": len(self._api_errors),
                "git_commit": self._git_commit,
            }
