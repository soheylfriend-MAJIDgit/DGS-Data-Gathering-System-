# -*- coding: utf-8 -*-
"""
DGS — سیستم یکپارچه جمع‌آوری داده (Data Gathering System)
سرور اصلی FastAPI + رابط همراه Gradio + تونل عمومی Google Colab.

اجرای محلی:
    python app.py --no-share --port 7860

اجرای عمومی با لینک Gradio (مخصوص Google Colab):
    python app.py --share --port 7860
"""

from __future__ import annotations

import argparse
from contextlib import asynccontextmanager
import json
import socket
import threading
import time
import traceback
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from dgs import __app_name__, __version__
from dgs.collectors.links import LinkCollector
from dgs.collectors.telegram import TelegramArchiver
from dgs.config import StorageConfig, init_storage_config, is_colab_environment
from dgs.diagnostics import DiagnosticsLogger
from dgs.gradio_bridge import (
    get_colab_proxy_url,
    mount_gradio_if_available,
    open_gradio_share_tunnel,
)
from dgs.proxy import ProxyManager
from dgs.security import SSRFBlockedError
from dgs.storage import list_dgs_archives
from dgs.utils import COMMON_EXTENSION_CHOICES, redact_text_secrets


STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB برای فایل‌های متنی ورودی


# -----------------------------------------------------------------------------
# مدل‌های ورودی API
# -----------------------------------------------------------------------------


class FolderRequest(BaseModel):
    folder_name: str = Field(..., min_length=1, max_length=120)


class TelegramSendCodeRequest(BaseModel):
    api_id: str | int
    api_hash: str
    phone: str
    folder_name: str = "Telegram_Archive"


class TelegramVerifyCodeRequest(BaseModel):
    code: str


class TelegramVerifyPasswordRequest(BaseModel):
    password: str


class TelegramAnalyzeRequest(BaseModel):
    channel: str
    scan_limit: str = "1000"


class TelegramStartRequest(BaseModel):
    selected_extensions: list[str] = Field(default_factory=lambda: ["pdf"])
    custom_extensions: str = ""
    unlimited: bool = False
    min_mb: float | str = 0
    max_mb: float | str = 20


class LinksExtractRequest(BaseModel):
    text: str
    folder_name: str = "Link_Archive"
    append: bool = False


class LinksClearRequest(BaseModel):
    confirmed: bool = False
    delete_files: bool = False


class LinksAnalyzeRequest(BaseModel):
    reanalyze_all: bool = False
    concurrency: int | str = 4
    timeout: float | str = 15
    max_redirects: int | str = 8


class LinksFilterRequest(BaseModel):
    selected_extensions: list[str] = Field(default_factory=lambda: ["pdf"])
    custom_extensions: str = ""
    min_mb: float | str = 0
    max_mb: float | str = 50
    unlimited: bool = False
    include_unknown_size: bool = True
    direct_only: bool = True


class LinksSelectionRequest(BaseModel):
    ids: list[int] | None = None
    selected: bool = True
    mode: str = "ids"  # ids | all | none | direct
    search: str = ""
    status_filter: str = "all"
    extension_filter: str = "all"


class LinksDownloadRequest(BaseModel):
    concurrency: int | str = 3
    timeout: float | str = 30
    max_redirects: int | str = 8
    min_mb: float | str = 0
    max_mb: float | str = 50
    unlimited: bool = False
    direct_only: bool = True
    only_incomplete: bool = False
    selected_extensions: list[str] | None = None
    custom_extensions: str = ""
    enforce_extension_filter: bool = False


class ProxyConfigRequest(BaseModel):
    uri: str = Field(..., min_length=1, max_length=4096)
    apply_to_links: bool = True
    enable: bool = False
    auto_install_xray: bool = True


class ProxyToggleRequest(BaseModel):
    enabled: bool
    apply_to_links: bool | None = None
    auto_install_xray: bool = True


class ProxyClearRequest(BaseModel):
    confirmed: bool = False


class ProxyTestRequest(BaseModel):
    url: str = Field(
        default="https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf",
        max_length=2048,
    )
    timeout: float | str = 15


# -----------------------------------------------------------------------------
# سازنده اپلیکیشن
# -----------------------------------------------------------------------------


def create_app(
    storage_config: StorageConfig | None = None,
    auto_mount_drive: bool = True,
    mount_gradio: bool = True,
    ssrf_validator: Any = None,
) -> FastAPI:
    cfg = storage_config or init_storage_config(auto_mount_drive=auto_mount_drive)
    diagnostics = DiagnosticsLogger(cfg)
    proxy_manager = ProxyManager(cfg, diagnostics=diagnostics, ssrf_validator=ssrf_validator)
    telegram = TelegramArchiver(cfg, diagnostics=diagnostics)
    links = LinkCollector(
        cfg,
        ssrf_validator=ssrf_validator,
        diagnostics=diagnostics,
        proxy_manager=proxy_manager,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            yield
        finally:
            try:
                proxy_manager.shutdown()
            except Exception:
                pass

    api = FastAPI(
        title=__app_name__,
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=_lifespan,
    )

    api.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ذخیره نمونه‌ها روی state برای دسترسی در تست‌ها
    api.state.config = cfg
    api.state.diagnostics = diagnostics
    api.state.proxy = proxy_manager
    api.state.telegram = telegram
    api.state.links = links

    diagnostics.write_snapshot(telegram=telegram, links=links, proxy=proxy_manager, reason="startup")

    @api.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        tb_tail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)[-6:])
        diagnostics.record_api_error(
            method=request.method,
            path=request.url.path,
            status_code=500,
            exc_type=type(exc).__name__,
            message=str(exc),
            traceback_tail=tb_tail,
        )
        diagnostics.write_snapshot(telegram=telegram, links=links, proxy=proxy_manager, reason="api_500")
        return JSONResponse(
            status_code=500,
            content={"detail": redact_text_secrets(f"خطای داخلی سرور ثبت شد: {exc}")},
        )

    def _safe_error(exc: Exception, status_code: int = 400) -> HTTPException:
        return HTTPException(status_code=status_code, detail=redact_text_secrets(str(exc)))

    def _overview_payload() -> dict[str, Any]:
        return {
            "app_name": __app_name__,
            "version": __version__,
            "in_colab": cfg.in_colab,
            "drive_mounted": cfg.drive_mounted,
            "storage_label": cfg.storage_label,
            "storage_root": str(cfg.storage_root),
            "extension_choices": [{"label": lbl, "value": val} for lbl, val in COMMON_EXTENSION_CHOICES],
            "archives": list_dgs_archives(cfg.storage_root),
            "diagnostics": diagnostics.status_summary(),
            "proxy": proxy_manager.snapshot(),
            "telegram": telegram.snapshot(),
            "links": links.snapshot(),
        }

    # ---------- عمومی ----------

    @api.get("/")
    def serve_index() -> FileResponse:
        return FileResponse(
            STATIC_DIR / "index.html",
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    @api.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "version": __version__,
            "in_colab": cfg.in_colab,
            "drive_mounted": cfg.drive_mounted,
            "storage_label": cfg.storage_label,
            "gradio_mounted": bool(getattr(api.state, "gradio_mounted", False)),
        }

    @api.get("/api/overview")
    def overview() -> dict[str, Any]:
        return _overview_payload()

    @api.get("/api/archives")
    def archives() -> dict[str, Any]:
        return {
            "storage_root": str(cfg.storage_root),
            "storage_label": cfg.storage_label,
            "archives": list_dgs_archives(cfg.storage_root),
        }

    # ---------- تلگرام ----------

    @api.get("/api/telegram/state")
    def tg_state() -> dict[str, Any]:
        return telegram.snapshot()

    @api.post("/api/telegram/folder")
    def tg_folder(req: FolderRequest) -> dict[str, Any]:
        try:
            res = telegram.inspect_folder(req.folder_name)
            return {**res, "state": telegram.snapshot()}
        except Exception as exc:
            raise _safe_error(exc) from exc

    @api.post("/api/telegram/send-code")
    def tg_send_code(req: TelegramSendCodeRequest) -> dict[str, Any]:
        try:
            res = telegram.send_code(req.api_id, req.api_hash, req.phone, req.folder_name)
            return {**res, "state": telegram.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/verify-code")
    def tg_verify_code(req: TelegramVerifyCodeRequest) -> dict[str, Any]:
        try:
            res = telegram.verify_code(req.code)
            return {**res, "state": telegram.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/verify-password")
    def tg_verify_password(req: TelegramVerifyPasswordRequest) -> dict[str, Any]:
        try:
            msg = telegram.verify_password(req.password)
            return {"message": msg, "state": telegram.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/analyze")
    def tg_analyze(req: TelegramAnalyzeRequest) -> dict[str, Any]:
        try:
            msg = telegram.start_analysis(req.channel, req.scan_limit)
            return {"message": msg, "state": telegram.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/start")
    def tg_start(req: TelegramStartRequest) -> dict[str, Any]:
        try:
            msg = telegram.start_archive(
                req.selected_extensions,
                req.custom_extensions,
                req.unlimited,
                req.min_mb,
                req.max_mb,
            )
            return {"message": msg, "state": telegram.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/stop")
    def tg_stop() -> dict[str, Any]:
        msg = telegram.request_stop()
        return {"message": msg, "state": telegram.snapshot()}

    @api.post("/api/telegram/resume")
    def tg_resume() -> dict[str, Any]:
        try:
            msg = telegram.resume_saved_job()
            return {"message": msg, "state": telegram.snapshot()}
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/telegram/disconnect")
    def tg_disconnect() -> dict[str, Any]:
        try:
            msg = telegram.disconnect()
            return {"message": msg, "state": telegram.snapshot()}
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.get("/api/telegram/export/jsonl")
    def tg_export_jsonl() -> FileResponse:
        if not telegram.jsonl_path or not telegram.jsonl_path.exists():
            raise HTTPException(status_code=404, detail="فایل messages.jsonl هنوز ساخته نشده است.")
        return FileResponse(
            telegram.jsonl_path,
            filename=f"{telegram.folder_name}_messages.jsonl",
            media_type="application/x-ndjson; charset=utf-8",
        )

    @api.get("/api/telegram/export/downloads")
    def tg_export_downloads() -> FileResponse:
        if not telegram.download_report_path or not telegram.download_report_path.exists():
            raise HTTPException(status_code=404, detail="گزارش دانلود تلگرام هنوز وجود ندارد.")
        return FileResponse(
            telegram.download_report_path,
            filename=f"{telegram.folder_name}_download_report.jsonl",
            media_type="application/x-ndjson; charset=utf-8",
        )

    # ---------- استخراج و دانلود لینک ----------

    @api.get("/api/links/state")
    def lk_state() -> dict[str, Any]:
        return links.snapshot()

    @api.get("/api/links/list")
    def lk_list(
        search: str = Query(default=""),
        status: str = Query(default="all"),
        extension: str = Query(default="all"),
        only_selected: bool = Query(default=False),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=100, ge=10, le=500),
    ) -> dict[str, Any]:
        return links.query_links(
            search=search,
            status_filter=status,
            extension_filter=extension,
            only_selected=only_selected,
            page=page,
            page_size=page_size,
        )

    @api.post("/api/links/folder")
    def lk_folder(req: FolderRequest) -> dict[str, Any]:
        try:
            restored = links.prepare_storage(req.folder_name, create_if_missing=False)
            msg = f"پوشه «{links.folder_name}» انتخاب شد."
            if restored:
                msg += " پایگاه داده قبلی بازیابی شد."
            elif links.resume_state:
                msg += " یک کار نیمه‌تمام آماده ادامه است."
            return {"message": msg, "restored": restored, "state": links.snapshot()}
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/extract")
    def lk_extract(req: LinksExtractRequest) -> dict[str, Any]:
        try:
            res = links.extract_text(req.text, folder_name=req.folder_name, append=req.append)
            return {**res, "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/extract-file")
    async def lk_extract_file(
        file: UploadFile = File(...),
        folder_name: str = Form("Link_Archive"),
        append: bool = Form(False),
    ) -> dict[str, Any]:
        try:
            raw = await file.read(MAX_UPLOAD_BYTES + 1)
            if len(raw) > MAX_UPLOAD_BYTES:
                raise ValueError("حجم فایل متنی نباید بیشتر از ۱۵ مگابایت باشد.")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("utf-8", errors="replace")
            res = links.extract_text(text, folder_name=folder_name, append=append)
            return {**res, "filename": file.filename or "", "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/clear")
    def lk_clear(req: LinksClearRequest) -> dict[str, Any]:
        try:
            msg = links.clear_results(confirmed=req.confirmed, delete_files=req.delete_files)
            return {"message": msg, "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/analyze")
    def lk_analyze(req: LinksAnalyzeRequest) -> dict[str, Any]:
        try:
            msg = links.start_analysis(
                reanalyze_all=req.reanalyze_all,
                concurrency=req.concurrency,
                timeout=req.timeout,
                max_redirects=req.max_redirects,
            )
            return {"message": msg, "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/filter")
    def lk_filter(req: LinksFilterRequest) -> dict[str, Any]:
        try:
            res = links.apply_filter_selection(
                selected_extensions=req.selected_extensions,
                custom_extensions=req.custom_extensions,
                min_mb=req.min_mb,
                max_mb=req.max_mb,
                unlimited=req.unlimited,
                include_unknown_size=req.include_unknown_size,
                direct_only=req.direct_only,
            )
            return {**res, "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.patch("/api/links/selection")
    def lk_selection(req: LinksSelectionRequest) -> dict[str, Any]:
        try:
            res = links.update_selection(
                ids=req.ids,
                selected=req.selected,
                mode=req.mode,
                search=req.search,
                status_filter=req.status_filter,
                extension_filter=req.extension_filter,
            )
            return {
                **res,
                "selection_revision": links.selection_revision,
                "summary": links.snapshot()["summary"],
            }
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/download")
    def lk_download(req: LinksDownloadRequest) -> dict[str, Any]:
        try:
            msg = links.start_download(
                concurrency=req.concurrency,
                timeout=req.timeout,
                max_redirects=req.max_redirects,
                min_mb=req.min_mb,
                max_mb=req.max_mb,
                unlimited=req.unlimited,
                direct_only=req.direct_only,
                only_incomplete=req.only_incomplete,
                selected_extensions=req.selected_extensions,
                custom_extensions=req.custom_extensions,
                enforce_extension_filter=req.enforce_extension_filter,
            )
            return {"message": msg, "state": links.snapshot()}
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/links/stop")
    def lk_stop() -> dict[str, Any]:
        msg = links.request_stop()
        return {"message": msg, "state": links.snapshot()}

    @api.post("/api/links/resume")
    def lk_resume() -> dict[str, Any]:
        try:
            msg = links.resume_saved_job()
            return {"message": msg, "state": links.snapshot()}
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.get("/api/links/export/csv")
    def lk_export_csv() -> Response:
        data = links.export_csv()
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{links.folder_name}_links.csv"'
            },
        )

    @api.get("/api/links/export/json")
    def lk_export_json() -> Response:
        data = links.export_json()
        return Response(
            content=data,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{links.folder_name}_links.json"'
            },
        )

    @api.get("/api/links/export/txt")
    def lk_export_txt(only_selected: bool = Query(default=True)) -> Response:
        data = links.export_txt(only_selected=only_selected)
        suffix = "selected_links" if only_selected else "all_links"
        return Response(
            content=data,
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{links.folder_name}_{suffix}.txt"'
            },
        )

    # ---------- پروکسی اختیاری خروجی ----------

    @api.get("/api/proxy/state")
    def proxy_state() -> dict[str, Any]:
        return proxy_manager.snapshot()

    @api.post("/api/proxy/config")
    def proxy_config(req: ProxyConfigRequest) -> dict[str, Any]:
        try:
            res = proxy_manager.configure(
                raw_uri=req.uri,
                apply_to_links=req.apply_to_links,
                enable=req.enable,
                auto_install_xray=req.auto_install_xray,
            )
            return res
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/proxy/toggle")
    def proxy_toggle(req: ProxyToggleRequest) -> dict[str, Any]:
        try:
            return proxy_manager.set_enabled(
                enabled=req.enabled,
                apply_to_links=req.apply_to_links,
                auto_install_xray=req.auto_install_xray,
            )
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/proxy/clear")
    def proxy_clear(req: ProxyClearRequest) -> dict[str, Any]:
        if not req.confirmed:
            raise HTTPException(
                status_code=400,
                detail="برای پاک‌کردن کانفیگ پروکسی ابتدا دکمه تایید درون‌صفحه‌ای را بزنید.",
            )
        return proxy_manager.clear_config()

    @api.post("/api/proxy/install-xray")
    def proxy_install_xray() -> dict[str, Any]:
        try:
            path = proxy_manager.ensure_xray_binary()
            ver = proxy_manager.get_xray_version(path)
            return {
                "message": f"هسته رسمی Xray-core آماده است{f' ({ver})' if ver else ''}.",
                "state": proxy_manager.snapshot(),
            }
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    @api.post("/api/proxy/test")
    def proxy_test(req: ProxyTestRequest) -> dict[str, Any]:
        try:
            try:
                tout = float(req.timeout)
            except (TypeError, ValueError):
                tout = 15.0
            res = proxy_manager.test_connection(test_url=req.url, timeout=tout)
            return {**res, "state": proxy_manager.snapshot()}
        except SSRFBlockedError as exc:
            raise _safe_error(exc, 403) from exc
        except ValueError as exc:
            raise _safe_error(exc, 422) from exc
        except Exception as exc:
            raise _safe_error(exc, 400) from exc

    # ---------- عیب‌یابی ----------

    @api.get("/api/diagnostics/status")
    def diag_status() -> dict[str, Any]:
        return diagnostics.status_summary()

    @api.post("/api/diagnostics/flush")
    def diag_flush() -> dict[str, Any]:
        folder_copy = links.base if (links.base and links.base.exists()) else None
        report = diagnostics.write_snapshot(
            telegram=telegram,
            links=links,
            proxy=proxy_manager,
            reason="manual_button",
            folder_copy_dir=folder_copy,
        )
        return {
            "message": f"گزارش عیب‌یابی با موفقیت در «{diagnostics.drive_hint_path}» (بدون اطلاعات محرمانه) ذخیره شد.",
            "status": diagnostics.status_summary(),
            "generated_at": report["generated_at"],
            "domain_count": len(report.get("domain_summary") or []),
            "issues_count": len(report.get("recent_issues") or []),
        }

    @api.get("/api/diagnostics/download")
    def diag_download(fmt: str = Query(default="txt")) -> Response:
        report = diagnostics.write_snapshot(
            telegram=telegram,
            links=links,
            proxy=proxy_manager,
            reason="manual_download",
        )
        if fmt.lower() == "json":
            payload = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
            return Response(
                content=payload,
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="dgs_diagnostics.json"'},
            )
        txt = diagnostics.format_text_report(report).encode("utf-8")
        return Response(
            content=txt,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="dgs_diagnostics.txt"'},
        )

    @api.get("/api/links/export/downloads")
    def lk_export_downloads() -> FileResponse:
        if not links.download_report_path or not links.download_report_path.exists():
            raise HTTPException(status_code=404, detail="گزارش دانلود لینک‌ها هنوز وجود ندارد.")
        return FileResponse(
            links.download_report_path,
            filename=f"{links.folder_name}_download_report.jsonl",
            media_type="application/x-ndjson; charset=utf-8",
        )

    # فایل‌های استاتیک رابط کاربری
    api.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # اتصال صفحه همراه Gradio در /gradio
    api.state.gradio_mounted = False
    if mount_gradio:
        api.state.gradio_mounted = mount_gradio_if_available(api, _overview_payload, path="/gradio")

    return api


# -----------------------------------------------------------------------------
# ابزارهای راه‌اندازی سرور و تونل Gradio
# -----------------------------------------------------------------------------


def _find_free_port(preferred: int, host: str = "0.0.0.0", span: int = 30) -> int:
    for port in range(preferred, preferred + span):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"هیچ پورت آزادی در بازه {preferred}..{preferred + span - 1} پیدا نشد.")


def _wait_for_server(port: int, timeout: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=1.5)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def _display_colab_banner(public_url: str | None, colab_proxy_url: str | None, local_url: str, storage_root: str) -> None:
    """نمایش کارت زیبا و قابل کلیک داخل خروجی سلول Google Colab."""
    try:
        from IPython.display import HTML, display  # type: ignore
    except Exception:
        return

    primary = public_url or colab_proxy_url or local_url
    backup_html = ""
    if public_url and colab_proxy_url:
        backup_html = (
            f'<div style="margin-top:8px;font-size:12px;color:#a39e8d;">'
            f'لینک پشتیبان Colab Proxy: '
            f'<a href="{colab_proxy_url}" target="_blank" rel="noopener" style="color:#6fa8e8;">{colab_proxy_url}</a>'
            f"</div>"
        )
    html_card = f"""
    <div dir="rtl" style="font-family:Tahoma,sans-serif;background:#1e1d17;color:#eceade;border:1px solid #34322a;border-right:4px solid #3ab5a5;border-radius:14px;padding:18px 20px;margin:12px 0;max-width:740px;">
      <div style="font-size:17px;font-weight:700;margin-bottom:6px;">DGS — سیستم جمع‌آوری داده آماده است</div>
      <div style="font-size:13px;color:#a39e8d;margin-bottom:14px;">
        محل ذخیره دائمی: <code style="direction:ltr;display:inline-block;background:#26241d;padding:2px 6px;border-radius:6px;color:#eceade;">{storage_root}</code>
      </div>
      <a href="{primary}" target="_blank" rel="noopener"
         style="display:inline-block;background:#3ab5a5;color:#ffffff;text-decoration:none;font-weight:700;padding:10px 22px;border-radius:10px;font-size:14px;">
        بازکردن سایت DGS ↗
      </a>
      <div style="margin-top:10px;font-size:12.5px;direction:ltr;text-align:left;color:#5ecdbc;word-break:break-all;">
        {primary}
      </div>
      {backup_html}
      <div style="margin-top:10px;font-size:11.5px;color:#a39e8d;">
        نکته امنیتی: لینک عمومی Gradio صفحه ورود ندارد؛ آن را فقط با افراد مورد اعتماد به اشتراک بگذارید. تا پایان کار این سلول را متوقف نکنید.
      </div>
    </div>
    """
    display(HTML(html_card))


def launch_server(
    host: str = "0.0.0.0",
    port: int = 7860,
    share: bool = False,
    auto_port: bool = True,
    auto_mount_drive: bool = True,
    mount_gradio: bool = True,
) -> None:
    actual_port = _find_free_port(port, host) if auto_port else port
    fastapi_app = create_app(
        auto_mount_drive=auto_mount_drive,
        mount_gradio=mount_gradio,
    )
    cfg: StorageConfig = fastapi_app.state.config

    if not share:
        print(f"\n[DGS] Running on http://{host}:{actual_port}  (storage: {cfg.storage_root})\n", flush=True)
        uvicorn.run(fastapi_app, host=host, port=actual_port, log_level="info")
        return

    uv_config = uvicorn.Config(fastapi_app, host=host, port=actual_port, log_level="warning")
    server = uvicorn.Server(uv_config)
    server_thread = threading.Thread(target=server.run, daemon=True, name="dgs-uvicorn")
    server_thread.start()

    if not _wait_for_server(actual_port, timeout=30.0):
        raise RuntimeError(f"سرور داخلی DGS روی پورت {actual_port} آماده نشد.")

    local_url = f"http://127.0.0.1:{actual_port}"
    public_url: str | None = None
    colab_proxy_url: str | None = get_colab_proxy_url(actual_port) if cfg.in_colab else None

    print("\n" + "=" * 72, flush=True)
    print(f"  {__app_name__} v{__version__}", flush=True)
    print(f"  محل ذخیره: {cfg.storage_root} ({cfg.storage_label})", flush=True)
    print("  در حال ایجاد لینک عمومی Gradio ...", flush=True)

    try:
        public_url = open_gradio_share_tunnel(local_port=actual_port, local_host="127.0.0.1")
        print(f"\n  * لینک عمومی سایت (Gradio Share):\n    {public_url}", flush=True)
        if fastapi_app.state.gradio_mounted:
            print(f"  * مسیر همراه Gradio:\n    {public_url}/gradio", flush=True)
    except Exception as exc:
        print(f"\n  ! خطا در ساخت تونل gradio.live: {exc}", flush=True)
        if colab_proxy_url:
            print(f"  * می‌توانید از لینک پروکسی داخلی Colab استفاده کنید:\n    {colab_proxy_url}", flush=True)
        else:
            print(f"  * آدرس محلی:\n    {local_url}", flush=True)

    print("\n  نکته: این لینک عمومی پس از Restart تغییر می‌کند؛ تا پایان کار سلول را باز نگه دارید.", flush=True)
    print("=" * 72 + "\n", flush=True)

    if cfg.in_colab:
        _display_colab_banner(public_url, colab_proxy_url, local_url, str(cfg.storage_root))

    try:
        while server_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[DGS] توقف ایمن سرور در حال انجام است ...", flush=True)
        try:
            fastapi_app.state.proxy.shutdown()
            fastapi_app.state.telegram.sync_to_drive()
            fastapi_app.state.links.sync_to_drive()
            fastapi_app.state.diagnostics.write_snapshot(
                telegram=fastapi_app.state.telegram,
                links=fastapi_app.state.links,
                proxy=fastapi_app.state.proxy,
                reason="shutdown",
            )
        except Exception:
            pass
        server.should_exit = True
        server_thread.join(timeout=5)
        print("[DGS] سرور با موفقیت متوقف شد.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="راه‌انداز سرور DGS — سیستم جمع‌آوری داده")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=7860)
    parser.add_argument("--share", action="store_true", help="ساخت لینک عمومی gradio.live")
    parser.add_argument("--no-share", action="store_true", help="اجرای بدون تونل عمومی")
    parser.add_argument("--no-auto-port", action="store_true", help="عدم تغییر خودکار پورت در صورت اشغال")
    parser.add_argument("--no-mount-drive", action="store_true", help="عدم اتصال خودکار Google Drive")
    parser.add_argument("--no-gradio-mount", action="store_true", help="عدم mount کردن مسیر /gradio")
    args = parser.parse_args()

    use_share = True if args.share else (False if args.no_share else is_colab_environment())
    launch_server(
        host=args.host,
        port=args.port,
        share=use_share,
        auto_port=not args.no_auto_port,
        auto_mount_drive=not args.no_mount_drive,
        mount_gradio=not args.no_gradio_mount,
    )


if __name__ == "__main__":
    main()
