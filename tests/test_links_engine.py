"""تست‌های یکپارچه موتور LinkCollector با سرور HTTP واقعی محلی."""

from __future__ import annotations

import http.server
import shutil
import socketserver
import sqlite3
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

import pytest

from dgs.collectors.links import LinkCollector
from dgs.config import StorageConfig
from dgs.security import SSRFBlockedError, validate_public_url


PDF_BYTES = b"%PDF-1.7\n" + (b"0123456789ABCDEF" * 2048)  # ~32 KB
BIG_BYTES = b"RAWDATA_CHUNKED_" + (b"B" * (300 * 1024))   # ~300 KB (بدون پسوند/هدر PDF)
HTML_BYTES = b"<!DOCTYPE html><html><head><title>Login</title></head><body><a href='/hidden.pdf'>x</a></body></html>"


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _make_handler(stats: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # noqa: A002
            pass

        def _send_bytes(self, body: bytes, content_type: str, extra_headers: dict | None = None, head_only: bool = False):
            hdrs = extra_headers or {}
            rng = self.headers.get("Range")
            if rng and rng.startswith("bytes=") and hdrs.get("Accept-Ranges", "bytes") == "bytes":
                spec = rng[6:].split(",")[0].strip()
                start_s, end_s = spec.split("-", 1)
                start = int(start_s) if start_s else 0
                end = int(end_s) if end_s else len(body) - 1
                end = min(end, len(body) - 1)
                if start >= len(body):
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                slice_data = body[start : end + 1]
                stats["ranges"].append((self.path, rng))
                self.send_response(206)
                self.send_header("Content-Type", content_type)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(body)}")
                self.send_header("Content-Length", str(len(slice_data)))
                for k, v in hdrs.items():
                    if k.lower() != "accept-ranges":
                        self.send_header(k, v)
                self.end_headers()
                if not head_only:
                    self.wfile.write(slice_data)
                return

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def do_HEAD(self):  # noqa: N802
            path = urlsplit(self.path).path
            stats["heads"][path] = stats["heads"].get(path, 0) + 1
            if path == "/no-head-pdf":
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._handle(head_only=True)

        def do_GET(self):  # noqa: N802
            path = urlsplit(self.path).path
            stats["gets"][path] = stats["gets"].get(path, 0) + 1
            self._handle(head_only=False)

        def _handle(self, head_only: bool):
            path = urlsplit(self.path).path
            if path == "/download":
                # بدون پسوند ولی با MIME application/pdf + Content-Disposition فارسی UTF-8
                encoded_fa = quote("گزارش-تست.pdf")
                self._send_bytes(
                    PDF_BYTES,
                    "application/pdf",
                    {
                        "Accept-Ranges": "bytes",
                        "ETag": '"pdf-v1"',
                        "Content-Disposition": f"attachment; filename=\"fallback.pdf\"; filename*=UTF-8''{encoded_fa}",
                    },
                    head_only=head_only,
                )
            elif path == "/no-head-pdf":
                self._send_bytes(PDF_BYTES, "application/pdf", {"Accept-Ranges": "bytes"}, head_only=head_only)
            elif path == "/short":
                self.send_response(302)
                self.send_header("Location", "/target.pdf")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/target.pdf":
                self._send_bytes(PDF_BYTES, "application/pdf", {"Accept-Ranges": "bytes"}, head_only=head_only)
            elif path == "/redir-private":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/fake.pdf":
                self._send_bytes(HTML_BYTES, "text/html; charset=utf-8", {}, head_only=head_only)
            elif path == "/a/same.pdf" or path == "/b/same.pdf":
                self._send_bytes(PDF_BYTES, "application/pdf", {"Accept-Ranges": "bytes"}, head_only=head_only)
            elif path == "/chunked.bin":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                if not head_only:
                    for i in range(0, len(BIG_BYTES), 16384):
                        part = BIG_BYTES[i : i + 16384]
                        self.wfile.write(f"{len(part):X}\r\n".encode("ascii") + part + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
            elif path == "/auth":
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/limit":
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/missing.pdf":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/html5shiv.js" or path == "/noext-js":
                self._send_bytes(b"console.log('hi');", "application/javascript", {}, head_only=head_only)
            elif path == "/style.css":
                self._send_bytes(b"body{color:red}", "text/css", {}, head_only=head_only)
            elif path == "/photo.jpg":
                self._send_bytes(b"\xff\xd8\xff\xe0" + b"J" * 64, "image/jpeg", {}, head_only=head_only)
            elif path == "/noext-raw-img":
                # بدون پسوند و با MIME عمومی، اما magic byte تصویر PNG
                self._send_bytes(b"\x89PNG\r\n\x1a\n" + b"P" * 64, "application/octet-stream", {}, head_only=head_only)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    return Handler


@pytest.fixture()
def test_server():
    stats = {"heads": {}, "gets": {}, "ranges": []}
    server = _ThreadedHTTPServer(("127.0.0.1", 0), _make_handler(stats))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", port, stats
    server.shutdown()
    server.server_close()


def _make_config(tmp_path: Path) -> StorageConfig:
    drive = tmp_path / "drive"
    work = tmp_path / "work"
    priv = drive / ".telegram_cloud_archiver"
    drive.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    priv.mkdir(parents=True, exist_ok=True)
    return StorageConfig(
        in_colab=False,
        drive_mounted=False,
        storage_root=drive,
        local_work_root=work,
        private_root=priv,
        session_local_base=work / "tg_session",
        session_drive_file=priv / "telegram_session.session",
    )


def _allow_only_test_port(test_port: int):
    """اجازه فقط به پورت سرور تست محلی؛ همه IPهای خصوصی دیگر (مثل 169.254.169.254) مسدود می‌مانند!"""
    def validator(url: str) -> list[str]:
        parts = urlsplit(url)
        if parts.hostname == "127.0.0.1" and parts.port == test_port and parts.scheme == "http":
            return ["127.0.0.1"]
        return validate_public_url(url)

    return validator


def _wait_idle(collector: LinkCollector, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while collector.is_busy():
        assert time.monotonic() < deadline, "Worker timed out"
        time.sleep(0.05)


def test_full_link_analysis_special_cases_and_ssrf_redirect(tmp_path: Path, test_server):
    base_url, port, stats = test_server
    cfg = _make_config(tmp_path)
    collector = LinkCollector(cfg, ssrf_validator=_allow_only_test_port(port))

    messy = f"""
    [فایل فارسی بدون پسوند]({base_url}/download?id=99&token=TOP_SECRET_ABC123)،
    تکراری: {base_url}/download?id=99&token=TOP_SECRET_ABC123
    سرور بدون HEAD: {base_url}/no-head-pdf
    لینک کوتاه: {base_url}/short
    ریدایرکت خطرناک: {base_url}/redir-private
    پسوند گمراه‌کننده: {base_url}/fake.pdf
    بدون Content-Length: {base_url}/chunked.bin
    لینک امضاشده منقضی: {base_url}/auth?X-Amz-Signature=deadbeef99&X-Amz-Expires=60
    ناموجود: {base_url}/missing.pdf
    """
    ex = collector.extract_text(messy, folder_name="TestRun")
    assert ex["unique_count"] == 8
    assert ex["duplicate_total"] == 1

    collector.start_analysis(concurrency=4, timeout=10, max_redirects=5)
    _wait_idle(collector)

    snap = collector.snapshot()
    # PDF باید همیشه در ردیف نخست جدول پسوندها باشد!
    ext_rows = snap["extension_rows"]
    assert ext_rows[0]["raw_extension"] == ".pdf"
    assert ext_rows[0]["is_pdf"] is True
    assert ext_rows[0]["count_num"] == 3  # /download + /no-head-pdf + /short -> /target.pdf

    # هیچ توکن حساسی نباید در لاگ، CSV یا JSON باشد!
    assert "TOP_SECRET_ABC123" not in snap["logs"]
    assert "deadbeef99" not in snap["logs"]
    csv_text = collector.export_csv().decode("utf-8-sig")
    json_text = collector.export_json().decode("utf-8")
    assert "TOP_SECRET_ABC123" not in csv_text
    assert "TOP_SECRET_ABC123" not in json_text
    assert "deadbeef99" not in csv_text
    assert "REDACTED" in csv_text

    rows = {r["url_safe"].split("?")[0]: r for r in collector.query_links(page_size=50)["items"]}
    # PDF بدون پسوند ولی با MIME application/pdf و نام فایل فارسی
    dl_row = rows[f"{base_url}/download"]
    assert dl_row["status"] == "direct"
    assert dl_row["extension"] == ".PDF"
    assert dl_row["filename"] == "گزارش-تست.pdf"
    assert dl_row["duplicate_count"] == 2
    assert dl_row["content_length"] == len(PDF_BYTES)

    # سرور بدون HEAD -> ادامه با Range GET
    no_head = rows[f"{base_url}/no-head-pdf"]
    assert no_head["status"] == "direct"
    assert no_head["extension"] == ".PDF"
    assert no_head["content_length"] == len(PDF_BYTES)

    # Redirect موفق
    redir_ok = rows[f"{base_url}/target.pdf"]
    assert redir_ok["status"] == "direct"
    assert redir_ok["redirect_count"] == 1

    # Redirect به IP خصوصی (169.254.169.254) -> مسدود!
    all_items = collector.query_links(page_size=50)["items"]
    ssrf_row = next(r for r in all_items if "redir-private" in r["original_url_safe"])
    assert ssrf_row["status"] == "blocked_ssrf"

    # پاسخ HTML با پسوند گمراه‌کننده .pdf -> صفحه وب بدون Crawl
    fake_row = rows[f"{base_url}/fake.pdf"]
    assert fake_row["status"] == "webpage"
    assert fake_row["direct_download"] is False
    assert "گمراه‌کننده" in fake_row["warning"]

    # Signed URL منقضی (403)
    auth_row = rows[f"{base_url}/auth"]
    assert auth_row["status"] == "auth_required"
    assert "Signed URL" in auth_row["warning"]

    # Chunked بدون Content-Length
    chunk_row = rows[f"{base_url}/chunked.bin"]
    assert chunk_row["status"] == "direct"
    assert chunk_row["content_length"] is None
    assert chunk_row["size_fa"] == "نامشخص"


def test_download_dedup_collision_range_resume_and_colab_crash_recovery(tmp_path: Path, test_server):
    base_url, port, stats = test_server
    cfg = _make_config(tmp_path)
    collector = LinkCollector(cfg, ssrf_validator=_allow_only_test_port(port))

    # دو لینک با نام فایل یکسان same.pdf + یک فایل فارسی
    text = f"""
    {base_url}/a/same.pdf
    {base_url}/b/same.pdf
    {base_url}/download
    """
    collector.extract_text(text, folder_name="DLTest")
    collector.start_analysis(concurrency=3)
    _wait_idle(collector)

    # فیلتر فقط PDF
    fres = collector.apply_filter_selection(["pdf"], min_mb=0, max_mb=5, unlimited=False)
    assert fres["selected_count"] == 3

    # شبیه‌سازی فایل ناقص .part برای لینک اول (/a/same.pdf) جهت تست Range Resume!
    items = collector.query_links(page_size=20)["items"]
    first_id = items[0]["id"]
    files_dir = cfg.storage_root / "DLTest" / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    part_file = files_dir / "same.pdf.part"
    part_prefix = PDF_BYTES[:8192]
    part_file.write_bytes(part_prefix)

    # رزرو destination برای لینک اول (مانند حالتی که وسط دانلود قطع شده)
    dest_first = collector._allocate_destination(first_id, "same.pdf", ".pdf")
    assert dest_first.name == "same.pdf"

    collector.start_download(concurrency=2, max_mb=5)
    _wait_idle(collector)

    # بررسی تکمیل با Range Resume (206 Partial Content از بایت 8192)
    assert any(path == "/a/same.pdf" and rng == "bytes=8192-" for path, rng in stats["ranges"])
    assert (files_dir / "same.pdf").read_bytes() == PDF_BYTES
    # بررسی حل تداخل نام فایل یکسان -> same_2.pdf
    assert (files_dir / "same_2.pdf").read_bytes() == PDF_BYTES
    # بررسی نام فایل فارسی
    assert (files_dir / "گزارش-تست.pdf").read_bytes() == PDF_BYTES

    # اجرای مجدد دانلود: فایل‌های کامل موجود نباید دوباره GET شوند!
    gets_before = dict(stats["gets"])
    collector.start_download(concurrency=2, max_mb=5)
    _wait_idle(collector)
    assert stats["gets"].get("/a/same.pdf", 0) == gets_before.get("/a/same.pdf", 0)
    assert stats["gets"].get("/b/same.pdf", 0) == gets_before.get("/b/same.pdf", 0)
    assert collector.snapshot()["run_stats"]["already"] == 3

    # شبیه‌سازی قطع ناگهانی Colab: ذخیره حالت paused، حذف کامل دیسک محلی work/ و حذف یکی از فایل‌ها
    (files_dir / "same_2.pdf").unlink()
    collector.save_checkpoint("paused", "downloading", "شبیه‌سازی قطع Colab")
    collector.sync_to_drive()
    if collector.db:
        collector.db.close()
        collector.db = None
    shutil.rmtree(cfg.local_work_root)
    cfg.local_work_root.mkdir(parents=True, exist_ok=True)

    # نمونه جدید LinkCollector پس از Restart
    recovered = LinkCollector(cfg, default_folder="DLTest", ssrf_validator=_allow_only_test_port(port))
    rsnap = recovered.snapshot()
    assert rsnap["resume"] is not None
    assert rsnap["can_resume"] is True
    assert rsnap["summary"]["total_unique"] == 3

    # ادامه کار قبلی -> فقط same_2.pdf را دوباره دانلود می‌کند!
    recovered.resume_saved_job()
    _wait_idle(recovered)
    assert (files_dir / "same_2.pdf").read_bytes() == PDF_BYTES
    assert recovered.snapshot()["resume"] is None

    # تست تأیید درون‌خطی پاک‌کردن
    with pytest.raises(ValueError):
        recovered.clear_results(confirmed=False)
    recovered.clear_results(confirmed=True, delete_files=False)
    assert recovered.snapshot()["summary"]["total_unique"] == 0
    assert (files_dir / "same.pdf").exists()  # فایل‌ها حفظ شدند


def test_chunked_stream_respects_max_size_and_pdf_zero_row(tmp_path: Path, test_server):
    base_url, port, _ = test_server
    cfg = _make_config(tmp_path)
    collector = LinkCollector(cfg, ssrf_validator=_allow_only_test_port(port))

    collector.extract_text(f"{base_url}/chunked.bin", folder_name="ChunkTest")
    collector.start_analysis()
    _wait_idle(collector)

    # حتی وقتی هیچ PDFای وجود ندارد، ردیف اول جدول پسوندها باید PDF با مقدار ۰ باشد!
    ext_rows = collector.snapshot()["extension_rows"]
    assert ext_rows[0]["raw_extension"] == ".pdf"
    assert ext_rows[0]["count_num"] == 0
    assert ext_rows[0]["total_size"] == "۰ B"

    # انتخاب و دانلود با سقف 0.1 MB (~100 KB) برای فایل chunked 300 KB -> باید رد و .part حذف شود
    collector.update_selection(mode="all")
    collector.start_download(max_mb=0.1, unlimited=False)
    _wait_idle(collector)
    snap = collector.snapshot()
    assert snap["run_stats"]["skipped"] == 1
    assert not list((cfg.storage_root / "ChunkTest" / "files").glob("*"))


def test_sqlite_safe_migration_from_older_schema(tmp_path: Path):
    cfg = _make_config(tmp_path)
    drive_dir = cfg.storage_root / "OldArchive"
    drive_dir.mkdir(parents=True, exist_ok=True)
    old_db = drive_dir / "links_collector.sqlite3"
    conn = sqlite3.connect(old_db)
    conn.execute(
        """
        CREATE TABLE links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT NOT NULL,
            normalized_url TEXT NOT NULL UNIQUE,
            final_url TEXT,
            domain TEXT,
            status_code INTEGER,
            accessible INTEGER DEFAULT 0,
            direct_download INTEGER DEFAULT 0,
            filename TEXT,
            extension TEXT,
            mime_type TEXT,
            content_length INTEGER,
            content_disposition TEXT,
            etag TEXT,
            last_modified TEXT,
            analysis_status TEXT DEFAULT 'pending',
            error TEXT,
            first_seen_order INTEGER DEFAULT 1
        )
        """
    )
    conn.execute(
        "INSERT INTO links (original_url, normalized_url, domain, first_seen_order) VALUES (?, ?, ?, 1)",
        ("https://example.com/old.pdf", "https://example.com/old.pdf", "example.com"),
    )
    conn.commit()
    conn.close()

    collector = LinkCollector(cfg, default_folder="OldArchive")
    snap = collector.snapshot()
    assert snap["summary"]["total_unique"] == 1
    items = collector.query_links()["items"]
    assert items[0]["domain"] == "example.com"
    assert items[0]["duplicate_count"] == 1


def test_filtered_bulk_selection_and_strict_pdf_download_guard(tmp_path: Path, test_server):
    """بازتولید گزارش کاربر: انتخاب فیلترشده نباید JS/CSS/JPG را انتخاب یا دانلود کند."""
    base_url, port, stats = test_server
    cfg = _make_config(tmp_path)
    collector = LinkCollector(cfg, ssrf_validator=_allow_only_test_port(port))

    sample = "\n".join(
        [
            f"{base_url}/html5shiv.js",
            f"{base_url}/style.css",
            f"{base_url}/photo.jpg",
            f"{base_url}/noext-js",
            f"{base_url}/noext-raw-img",
            f"{base_url}/target.pdf",
        ]
    )
    collector.extract_text(sample, folder_name="PdfOnlyTest")

    # ۱) وقتی جدول روی .pdf فیلتر شده، mode="all" فقط باید .pdf را انتخاب کند!
    sel = collector.update_selection(mode="all", extension_filter=".pdf")
    assert sel["filtered"] is True
    assert sel["selected_count"] == 1
    assert collector.snapshot()["summary"]["selected_ext_counts"] == {".pdf": 1}

    # ۲) حتی اگر همه ۶ لینک (تحلیل‌نشده) انتخاب شده باشند، enforce_extension_filter=True با ["pdf"]
    #    نباید js/css/jpg را GET کند و لینک‌های بدون پسوند غیر-PDF باید با skipped_ext رد شوند!
    collector.update_selection(mode="all")
    assert collector.snapshot()["summary"]["selected"] == 6
    ext_counts = collector.snapshot()["summary"]["selected_ext_counts"]
    assert ext_counts[".pdf"] == 1
    assert ext_counts[".js"] == 1
    assert ext_counts[".css"] == 1
    assert ext_counts[".jpg"] == 1
    assert ext_counts["بدون پسوند"] == 2

    msg = collector.start_download(
        concurrency=2,
        selected_extensions=["pdf"],
        enforce_extension_filter=True,
    )
    assert "کنار گذاشته شد" in msg
    _wait_idle(collector)

    # اصلاً نباید به فایل‌های دارای پسوند غیرمجاز درخواست GET زده باشد
    assert stats["gets"].get("/html5shiv.js", 0) == 0
    assert stats["gets"].get("/style.css", 0) == 0
    assert stats["gets"].get("/photo.jpg", 0) == 0

    files_dir = cfg.storage_root / "PdfOnlyTest" / "files"
    saved_names = sorted(p.name for p in files_dir.iterdir() if p.is_file())
    assert saved_names == ["target.pdf"]

    snap = collector.snapshot()
    assert snap["run_stats"]["downloaded"] == 1
    assert snap["run_stats"]["skipped"] == 2  # noext-js (MIME) + noext-raw-img (magic bytes PNG)
    skipped_events = [d for d in snap["downloads"] if d["status_code"] == "skipped_ext"]
    assert len(skipped_events) == 2

    # ۳) اگر فقط لینک‌های غیرمجاز انتخاب شده باشند -> خطای ValueError واضح بدون شروع دانلود
    collector.update_selection(mode="all", extension_filter=".js")
    with pytest.raises(ValueError, match="همخوانی ندارند"):
        collector.start_download(selected_extensions=["pdf"], enforce_extension_filter=True)


def test_domain_circuit_breaker_and_all_failed_status(tmp_path: Path):
    """اگر اتصال به یک دامنه پشت‌سرهم خطای اتصال بدهد، Fast-Fail فعال شود و وضعیت failed ثبت گردد."""
    import json
    from dgs.diagnostics import DiagnosticsLogger

    cfg = _make_config(tmp_path)
    diag = DiagnosticsLogger(cfg)
    # استفاده از یک پورت بسته‌ی محلی (یا DNS خطا) برای شبیه‌سازی ConnectError سریع
    def _fail_dns(url: str) -> list[str]:
        from dgs.security import DNSResolutionError
        raise DNSResolutionError("نام دامنه قابل شناسایی نیست (تست)")

    collector = LinkCollector(cfg, ssrf_validator=_fail_dns, diagnostics=diag)
    collector.domain_fail_fast_threshold = 2

    urls = "\n".join(f"https://blocked.example.ir/file_{i}.pdf" for i in range(6))
    collector.extract_text(urls, folder_name="BreakerTest")
    collector.apply_filter_selection(["pdf"])
    collector.start_download(concurrency=1)
    _wait_idle(collector)

    snap = collector.snapshot()
    assert snap["run_stats"]["downloaded"] == 0
    assert snap["run_stats"]["errors"] == 6
    assert "blocked.example.ir" in snap["unreachable_domains"]
    # نباید پیام گمراه‌کننده «با موفقیت کامل شد» ثبت شود و باید قابل ادامه بماند
    assert "ناموفق" in snap["status"]
    assert snap["resume"] is not None
    assert snap["resume"]["status"] == "failed"

    # بررسی ثبت گزارش خودکار در DGS_Logs و تفکیک fast_failed
    report = json.loads((cfg.storage_root / "DGS_Logs" / "latest_diagnostics.json").read_text(encoding="utf-8"))
    dom_entry = next(d for d in report["domain_summary"] if d["domain"] == "blocked.example.ir")
    assert dom_entry["error_count"] == 6
    assert dom_entry["fast_failed_count"] == 4


