"""تست‌های API وب‌اپلیکیشن DGS با FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app import create_app
from dgs.config import StorageConfig


def _make_client(tmp_path: Path) -> TestClient:
    drive = tmp_path / "drive"
    work = tmp_path / "work"
    priv = drive / ".telegram_cloud_archiver"
    drive.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    priv.mkdir(parents=True, exist_ok=True)
    cfg = StorageConfig(
        in_colab=False,
        drive_mounted=False,
        storage_root=drive,
        local_work_root=work,
        private_root=priv,
        session_local_base=work / "tg_session",
        session_drive_file=priv / "telegram_session.session",
    )
    app = create_app(storage_config=cfg, auto_mount_drive=False, mount_gradio=False)
    return TestClient(app)


def test_index_health_and_overview(tmp_path: Path):
    client = _make_client(tmp_path)

    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "DGS" in r_idx.text
    assert 'dir="rtl"' in r_idx.text
    assert 'data-theme="dark"' in r_idx.text
    assert "Vazirmatn" in r_idx.text

    r_css = client.get("/static/styles.css")
    assert r_css.status_code == 200
    assert "--bg: #161511" in r_css.text
    assert "--accent: #3ab5a5" in r_css.text

    r_js = client.get("/static/app.js")
    assert r_js.status_code == 200
    assert "Asia/Tehran" in r_js.text
    assert "تقویم شمسی" in r_js.text

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["ok"] is True

    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    body = r_ov.json()
    assert "telegram" in body and "links" in body and "archives" in body


def test_links_extract_selection_stability_and_exports(tmp_path: Path):
    client = _make_client(tmp_path)

    sample = (
        "[کتاب](https://example.com/book.pdf)، "
        "https://example.com/book.pdf "
        '<a href="https://example.com/data.csv?token=MY_SECRET_123&amp;v=1">csv</a> '
        "http://127.0.0.1/private.pdf"
    )
    r_ex = client.post("/api/links/extract", json={"text": sample, "folder_name": "ApiTest", "append": False})
    assert r_ex.status_code == 200
    ex = r_ex.json()
    assert ex["unique_count"] == 3
    assert ex["duplicate_total"] == 1

    # بررسی عدم افشای توکن در لیست و خروجی‌ها
    r_list = client.get("/api/links/list")
    assert r_list.status_code == 200
    ldata = r_list.json()
    rev_before = ldata["links_revision"]
    items = ldata["items"]
    assert len(items) == 3
    assert all("MY_SECRET_123" not in it["url_safe"] for it in items)

    # تغییر چک‌باکس یک ردیف نباید links_revision را بالا ببرد (تا Polling جدول را بازنویسی نکند!)
    first_id = items[0]["id"]
    r_sel = client.patch("/api/links/selection", json={"ids": [first_id], "selected": True, "mode": "ids"})
    assert r_sel.status_code == 200
    assert r_sel.json()["selected_count"] == 1

    r_state = client.get("/api/links/state").json()
    assert r_state["links_revision"] == rev_before
    assert r_state["summary"]["selected"] == 1

    # آپلود فایل متنی (Append)
    r_up = client.post(
        "/api/links/extract-file",
        files={"file": ("more.txt", b"https://example.org/extra.epub\n", "text/plain")},
        data={"folder_name": "ApiTest", "append": "true"},
    )
    assert r_up.status_code == 200
    assert r_up.json()["unique_count"] == 4

    # خروجی CSV و JSON
    r_csv = client.get("/api/links/export/csv")
    assert r_csv.status_code == 200
    assert "MY_SECRET_123" not in r_csv.text
    assert "REDACTED" in r_csv.text

    r_json = client.get("/api/links/export/json")
    assert r_json.status_code == 200
    assert "MY_SECRET_123" not in r_json.text

    # پاک‌کردن بدون confirmed=True باید رد شود
    r_bad_clear = client.post("/api/links/clear", json={"confirmed": False})
    assert r_bad_clear.status_code == 422

    r_ok_clear = client.post("/api/links/clear", json={"confirmed": True, "delete_files": False})
    assert r_ok_clear.status_code == 200
    assert r_ok_clear.json()["state"]["summary"]["total_unique"] == 0


def test_telegram_validation_persian_digits(tmp_path: Path):
    client = _make_client(tmp_path)
    # شماره نامعتبر -> 422 با پیام فارسی
    r = client.post(
        "/api/telegram/send-code",
        json={
            "api_id": "۱۲۳۴۵۶۷۸",
            "api_hash": "a" * 32,
            "phone": "09121234567",  # بدون کد کشور +
            "folder_name": "TGTest",
        },
    )
    assert r.status_code == 422
    assert "کد کشور" in r.json()["detail"]

    # آرشیوهای ساخته‌شده در نمای کلی قابل مشاهده باشند
    r_st = client.get("/api/telegram/state")
    assert r_st.status_code == 200
    assert r_st.json()["authorized"] is False


def test_api_filtered_selection_and_strict_extension_download(tmp_path: Path):
    client = _make_client(tmp_path)
    sample = "\n".join(
        [
            "https://example.com/a.pdf",
            "https://example.com/b.jpg",
            "https://example.com/c.css",
            "https://example.com/d.js",
        ]
    )
    r_ex = client.post("/api/links/extract", json={"text": sample, "folder_name": "SelFilterApi"})
    assert r_ex.status_code == 200

    # انتخاب همه با فیلتر جدول .pdf -> فقط ۱ لینک (.pdf)
    r_sel = client.patch(
        "/api/links/selection",
        json={"mode": "all", "extension_filter": ".pdf"},
    )
    assert r_sel.status_code == 200
    body = r_sel.json()
    assert body["filtered"] is True
    assert body["selected_count"] == 1
    assert body["summary"]["selected_ext_counts"] == {".pdf": 1}

    # انتخاب فقط .jpg و تلاش برای دانلود با enforce_extension_filter=["pdf"] -> 422
    client.patch("/api/links/selection", json={"mode": "all", "extension_filter": ".jpg"})
    r_dl = client.post(
        "/api/links/download",
        json={"selected_extensions": ["pdf"], "enforce_extension_filter": True},
    )
    assert r_dl.status_code == 422
    assert "همخوانی ندارند" in r_dl.json()["detail"]


def test_diagnostics_drive_logging_and_txt_export_redaction(tmp_path: Path):
    client = _make_client(tmp_path)
    sample = (
        "https://example.com/ok1.pdf\n"
        "https://example.com/secret.pdf?token=TOP_SECRET_999&page=1\n"
        "https://example.com/skip.jpg\n"
    )
    client.post("/api/links/extract", json={"text": sample, "folder_name": "DiagTest"})
    client.patch("/api/links/selection", json={"mode": "all", "extension_filter": ".pdf"})

    # خروجی TXT فقط انتخاب‌شده‌ها (سانسورشده)
    r_txt = client.get("/api/links/export/txt?only_selected=true")
    assert r_txt.status_code == 200
    lines = [ln for ln in r_txt.text.splitlines() if ln.strip()]
    assert len(lines) == 2
    assert "https://example.com/ok1.pdf" in lines
    assert "TOP_SECRET_999" not in r_txt.text
    assert "REDACTED" in r_txt.text

    # بررسی فایل‌های خودکار DGS_Logs روی مسیر ذخیره‌سازی (Drive)
    r_flush = client.post("/api/diagnostics/flush")
    assert r_flush.status_code == 200
    logs_dir = tmp_path / "drive" / "DGS_Logs"
    jfile = logs_dir / "latest_diagnostics.json"
    tfile = logs_dir / "latest_diagnostics.txt"
    efile = logs_dir / "dgs_events.log.txt"
    assert jfile.exists() and tfile.exists() and efile.exists()

    # هیچ توکن حساسی نباید در فایل‌های لاگ ذخیره شده باشد
    for p in (jfile, tfile, efile):
        assert "TOP_SECRET_999" not in p.read_text(encoding="utf-8")

    # دانلود TXT و JSON تشخیصی
    assert client.get("/api/diagnostics/download?fmt=txt").status_code == 200
    rj = client.get("/api/diagnostics/download?fmt=json")
    assert rj.status_code == 200
    assert rj.json()["schema"] == "dgs-diagnostics/v1"
    assert client.get("/api/diagnostics/status").json()["latest_json_exists"] is True


