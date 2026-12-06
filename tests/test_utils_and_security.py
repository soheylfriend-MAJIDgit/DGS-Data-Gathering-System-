"""تست‌های ابزارهای پایه، سانسور اسرار و محافظت SSRF."""

from __future__ import annotations

import pytest

from dgs.security import SSRFBlockedError, is_public_ip, validate_public_url
from dgs.utils import (
    ascii_digits,
    fa_digits,
    fa_number,
    human_size,
    parse_content_disposition_filename,
    parse_float_input,
    redact_text_secrets,
    redact_url,
    safe_filename,
    safe_folder_name,
    sniff_magic_bytes,
)


def test_digit_conversions():
    assert ascii_digits("۰۱۲۳۴۵۶۷۸۹") == "0123456789"
    assert ascii_digits("٠١٢٣٤٥٦٧٨٩") == "0123456789"
    assert fa_digits("12345") == "۱۲۳۴۵"
    assert fa_number(12500) == "۱۲٬۵۰۰"
    assert fa_number(12.5, 1) == "۱۲٫۵"
    assert parse_float_input("۲۰٫۵") == pytest.approx(20.5)
    assert parse_float_input("۱٬۲۰۰") == pytest.approx(1200.0)
    assert human_size(None) == "نامشخص"
    assert human_size(1536) == "۱٫۵ KB"


def test_content_disposition_utf8_persian():
    hdr = "attachment; filename=\"fallback.pdf\"; filename*=UTF-8''%DA%AF%D8%B2%D8%A7%D8%B1%D8%B4-%D9%86%D9%87%D8%A7%DB%8C%DB%8C.pdf"
    assert parse_content_disposition_filename(hdr) == "گزارش-نهایی.pdf"

    hdr2 = 'attachment; filename="annual_report_2025.pdf"'
    assert parse_content_disposition_filename(hdr2) == "annual_report_2025.pdf"

    hdr3 = "inline; filename=simple.csv"
    assert parse_content_disposition_filename(hdr3) == "simple.csv"


def test_safe_filename_and_folder():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("کتاب: فارسی؟ (۱۴۰۴).pdf") == "کتاب_ فارسی؟ (۱۴۰۴).pdf"
    long_persian = ("گزارش_" * 50) + ".pdf"
    trimmed = safe_filename(long_persian, max_bytes=120)
    assert trimmed.endswith(".pdf")
    assert len(trimmed.encode("utf-8")) <= 120

    assert ".." not in safe_folder_name("../../evil/path")
    assert "/" not in safe_folder_name("a/b/c")


def test_redact_url_and_text_secrets():
    raw = "https://alice:hunter2@files.example.com/dl?id=42&token=SECRET999&X-Amz-Signature=deadbeef&lang=fa"
    red = redact_url(raw)
    assert "hunter2" not in red
    assert "SECRET999" not in red
    assert "deadbeef" not in red
    assert "id=42" in red
    assert "lang=fa" in red
    assert "REDACTED" in red

    msg = f"Failed fetching {raw} because timeout"
    red_msg = redact_text_secrets(msg)
    assert "SECRET999" not in red_msg
    assert "hunter2" not in red_msg
    assert "deadbeef" not in red_msg


def test_sniff_magic_bytes():
    assert sniff_magic_bytes(b"%PDF-1.7\n...") == ("application/pdf", ".pdf")
    assert sniff_magic_bytes(b"<!DOCTYPE html><html><head></head></html>") == ("text/html", ".html")
    assert sniff_magic_bytes(b"\x89PNG\r\n\x1a\n\x00\x00") == ("image/png", ".png")
    assert sniff_magic_bytes(b"PK\x03\x04\x14\x00\x00\x00\x00\x00" + b"x" * 20 + b"mimetypeapplication/epub+zip") == (
        "application/epub+zip",
        ".epub",
    )


@pytest.mark.parametrize(
    "ip_str,expected",
    [
        ("1.1.1.1", True),
        ("8.8.8.8", True),
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("127.0.0.1", False),
        ("127.255.0.1", False),
        ("10.0.0.1", False),
        ("172.16.0.1", False),
        ("172.31.255.255", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("224.0.0.1", False),
        ("::1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:10.0.0.1", False),
        ("fe80::1", False),
        ("fc00::1", False),
    ],
)
def test_is_public_ip(ip_str: str, expected: bool):
    assert is_public_ip(ip_str) is expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/secret.pdf",
        "http://localhost:8080/admin",
        "https://sub.localhost/file.pdf",
        "http://10.1.2.3/data.zip",
        "http://172.16.10.20/data.zip",
        "http://192.168.0.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::1]/a.pdf",
        "http://[::ffff:127.0.0.1]/a.pdf",
        "http://100.64.12.3/internal",
        "file:///etc/passwd",
        "ftp://example.com/a.pdf",
        "javascript:alert(1)",
        "http://example.com/a\r\nb",
    ],
)
def test_validate_public_url_blocks_ssrf(bad_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_public_url(bad_url)


def test_default_storage_folder_and_diagnostics_hint(tmp_path, monkeypatch):
    from pathlib import Path
    import dgs.config as cfg_mod
    from dgs.diagnostics import DiagnosticsLogger
    from dgs.storage import list_dgs_archives

    assert cfg_mod.DEFAULT_STORAGE_SUBFOLDER == "4-DGS(Data-Gathering-System)"
    monkeypatch.delenv("DGS_STORAGE_ROOT", raising=False)
    monkeypatch.delenv("DGS_WORK_ROOT", raising=False)
    monkeypatch.delenv("DGS_DRIVE_SUBFOLDER", raising=False)
    monkeypatch.setattr(cfg_mod, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(cfg_mod, "is_colab_environment", lambda: False)

    local_cfg = cfg_mod.init_storage_config(auto_mount_drive=False)
    assert local_cfg.storage_root == tmp_path / "data" / "4-DGS(Data-Gathering-System)"
    assert local_cfg.storage_root.is_dir()

    # بررسی مسیر نمایشی گزارش عیب‌یابی وقتی Google Drive متصل است
    fake_drive_root = tmp_path / "drive" / "MyDrive" / "4-DGS(Data-Gathering-System)"
    fake_drive_root.mkdir(parents=True, exist_ok=True)
    drive_cfg = cfg_mod.StorageConfig(
        in_colab=True,
        drive_mounted=True,
        storage_root=fake_drive_root,
        local_work_root=tmp_path / "work",
        private_root=fake_drive_root / ".telegram_cloud_archiver",
        session_local_base=tmp_path / "work" / "sess",
        session_drive_file=fake_drive_root / ".telegram_cloud_archiver" / "telegram_session.session",
    )
    diag = DiagnosticsLogger(drive_cfg)
    assert diag.drive_hint_path == "MyDrive/4-DGS(Data-Gathering-System)/DGS_Logs/latest_diagnostics.json"

    # DGS_Logs نباید به‌عنوان پوشه آرشیو نمایش داده شود
    (fake_drive_root / "DGS_Logs").mkdir(exist_ok=True)
    assert list_dgs_archives(fake_drive_root) == []

    # جلوگیری از path traversal در DGS_DRIVE_SUBFOLDER
    monkeypatch.setenv("DGS_DRIVE_SUBFOLDER", "../escape")
    with pytest.raises(ValueError):
        cfg_mod.init_storage_config(auto_mount_drive=False)

    # override مستقیم با DGS_STORAGE_ROOT
    monkeypatch.delenv("DGS_DRIVE_SUBFOLDER", raising=False)
    custom = tmp_path / "custom_root"
    monkeypatch.setenv("DGS_STORAGE_ROOT", str(custom))
    c_cfg = cfg_mod.init_storage_config(auto_mount_drive=False)
    assert c_cfg.storage_root == Path(custom).resolve()

    # حذف پیشوند تکراری پوشه والد تا پوشه تودرتو ساخته نشود
    assert cfg_mod.strip_storage_root_prefix("4-DGS(Data-Gathering-System)/Link_Archive", fake_drive_root) == "Link_Archive"
    assert cfg_mod.strip_storage_root_prefix("MyDrive/4-DGS(Data-Gathering-System)/Custom", fake_drive_root) == "Custom"
    assert cfg_mod.strip_storage_root_prefix("4-DGS(Data-Gathering-System)", fake_drive_root) == ""
    assert cfg_mod.strip_storage_root_prefix("Link_Archive", fake_drive_root) == "Link_Archive"

    # اطمینان از عدم نشت IP و SNI پروکسی در فایل لاگ Drive
    from dgs.proxy import parse_vless_uri
    pv = parse_vless_uri(
        "vless://11111111-2222-4333-8444-555555555555@93.184.216.34:8443"
        "?encryption=none&security=tls&sni=private-sub.example.workers.dev&type=ws&path=/"
    )
    log_lbl = pv.safe_log_label()
    assert log_lbl == "VLESS (WS+TLS)"
    assert "93.184.216.34" not in log_lbl
    assert "private-sub.example.workers.dev" not in log_lbl


