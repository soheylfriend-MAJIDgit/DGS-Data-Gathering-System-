"""تست‌های واحد و یکپارچه برای ماژول اختیاری پروکسی (VLESS / Xray-core و HTTP/SOCKS5)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app import create_app
from dgs.collectors.links import LinkCollector
from dgs.config import StorageConfig
from dgs.diagnostics import DiagnosticsLogger
from dgs.proxy import (
    PRIVATE_BLOCK_CIDRS,
    ProxyManager,
    build_xray_config,
    parse_proxy_uri,
    parse_vless_uri,
)
from dgs.utils import redact_proxy_uri, redact_text_secrets


FAKE_UUID = "11111111-2222-4333-8444-555555555555"
FAKE_VLESS = (
    f"vless://{FAKE_UUID}@93.184.216.34:8443"
    "?encryption=none&security=tls&sni=demo-worker.example.workers.dev"
    "&fp=chrome&type=ws&host=demo-worker.example.workers.dev&path=%2F#DemoCF"
)


def _make_cfg(tmp_path: Path) -> StorageConfig:
    storage = tmp_path / "drive_root"
    work = tmp_path / "local_work"
    private = storage / ".telegram_cloud_archiver"
    storage.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    private.mkdir(parents=True, exist_ok=True)
    return StorageConfig(
        in_colab=False,
        drive_mounted=False,
        storage_root=storage,
        local_work_root=work,
        private_root=private,
        session_local_base=work / "telegram_archiver",
        session_drive_file=private / "telegram_archiver.session",
    )


def _create_fake_xray_script(path: Path) -> Path:
    """ساخت یک فایل اجرایی Xray ساختگی که فقط پورت HTTP محلی config را روی 127.0.0.1 باز می‌کند."""
    code = f"""#!{sys.executable}
import json, signal, socket, sys, time
if len(sys.argv) >= 2 and sys.argv[1] == "version":
    print("Xray 26.11.9 (Xray, Penetrates Everything.) fake-test")
    sys.exit(0)
cfg_path = None
for i, a in enumerate(sys.argv):
    if a == "-c" and i + 1 < len(sys.argv):
        cfg_path = sys.argv[i + 1]
with open(cfg_path, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
http_in = next(x for x in cfg["inbounds"] if x["protocol"] == "http")
assert http_in["listen"] == "127.0.0.1"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(http_in["port"])))
srv.listen(5)
srv.settimeout(0.2)
running = True
def _stop(_sig, _frm):
    global running
    running = False
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
print("Xray fake started cleanly", flush=True)
while running:
    try:
        conn, _ = srv.accept()
        conn.close()
    except socket.timeout:
        pass
srv.close()
"""
    path.write_text(code, encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _make_xray_zip_bytes(include_zip_slip: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xray", b"#!/bin/sh\necho Xray 26.11.9\n")
        zf.writestr("geoip.dat", b"dummy")
        if include_zip_slip:
            zf.writestr("../../escaped_evil.txt", b"should-never-be-extracted")
    return buf.getvalue()


def test_parse_vless_and_markdown_cleanup() -> None:
    parsed = parse_vless_uri(FAKE_VLESS)
    assert parsed.uuid == FAKE_UUID
    assert parsed.address == "93.184.216.34"
    assert parsed.port == 8443
    assert parsed.network == "ws"
    assert parsed.security == "tls"
    assert parsed.sni == "demo-worker.example.workers.dev"
    assert parsed.host_header == "demo-worker.example.workers.dev"
    assert parsed.path == "/"
    assert parsed.fingerprint == "chrome"
    assert parsed.remark == "DemoCF"
    assert parsed.stripped_insecure_flag is False

    # شبیه‌سازی لینک خراب‌شده توسط Markdown auto-link در چت
    md_wrapped = (
        f"vless://{FAKE_UUID}@93.184.216.34:8443"
        "?encryption=none&security=tls"
        "&sni=[demo-worker.example.workers.dev](http://demo-worker.example.workers.dev)"
        "&fp=chrome&type=ws"
        "&host=[demo-worker.example.workers.dev](http://demo-worker.example.workers.dev)"
        "&path=%2F#Tag"
    )
    parsed_md = parse_vless_uri(md_wrapped)
    assert parsed_md.sni == "demo-worker.example.workers.dev"
    assert parsed_md.host_header == "demo-worker.example.workers.dev"


def test_vless_rejects_invalid_and_forces_strict_tls() -> None:
    with pytest.raises(ValueError):
        parse_vless_uri("vless://not-a-uuid@93.184.216.34:443?security=tls&type=ws")
    with pytest.raises(ValueError):
        parse_vless_uri(f"vless://{FAKE_UUID}@93.184.216.34:99999?security=tls&type=ws")
    with pytest.raises(ValueError):
        parse_vless_uri(f"vless://{FAKE_UUID}@93.184.216.34:443?security=tls&type=ws&fp=unsafe")
    with pytest.raises(ValueError):
        parse_vless_uri(f"vless://{FAKE_UUID}@93.184.216.34:443?security=tls&type=ws&fp=hellogolang")
    with pytest.raises(ValueError):
        parse_vless_uri(f"vless://{FAKE_UUID}@93.184.216.34:443?security=reality&type=tcp")

    # حتی اگر allowInsecure=1 یا insecure=true در لینک باشد، باید نادیده گرفته شود
    insecure_uri = FAKE_VLESS.replace("#DemoCF", "&allowInsecure=1&insecure=true#DemoCF")
    parsed = parse_vless_uri(insecure_uri)
    assert parsed.stripped_insecure_flag is True

    xray_cfg = build_xray_config(parsed, http_port=18080, socks_port=18081)
    stream = xray_cfg["outbounds"][0]["streamSettings"]
    assert stream["tlsSettings"]["allowInsecure"] is False
    assert stream["tlsSettings"]["serverName"] == "demo-worker.example.workers.dev"
    assert stream["tlsSettings"]["fingerprint"] == "chrome"
    # بررسی فرمت مدرن Xray v26.x برای wsSettings (top-level host و path بدون headers.Host)
    assert stream["wsSettings"] == {"path": "/", "host": "demo-worker.example.workers.dev"}
    assert "headers" not in stream["wsSettings"]

    # تمام inboundها منحصراً روی 127.0.0.1
    assert all(inb["listen"] == "127.0.0.1" for inb in xray_cfg["inbounds"])

    # قوانین ضد-SSRF (blackhole برای IPهای خصوصی و دامنه‌های داخلی)
    rules = xray_cfg["routing"]["rules"]
    ip_rule = next(r for r in rules if "ip" in r)
    assert ip_rule["outboundTag"] == "block"
    for cidr in ("127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7"):
        assert cidr in ip_rule["ip"]
    assert set(PRIVATE_BLOCK_CIDRS) == set(ip_rule["ip"])
    dom_rule = next(r for r in rules if "domain" in r)
    assert dom_rule["outboundTag"] == "block"
    assert "full:metadata.google.internal" in dom_rule["domain"]


@pytest.mark.parametrize(
    "bad_host",
    ["127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.10", "169.254.169.254", "100.64.1.2", "localhost", "metadata.google.internal", "svc.internal"],
)
def test_vless_ssrf_blocks_private_server_hosts(bad_host: str) -> None:
    uri = f"vless://{FAKE_UUID}@{bad_host}:8443?security=tls&type=ws&path=/"
    with pytest.raises(ValueError):
        parse_vless_uri(uri)


def test_standard_proxy_parsing_and_ssrf() -> None:
    p_http = parse_proxy_uri("http://alice:TopSecret99@93.184.216.34:8080")
    assert p_http.safe_dict()["protocol"] == "HTTP"
    assert p_http.safe_dict()["has_auth"] is True
    assert "TopSecret99" not in json.dumps(p_http.safe_dict())
    assert "TopSecret99" not in p_http.safe_label()

    p_socks = parse_proxy_uri("socks5h://127.0.0.1:1080")
    assert p_socks.safe_dict()["protocol"] == "SOCKS5H"

    with pytest.raises(ValueError):
        parse_proxy_uri("http://169.254.169.254:80")
    with pytest.raises(ValueError):
        parse_proxy_uri("socks5://10.0.0.2:1080")
    with pytest.raises(ValueError):
        parse_proxy_uri("ftp://93.184.216.34:21")


def test_secret_redaction_for_proxy_uris() -> None:
    reality_uri = f"vless://{FAKE_UUID}@93.184.216.34:443?security=reality&pbk=SECRET_PUBKEY_XYZ&sid=ab12cd&spx=%2Fsecret#MyTag"
    red = redact_proxy_uri(reality_uri)
    assert FAKE_UUID not in red
    assert "SECRET_PUBKEY_XYZ" not in red
    assert "ab12cd" not in red
    assert "MyTag" not in red
    assert "REDACTED" in red

    log_line = (
        f"Failed connecting via {FAKE_VLESS} and socks5h://bob:SuperPass42@93.184.216.34:1080 "
        "and http://carol:HttpPass77@93.184.216.34:3128 and vmess://eyJhZGQiOiIxLjIuMy40In0="
    )
    cleaned = redact_text_secrets(log_line)
    for secret in (FAKE_UUID, "SuperPass42", "HttpPass77", "eyJhZGQiOiIxLjIuMy40In0="):
        assert secret not in cleaned


def test_ensure_xray_binary_sha256_and_zip_slip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_cfg(tmp_path)
    monkeypatch.delenv("DGS_XRAY_PATH", raising=False)
    monkeypatch.setattr("shutil.which", lambda _name: None)
    monkeypatch.setattr(ProxyManager, "_select_xray_asset_name", staticmethod(lambda: "Xray-linux-64.zip"))

    zip_bytes = _make_xray_zip_bytes(include_zip_slip=True)
    good_sha = hashlib.sha256(zip_bytes).hexdigest()

    def _make_mock_client(release_payload: dict[str, Any], dgst_text: str = "") -> Any:
        class _FakeResp:
            def __init__(self, *, json_data=None, text="", content=b""):
                self._json = json_data
                self.text = text
                self._content = content
                self.status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return self._json

            def iter_bytes(self, chunk_size=131072):
                yield self._content

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeClient:
            def __init__(self, *args, **kwargs):
                assert kwargs.get("verify") is True

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url, **kwargs):
                if "releases/latest" in url:
                    return _FakeResp(json_data=release_payload)
                if url.endswith(".dgst"):
                    return _FakeResp(text=dgst_text)
                raise AssertionError(f"Unexpected GET {url}")

            def stream(self, method, url, **kwargs):
                return _FakeResp(content=zip_bytes)

        return _FakeClient

    # ۱) تأیید از طریق فیلد digest رسمی GitHub API + عدم استخراج فایل Zip-Slip
    pm1 = ProxyManager(cfg)
    payload_digest = {
        "tag_name": "v26.11.9",
        "assets": [
            {
                "name": "Xray-linux-64.zip",
                "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
                "digest": f"sha256:{good_sha}",
            }
        ],
    }
    with patch("dgs.proxy.httpx.Client", _make_mock_client(payload_digest)):
        bin_path = pm1.ensure_xray_binary()
    assert bin_path.exists()
    assert os.access(bin_path, os.X_OK)
    assert not (tmp_path / "escaped_evil.txt").exists()
    assert not (cfg.local_work_root / "escaped_evil.txt").exists()

    # ۲) fallback به فایل .dgst
    bin_path.unlink()
    payload_dgst = {
        "tag_name": "v26.11.9",
        "assets": [
            {
                "name": "Xray-linux-64.zip",
                "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
            },
            {
                "name": "Xray-linux-64.zip.dgst",
                "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip.dgst",
            },
        ],
    }
    dgst_body = f"MD5= 0000\nSHA1= 0000\nSHA2-256= {good_sha}\n"
    with patch("dgs.proxy.httpx.Client", _make_mock_client(payload_dgst, dgst_body)):
        bin_path2 = pm1.ensure_xray_binary()
    assert bin_path2.exists()

    # ۳) رد نصب در صورت عدم تطابق SHA-256
    bin_path2.unlink()
    bad_payload = {
        "tag_name": "v26.11.9",
        "assets": [
            {
                "name": "Xray-linux-64.zip",
                "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
                "digest": "sha256:" + ("0" * 64),
            }
        ],
    }
    with patch("dgs.proxy.httpx.Client", _make_mock_client(bad_payload)):
        with pytest.raises(RuntimeError, match="SHA-256"):
            pm1.ensure_xray_binary()
    assert not bin_path2.exists()


def test_proxy_manager_vless_lifecycle_and_file_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_cfg(tmp_path)
    fake_xray = _create_fake_xray_script(tmp_path / "fake_xray")
    monkeypatch.setenv("DGS_XRAY_PATH", str(fake_xray))

    diag = DiagnosticsLogger(cfg)
    pm = ProxyManager(cfg, diagnostics=diag)
    try:
        # پیش‌فرض خاموش
        snap0 = pm.snapshot()
        assert snap0["configured"] is False
        assert snap0["enabled"] is False
        assert snap0["running"] is False
        assert pm.get_httpx_proxy_for_links() is None

        # ذخیره بدون فعال‌سازی
        pm.configure(FAKE_VLESS, apply_to_links=True, enable=False)
        assert pm.snapshot()["configured"] is True
        assert pm.snapshot()["running"] is False
        assert not (cfg.local_work_root / "xray_runtime.json").exists()

        # روشن‌کردن با تاگل
        pm.set_enabled(True)
        snap_on = pm.snapshot()
        assert snap_on["enabled"] is True
        assert snap_on["running"] is True
        assert snap_on["active_for_links"] is True
        assert snap_on["local_endpoint"].startswith("127.0.0.1:")
        assert pm.get_httpx_proxy_for_links() == f"http://{snap_on['local_endpoint']}"

        # UUID هرگز در snapshot نباشد
        assert FAKE_UUID not in json.dumps(snap_on, ensure_ascii=False)

        # فایل موقت فقط در local_work_root با مجوز 0600 و نه در storage_root
        rt_file = cfg.local_work_root / "xray_runtime.json"
        assert rt_file.exists()
        assert stat.S_IMODE(rt_file.stat().st_mode) == 0o600
        assert not (cfg.storage_root / "xray_runtime.json").exists()

        # غیرفعال‌کردن اعمال روی لینک‌ها (در حالی که پروکسی روشن است)
        pm.set_enabled(True, apply_to_links=False)
        assert pm.snapshot()["running"] is True
        assert pm.snapshot()["active_for_links"] is False
        assert pm.get_httpx_proxy_for_links() is None

        # خاموش‌کردن -> حذف فوری فایل runtime
        pm.set_enabled(False)
        assert pm.snapshot()["running"] is False
        assert pm.get_httpx_proxy_for_links() is None
        assert not rt_file.exists()

        # گزارش تشخیصی هیچ UUID یا رمز نداشته باشد
        report = diag.write_snapshot(proxy=pm, reason="test_proxy")
        assert report["proxy_module"]["configured"] is True
        assert report["proxy_module"]["tls_strict"] is True
        for fpath in (diag.latest_json_path, diag.latest_txt_path, diag.events_log_path):
            if fpath.exists():
                txt = fpath.read_text(encoding="utf-8")
                assert FAKE_UUID not in txt

        # پاک‌کردن کامل
        pm.clear_config()
        assert pm.snapshot()["configured"] is False
        assert not rt_file.exists()
    finally:
        pm.shutdown()


def test_link_collector_uses_proxy_only_when_enabled(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    pm = ProxyManager(cfg)
    collector = LinkCollector(cfg, ssrf_validator=lambda _u: ["93.184.216.34"], proxy_manager=pm)
    collector.extract_text("https://example.com/sample.pdf", folder_name="ProxyLinkTest")

    seen_client_kwargs: list[dict[str, Any]] = []

    class _DummyResp:
        def __init__(self, status_code=200, headers=None, body=b"%PDF-1.4\nhello"):
            self.status_code = status_code
            self.headers = httpx.Headers(headers or {"content-type": "application/pdf", "content-length": str(len(body))})
            self._body = body

        def iter_bytes(self, chunk_size=65536):
            yield self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _RecordingClient:
        def __init__(self, *args, **kwargs):
            seen_client_kwargs.append(dict(kwargs))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, url, headers=None):
            return _DummyResp(200)

        def stream(self, method, url, headers=None):
            return _DummyResp(200)

    # ۱) وقتی پروکسی خاموش است -> proxy ارسال نمی‌شود و verify=True است
    with patch("dgs.collectors.links.httpx.Client", _RecordingClient):
        collector._probe_single_link(1, "https://example.com/sample.pdf", timeout=10, max_redirects=5)
    assert seen_client_kwargs[-1]["verify"] is True
    assert "proxy" not in seen_client_kwargs[-1]
    assert collector.snapshot()["proxy_active"] is False

    # ۲) وقتی پروکسی استاندارد فعال است -> proxy ارسال می‌شود و verify=True حفظ می‌ماند (هم probe هم download)
    pm.configure("http://127.0.0.1:18888", apply_to_links=True, enable=True)
    assert collector.snapshot()["proxy_active"] is True
    with patch("dgs.collectors.links.httpx.Client", _RecordingClient):
        collector._probe_single_link(1, "https://example.com/sample.pdf", timeout=10, max_redirects=5)
    assert seen_client_kwargs[-1]["verify"] is True
    assert seen_client_kwargs[-1]["proxy"] == "http://127.0.0.1:18888"

    row = dict(collector.db.execute("SELECT * FROM links WHERE id = 1").fetchone())
    with patch("dgs.collectors.links.httpx.Client", _RecordingClient):
        dl_status, _ = collector._download_single_link(
            row,
            timeout=15,
            max_redirects=5,
            min_bytes=0,
            max_bytes=10 * 1024 * 1024,
            unlimited=False,
            direct_only=False,
            allowed_exts={".pdf"},
        )
    assert dl_status == "downloaded"
    assert seen_client_kwargs[-1]["verify"] is True
    assert seen_client_kwargs[-1]["proxy"] == "http://127.0.0.1:18888"

    # ۳) جدایی circuit breaker بین مسیر مستقیم و پروکسی
    collector.domain_fail_fast_threshold = 2
    collector._mark_domain_conn_failure("blocked.example", route="direct")
    collector._mark_domain_conn_failure("blocked.example", route="direct")
    assert collector._is_domain_unreachable("blocked.example", route="direct") is True
    assert collector._is_domain_unreachable("blocked.example", route="proxy") is False
    assert collector._unreachable_domain_names() == ["blocked.example"]


def test_proxy_api_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_cfg(tmp_path)
    fake_xray = _create_fake_xray_script(tmp_path / "fake_xray_api")
    monkeypatch.setenv("DGS_XRAY_PATH", str(fake_xray))

    app = create_app(storage_config=cfg, auto_mount_drive=False, mount_gradio=False)
    with TestClient(app) as client:
        # وضعیت پیش‌فرض خاموش
        r0 = client.get("/api/proxy/state")
        assert r0.status_code == 200
        assert r0.json()["enabled"] is False
        assert r0.json()["configured"] is False

        # overview شامل proxy است
        ov = client.get("/api/overview").json()
        assert "proxy" in ov
        assert ov["proxy"]["enabled"] is False

        # فعال‌سازی بدون کانفیگ -> 422
        assert client.post("/api/proxy/toggle", json={"enabled": True}).status_code == 422

        # ذخیره و فعال‌سازی VLESS (با fake xray)
        r_cfg = client.post(
            "/api/proxy/config",
            json={"uri": FAKE_VLESS, "apply_to_links": True, "enable": True},
        )
        assert r_cfg.status_code == 200
        body = r_cfg.json()
        assert body["state"]["running"] is True
        assert body["state"]["active_for_links"] is True
        assert FAKE_UUID not in r_cfg.text

        # SSRF روی /api/proxy/test -> 403
        r_ssrf = client.post("/api/proxy/test", json={"url": "http://169.254.169.254/latest/meta-data/"})
        assert r_ssrf.status_code == 403

        # ثبت گزارش عیب‌یابی -> بدون نشت UUID
        r_diag = client.post("/api/diagnostics/flush")
        assert r_diag.status_code == 200
        diag_json = (cfg.storage_root / "DGS_Logs" / "latest_diagnostics.json").read_text(encoding="utf-8")
        assert FAKE_UUID not in diag_json
        assert '"proxy_module"' in diag_json

        # خاموش‌کردن با تاگل
        r_off = client.post("/api/proxy/toggle", json={"enabled": False})
        assert r_off.status_code == 200
        assert r_off.json()["state"]["running"] is False

        # پاک‌کردن بدون تأیید درون‌خطی -> 400
        assert client.post("/api/proxy/clear", json={"confirmed": False}).status_code == 400

        # پاک‌کردن با تأیید درون‌خطی -> 200
        r_clr = client.post("/api/proxy/clear", json={"confirmed": True})
        assert r_clr.status_code == 200
        assert r_clr.json()["state"]["configured"] is False
