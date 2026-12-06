"""
مدیریت اختیاری پروکسی خروجی برای DGS (خاموش به‌صورت پیش‌فرض).

پشتیبانی از:
  - لینک‌های VLESS (vless://...) با اجرای هسته رسمی Xray-core به‌صورت کلاینت محلی روی 127.0.0.1
  - پروکسی‌های استاندارد http://, https://, socks5://, socks5h://

اصول امنیتی:
  - کانفیگ خام (UUID / نام کاربری / رمز) فقط در حافظه موقت همین جلسه نگهداری می‌شود
    و هرگز در Google Drive، لاگ‌ها، گزارش‌های عیب‌یابی یا خروجی API نمایش/ذخیره نمی‌شود.
  - فایل پیکربندی موقت Xray فقط در local_work_root با مجوز 0600 ایجاد شده و بلافاصله
    پس از خاموش‌کردن تاگل، پاک‌کردن کانفیگ یا خروج سرور حذف می‌گردد.
  - بررسی گواهی TLS همواره سخت‌گیرانه است (verify=True و allowInsecure=False؛ بدون گزینه ناامن).
  - محافظت SSRF هم در لایه DGS (روی هر URL و Redirect) و هم درون قوانین routing هسته Xray
    (مسدودسازی تمام بازه‌های IP خصوصی/داخلی/loopback/link-local/metadata) فعال است.
  - درگاه‌های محلی Xray فقط روی 127.0.0.1 با پورت آزاد تصادفی باز می‌شوند (هرگز 0.0.0.0).
  - هنگام نصب خودکار Xray-core از GitHub Releases رسمی XTLS/Xray-core، هش SHA-256 بررسی می‌شود.
"""

from __future__ import annotations

import atexit
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
import zipfile
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

import httpx

from dgs.config import StorageConfig
from dgs.security import SSRFBlockedError, is_public_ip, validate_public_url
from dgs.utils import redact_proxy_uri, redact_text_secrets, redact_url, tehran_iso_str


XRAY_GITHUB_LATEST_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
ALLOWED_XRAY_DOWNLOAD_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MD_AUTOLINK_RE = re.compile(r"\[([^\[\]\s]+)\]\(https?://[^)\s]+\)")
FORBIDDEN_INTERNAL_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}
FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
PRIVATE_BLOCK_CIDRS = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]
SUPPORTED_VLESS_NETWORKS = {"tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp"}
SUPPORTED_VLESS_SECURITIES = {"tls", "none", "reality"}
ALLOWED_FINGERPRINTS = {
    "",
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
}
USER_AGENT = "DGS-DataGatheringSystem/2.0"


def _mask_secret(val: str, keep_start: int = 4, keep_end: int = 4) -> str:
    if not val:
        return ""
    if len(val) <= keep_start + keep_end + 2:
        return "****"
    return f"{val[:keep_start]}****{val[-keep_end:]}"


def _clean_pasted_uri(raw: str) -> str:
    """پاک‌سازی فضاهای اضافه و لینک‌های Markdown ناخواسته (مثل کپی از چت)."""
    text = (raw or "").strip()
    # حذف کاراکترهای نامرئی bidi/zero-width
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", "", text)
    # اگر کاربر یک لینک Markdown خودکار مانند [example.com](http://example.com) در چت کپی کرده بود
    text = MD_AUTOLINK_RE.sub(r"\1", text)
    # حذف خط جدید داخلی اگر کانفیگ وسط خط شکسته شده باشد
    text = "".join(line.strip() for line in text.splitlines() if line.strip())
    return text


def _is_forbidden_internal_host(host: str, allow_loopback: bool = False) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if allow_loopback and h in {"127.0.0.1", "localhost", "::1"}:
        return False
    if h in FORBIDDEN_INTERNAL_HOSTS or any(h.endswith(s) for s in FORBIDDEN_SUFFIXES):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        if allow_loopback and ip_obj.is_loopback:
            return False
        return not is_public_ip(str(ip_obj))
    except ValueError:
        return False


def _validate_host_no_ssrf(host: str, *, allow_loopback: bool = False, resolve_dns: bool = False) -> None:
    if _is_forbidden_internal_host(host, allow_loopback=allow_loopback):
        raise ValueError(f"آدرس سرور پروکسی ({host}) خصوصی یا داخلی است و برای محافظت SSRF مسدود شد.")
    if resolve_dns:
        try:
            ipaddress.ip_address(host)
            return
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"امکان شناسایی DNS سرور پروکسی ({host}) وجود نداشت: {exc}") from exc
        for info in infos:
            ip_str = info[4][0]
            if "%" in ip_str:
                ip_str = ip_str.split("%", 1)[0]
            if allow_loopback:
                try:
                    if ipaddress.ip_address(ip_str).is_loopback:
                        continue
                except ValueError:
                    pass
            if not is_public_ip(ip_str):
                raise ValueError(
                    f"سرور پروکسی ({host}) به آدرس غیرعمومی ({ip_str}) نگاشت شد و مسدود گردید."
                )


def _find_free_loopback_port(exclude: set[int] | None = None) -> int:
    excl = exclude or set()
    for _ in range(30):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            if port not in excl:
                return port
    raise RuntimeError("پورت آزاد محلی روی 127.0.0.1 پیدا نشد.")


def _parse_sha256_from_dgst(text: str) -> str | None:
    for pattern in (
        r"SHA2-256\s*=\s*([0-9a-fA-F]{64})",
        r"SHA256\s*=\s*([0-9a-fA-F]{64})",
        r"SHA256\([^)]*\)\s*=\s*([0-9a-fA-F]{64})",
        r"\b([0-9a-fA-F]{64})\b",
    ):
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            return m.group(1).lower()
    return None


@dataclass(frozen=True)
class ParsedVless:
    uuid: str
    address: str
    port: int
    encryption: str
    network: str
    security: str
    sni: str
    host_header: str
    path: str
    fingerprint: str
    alpn: tuple[str, ...]
    flow: str
    service_name: str
    pbk: str
    sid: str
    spx: str
    remark: str
    stripped_insecure_flag: bool = False

    def safe_dict(self) -> dict[str, Any]:
        return {
            "kind": "vless",
            "protocol": "VLESS",
            "address": self.address,
            "port": self.port,
            "network": self.network,
            "security": self.security,
            "sni": self.sni or self.address,
            "host": self.host_header or "",
            "path": self.path or "/",
            "fingerprint": self.fingerprint or "پیش‌فرض",
            "alpn": list(self.alpn),
            "uuid_masked": _mask_secret(self.uuid, 4, 4),
            "remark": self.remark,
            "tls_strict": True,
            "stripped_insecure_flag": self.stripped_insecure_flag,
        }

    def safe_label(self) -> str:
        sni_part = f" · sni={self.sni}" if self.sni else ""
        return f"VLESS ({self.network.upper()}+{self.security.upper()}) {self.address}:{self.port}{sni_part}"

    def safe_log_label(self) -> str:
        """برچسب کاملاً ناشناس برای فایل‌های لاگ Drive (بدون IP، SNI یا UUID)."""
        return f"VLESS ({self.network.upper()}+{self.security.upper()})"


@dataclass(frozen=True)
class ParsedStandardProxy:
    scheme: str
    host: str
    port: int
    has_auth: bool
    raw_url: str

    def safe_dict(self) -> dict[str, Any]:
        return {
            "kind": "standard",
            "protocol": self.scheme.upper(),
            "address": self.host,
            "port": self.port,
            "network": "direct",
            "security": "tls" if self.scheme == "https" else "standard",
            "has_auth": self.has_auth,
            "tls_strict": True,
        }

    def safe_label(self) -> str:
        auth_txt = " (احراز هویت)" if self.has_auth else ""
        return f"{self.scheme.upper()} {self.host}:{self.port}{auth_txt}"

    def safe_log_label(self) -> str:
        """برچسب کاملاً ناشناس برای فایل‌های لاگ Drive (بدون آدرس یا رمز)."""
        return f"{self.scheme.upper()} proxy"


def parse_vless_uri(raw_uri: str) -> ParsedVless:
    """پارس و اعتبارسنجی امن لینک vless://... با مسدودسازی SSRF و allowInsecure."""
    cleaned = _clean_pasted_uri(raw_uri)
    if not cleaned.lower().startswith("vless://"):
        raise ValueError("فرمت لینک VLESS نامعتبر است (باید با vless:// شروع شود).")
    if any(c in cleaned for c in ("\r", "\n", "\x00")):
        raise ValueError("لینک VLESS حاوی کاراکتر کنترلی غیرمجاز است.")

    parts = urlsplit(cleaned)
    uuid = unquote(parts.username or "").strip()
    if not UUID_RE.fullmatch(uuid):
        raise ValueError("شناسه UUID در لینک VLESS معتبر نیست.")

    address = (parts.hostname or "").strip()
    if not address:
        raise ValueError("آدرس سرور (host/IP) در لینک VLESS مشخص نشده است.")
    try:
        port = int(parts.port or 0)
    except ValueError as exc:
        raise ValueError("پورت سرور VLESS نامعتبر است.") from exc
    if not (1 <= port <= 65535):
        raise ValueError("پورت سرور VLESS باید بین ۱ تا ۶۵۵۳۵ باشد.")

    _validate_host_no_ssrf(address, allow_loopback=False, resolve_dns=False)

    params: dict[str, str] = {}
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        params[k.strip().lower()] = v.strip()

    network = (params.get("type") or params.get("net") or "tcp").lower()
    if network == "websocket":
        network = "ws"
    if network not in SUPPORTED_VLESS_NETWORKS:
        raise ValueError(f"نوع انتقال VLESS ({network}) پشتیبانی نمی‌شود. مجاز: ws, tcp, raw, grpc, httpupgrade, xhttp")

    security = (params.get("security") or "none").lower()
    if security not in SUPPORTED_VLESS_SECURITIES:
        raise ValueError(f"نوع امنیت VLESS ({security}) پشتیبانی نمی‌شود. مجاز: tls, reality, none")

    encryption = (params.get("encryption") or "none").strip() or "none"
    sni = params.get("sni") or params.get("servername") or ""
    host_header = params.get("host") or ""
    raw_path = params.get("path") or "/"
    path = unquote(raw_path) if "%" in raw_path else raw_path
    if not path.startswith("/"):
        path = "/" + path

    fingerprint = (params.get("fp") or "").lower()
    if fingerprint not in ALLOWED_FINGERPRINTS:
        # رد مقادیر ناشناخته/ناامن مثل unsafe و hellogolang
        raise ValueError(f"مقدار fingerprint ({fingerprint}) در لینک VLESS مجاز نیست.")

    alpn_raw = params.get("alpn") or ""
    alpn = tuple(a.strip() for a in alpn_raw.split(",") if a.strip())
    flow = params.get("flow") or ""
    service_name = params.get("servicename") or ""
    pbk = params.get("pbk") or ""
    sid = params.get("sid") or ""
    spx = params.get("spx") or ""

    if security == "reality" and not pbk:
        raise ValueError("برای VLESS Reality مقدار کلید عمومی (pbk) الزامی است.")

    # هرگونه درخواست غیرفعال‌سازی بررسی گواهی TLS را خنثی می‌کنیم (allowInsecure همیشه False!)
    stripped_insecure = params.get("allowinsecure", "").lower() in {"1", "true", "yes"} or params.get(
        "insecure", ""
    ).lower() in {"1", "true", "yes"}

    remark = unquote(parts.fragment or "").strip()[:80]
    if sni and any(c in sni for c in (" ", "/", "\\", "\r", "\n")):
        raise ValueError("مقدار SNI در لینک VLESS نامعتبر است.")
    if host_header and any(c in host_header for c in (" ", "/", "\\", "\r", "\n")):
        raise ValueError("مقدار Host در لینک VLESS نامعتبر است.")

    return ParsedVless(
        uuid=uuid,
        address=address,
        port=port,
        encryption=encryption,
        network=network,
        security=security,
        sni=sni or (host_header if security == "tls" else ""),
        host_header=host_header,
        path=path,
        fingerprint=fingerprint,
        alpn=alpn,
        flow=flow,
        service_name=service_name,
        pbk=pbk,
        sid=sid,
        spx=spx,
        remark=remark,
        stripped_insecure_flag=stripped_insecure,
    )


def parse_proxy_uri(raw_uri: str) -> ParsedVless | ParsedStandardProxy:
    """پارس لینک vless:// یا پروکسی استاندارد http/https/socks5/socks5h."""
    cleaned = _clean_pasted_uri(raw_uri)
    if not cleaned:
        raise ValueError("کانفیگ پروکسی خالی است.")
    low = cleaned.lower()
    if low.startswith("vless://"):
        return parse_vless_uri(cleaned)

    parts = urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError(
            "پروتکل پشتیبانی نمی‌شود. فرمت‌های مجاز: vless:// ، http:// ، https:// ، socks5:// ، socks5h://"
        )
    host = (parts.hostname or "").strip()
    if not host:
        raise ValueError("آدرس سرور پروکسی وارد نشده است.")
    try:
        port = int(parts.port or 0)
    except ValueError as exc:
        raise ValueError("پورت پروکسی نامعتبر است.") from exc
    if not (1 <= port <= 65535):
        raise ValueError("پورت پروکسی باید بین ۱ تا ۶۵۵۳۵ باشد.")

    # برای پروکسی استاندارد، loopback محلی (مثلاً کلاینت روی همان دستگاه) مجاز است اما IP متادیتا/خصوصی دیگر مسدود می‌شود
    _validate_host_no_ssrf(host, allow_loopback=True, resolve_dns=False)
    has_auth = bool(parts.username or parts.password)
    return ParsedStandardProxy(
        scheme=scheme,
        host=host,
        port=port,
        has_auth=has_auth,
        raw_url=cleaned,
    )


def build_xray_config(parsed: ParsedVless, http_port: int, socks_port: int) -> dict[str, Any]:
    """
    تولید پیکربندی JSON امن برای Xray-core (سازگار با Xray v24/v25/v26):
    - Inbound فقط روی 127.0.0.1
    - allowInsecure همواره False
    - مسدودسازی تمام رنج‌های IP خصوصی/داخلی/متادیتا با blackhole (ضد SSRF)
    """
    user_obj: dict[str, Any] = {
        "id": parsed.uuid,
        "encryption": parsed.encryption or "none",
    }
    if parsed.flow:
        user_obj["flow"] = parsed.flow

    stream: dict[str, Any] = {
        "network": parsed.network,
        "security": parsed.security,
    }

    if parsed.security == "tls":
        tls_cfg: dict[str, Any] = {
            "serverName": parsed.sni or parsed.address,
            "allowInsecure": False,  # همیشه سخت‌گیرانه؛ هرگز قابل غیرفعال‌سازی نیست
        }
        if parsed.fingerprint:
            tls_cfg["fingerprint"] = parsed.fingerprint
        if parsed.alpn:
            tls_cfg["alpn"] = list(parsed.alpn)
        stream["tlsSettings"] = tls_cfg
    elif parsed.security == "reality":
        reality_cfg: dict[str, Any] = {
            "serverName": parsed.sni or parsed.address,
            "fingerprint": parsed.fingerprint or "chrome",
            "publicKey": parsed.pbk,
            "shortId": parsed.sid,
        }
        if parsed.spx:
            reality_cfg["spiderX"] = parsed.spx
        stream["realitySettings"] = reality_cfg

    if parsed.network == "ws":
        ws_cfg: dict[str, Any] = {"path": parsed.path or "/"}
        ws_host = parsed.host_header or parsed.sni
        if ws_host:
            ws_cfg["host"] = ws_host
        stream["wsSettings"] = ws_cfg
    elif parsed.network == "httpupgrade":
        hu_cfg: dict[str, Any] = {"path": parsed.path or "/"}
        hu_host = parsed.host_header or parsed.sni
        if hu_host:
            hu_cfg["host"] = hu_host
        stream["httpupgradeSettings"] = hu_cfg
    elif parsed.network == "xhttp":
        xh_cfg: dict[str, Any] = {"path": parsed.path or "/"}
        xh_host = parsed.host_header or parsed.sni
        if xh_host:
            xh_cfg["host"] = xh_host
        stream["xhttpSettings"] = xh_cfg
    elif parsed.network == "grpc":
        stream["grpcSettings"] = {"serviceName": parsed.service_name or ""}

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "dgs-local-http",
                "listen": "127.0.0.1",
                "port": int(http_port),
                "protocol": "http",
                "settings": {"allowTransparent": False},
            },
            {
                "tag": "dgs-local-socks",
                "listen": "127.0.0.1",
                "port": int(socks_port),
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            },
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": parsed.address,
                            "port": int(parsed.port),
                            "users": [user_obj],
                        }
                    ]
                },
                "streamSettings": stream,
            },
            {
                "tag": "block",
                "protocol": "blackhole",
                "settings": {},
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "ip": list(PRIVATE_BLOCK_CIDRS),
                    "outboundTag": "block",
                },
                {
                    "type": "field",
                    "domain": [
                        "full:localhost",
                        "domain:localhost",
                        "domain:local",
                        "domain:internal",
                        "domain:home.arpa",
                        "full:metadata.google.internal",
                    ],
                    "outboundTag": "block",
                },
            ],
        },
    }


class ProxyManager:
    """مدیریت چرخه عمر پروکسی اختیاری در حافظه (خاموش به‌صورت پیش‌فرض)."""

    def __init__(
        self,
        config: StorageConfig,
        diagnostics: Any = None,
        ssrf_validator: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.config = config
        self.diagnostics = diagnostics
        self._ssrf_validator = ssrf_validator or validate_public_url
        self._lock = threading.RLock()

        self._bin_dir = config.local_work_root / "bin"
        self._managed_xray_path = self._bin_dir / ("xray.exe" if os.name == "nt" else "xray")
        self._runtime_cfg_path = config.local_work_root / "xray_runtime.json"

        self._parsed: ParsedVless | ParsedStandardProxy | None = None
        self._enabled: bool = False
        self._apply_to_links: bool = True
        self._installing_xray: bool = False

        self._proc: subprocess.Popen[str] | None = None
        self._http_port: int | None = None
        self._socks_port: int | None = None
        self._proc_logs: deque[str] = deque(maxlen=60)

        self._last_error: str | None = None
        self._last_test: dict[str, Any] | None = None
        self._status_text: str = "خاموش — تمام درخواست‌ها به‌صورت مستقیم ارسال می‌شوند."
        self._cached_xray_ver_key: tuple[str, float] | None = None
        self._cached_xray_ver: str | None = None

        atexit.register(self.shutdown)

    def _log(self, message: str, level: str = "INFO") -> None:
        safe = redact_text_secrets(message)
        if self.diagnostics is not None:
            try:
                self.diagnostics.record_event("proxy", level, safe)
            except Exception:
                pass

    # ---------- مدیریت هسته Xray-core ----------

    def find_xray_binary(self) -> Path | None:
        env_path = os.environ.get("DGS_XRAY_PATH", "").strip()
        if env_path:
            p = Path(env_path).expanduser()
            if p.exists() and p.is_file():
                return p
        if self._managed_xray_path.exists() and self._managed_xray_path.is_file():
            return self._managed_xray_path
        if self.config.in_colab:
            legacy_bin = Path("/content/dgs_work/bin/xray")
            if legacy_bin.exists() and legacy_bin.is_file():
                return legacy_bin
        found = shutil.which("xray")
        if found:
            return Path(found)
        return None

    def get_xray_version(self, binary: Path | None = None) -> str | None:
        b = binary or self.find_xray_binary()
        if not b:
            return None
        try:
            st = b.stat()
            cache_key = (str(b), float(st.st_mtime))
        except OSError:
            return None
        with self._lock:
            if self._cached_xray_ver_key == cache_key:
                return self._cached_xray_ver
        try:
            out = subprocess.check_output([str(b), "version"], stderr=subprocess.STDOUT, timeout=5)
            lines = out.decode("utf-8", errors="ignore").splitlines()
            first = lines[0].strip()[:80] if lines else None
        except Exception:
            first = None
        with self._lock:
            self._cached_xray_ver_key = cache_key
            self._cached_xray_ver = first
        return first

    @staticmethod
    def _select_xray_asset_name() -> str:
        sys_name = platform.system().lower()
        arch = platform.machine().lower()
        if sys_name == "linux":
            if arch in {"x86_64", "amd64"}:
                return "Xray-linux-64.zip"
            if arch in {"aarch64", "arm64"}:
                return "Xray-linux-arm64-v8a.zip"
        elif sys_name == "darwin":
            if arch in {"arm64", "aarch64"}:
                return "Xray-macos-arm64-v8a.zip"
            if arch in {"x86_64", "amd64"}:
                return "Xray-macos-64.zip"
        elif sys_name == "windows" and arch in {"x86_64", "amd64"}:
            return "Xray-windows-64.zip"
        raise RuntimeError(
            f"نصب خودکار Xray برای این سیستم‌عامل/معماری ({sys_name}/{arch}) پشتیبانی نمی‌شود؛ "
            "مسیر فایل xray را در متغیر محیطی DGS_XRAY_PATH قرار دهید."
        )

    def ensure_xray_binary(self) -> Path:
        """بررسی وجود هسته Xray و در صورت نبود، دانلود رسمی از XTLS/Xray-core با بررسی SHA-256."""
        existing = self.find_xray_binary()
        if existing:
            return existing

        with self._lock:
            if self._installing_xray:
                raise RuntimeError("نصب هسته Xray هم‌اکنون در حال انجام است؛ چند ثانیه صبر کنید.")
            self._installing_xray = True
            self._status_text = "در حال دریافت و بررسی اصالت (SHA-256) هسته رسمی Xray-core ..."
            self._last_error = None

        asset_name = self._select_xray_asset_name()
        dgst_name = asset_name + ".dgst"
        self._bin_dir.mkdir(parents=True, exist_ok=True)
        zip_path = self._bin_dir / (asset_name + ".download")
        tmp_bin = self._bin_dir / (self._managed_xray_path.name + ".tmp")

        try:
            self._log(f"Downloading official Xray-core asset: {asset_name}", "INFO")
            with httpx.Client(
                verify=True,
                follow_redirects=True,
                timeout=httpx.Timeout(120.0, connect=20.0),
                headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
            ) as client:
                rel_resp = client.get(XRAY_GITHUB_LATEST_API)
                rel_resp.raise_for_status()
                release = rel_resp.json()
                tag = str(release.get("tag_name") or "unknown")
                assets = release.get("assets") or []

                target_asset = next((a for a in assets if a.get("name") == asset_name), None)
                dgst_asset = next((a for a in assets if a.get("name") == dgst_name), None)
                if not target_asset:
                    raise RuntimeError(f"فایل {asset_name} در آخرین انتشار رسمی Xray ({tag}) پیدا نشد.")

                dl_url = str(target_asset.get("browser_download_url") or "")
                dl_host = (urlsplit(dl_url).hostname or "").lower()
                if urlsplit(dl_url).scheme != "https" or dl_host not in ALLOWED_XRAY_DOWNLOAD_HOSTS:
                    raise RuntimeError("نشانی دانلود Xray خارج از دامنه رسمی GitHub است و رد شد.")

                # استخراج SHA-256 مورد انتظار (اولویت با فیلد digest رسمی GitHub API، سپس فایل .dgst)
                expected_sha256: str | None = None
                api_digest = str(target_asset.get("digest") or "").strip().lower()
                if api_digest.startswith("sha256:") and len(api_digest) == 71:
                    expected_sha256 = api_digest.split(":", 1)[1]
                elif dgst_asset and dgst_asset.get("browser_download_url"):
                    dgst_url = str(dgst_asset["browser_download_url"])
                    if urlsplit(dgst_url).scheme == "https" and (urlsplit(dgst_url).hostname or "").lower() in ALLOWED_XRAY_DOWNLOAD_HOSTS:
                        dgst_resp = client.get(dgst_url)
                        dgst_resp.raise_for_status()
                        expected_sha256 = _parse_sha256_from_dgst(dgst_resp.text)

                if not expected_sha256:
                    raise RuntimeError("امضای SHA-256 رسمی برای بررسی اصالت Xray یافت نشد؛ نصب متوقف شد.")

                hasher = hashlib.sha256()
                total_bytes = 0
                max_zip_bytes = 80 * 1024 * 1024
                with client.stream("GET", dl_url) as resp:
                    resp.raise_for_status()
                    with zip_path.open("wb") as fh:
                        for chunk in resp.iter_bytes(chunk_size=131072):
                            if not chunk:
                                continue
                            total_bytes += len(chunk)
                            if total_bytes > max_zip_bytes:
                                raise RuntimeError("حجم بسته دانلودی Xray بیش از حد مجاز بود.")
                            hasher.update(chunk)
                            fh.write(chunk)

                actual_sha256 = hasher.hexdigest().lower()
                if actual_sha256 != expected_sha256:
                    raise RuntimeError("عدم تطابق SHA-256 بسته Xray-core! فایل حذف شد و اجرا نگردید.")

            # استخراج امن فقط فایل اجرایی xray (بدون Zip-Slip)
            target_member = "xray.exe" if os.name == "nt" else "xray"
            with zipfile.ZipFile(zip_path, "r") as zf:
                member = next(
                    (
                        info
                        for info in zf.infolist()
                        if not info.is_dir() and Path(info.filename).name.lower() == target_member
                    ),
                    None,
                )
                if member is None:
                    raise RuntimeError("فایل اجرایی xray داخل آرشیو رسمی یافت نشد.")
                with zf.open(member, "r") as src, tmp_bin.open("wb") as dst:
                    shutil.copyfileobj(src, dst)

            os.chmod(tmp_bin, 0o755)
            os.replace(tmp_bin, self._managed_xray_path)
            self._log(f"Xray-core {tag} installed & SHA-256 verified at {self._managed_xray_path}", "OK")
            return self._managed_xray_path
        except Exception as exc:
            err = redact_text_secrets(f"نصب هسته Xray ناموفق بود: {exc}")
            with self._lock:
                self._last_error = err
                self._status_text = err
            self._log(err, "ERROR")
            raise RuntimeError(err) from exc
        finally:
            zip_path.unlink(missing_ok=True)
            tmp_bin.unlink(missing_ok=True)
            with self._lock:
                self._installing_xray = False

    # ---------- مدیریت پروسس محلی Xray ----------

    def _stop_xray_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._http_port = None
        self._socks_port = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:
                pass
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass
        # حذف فوری فایل کانفیگ موقت حاوی UUID از دیسک محلی
        try:
            self._runtime_cfg_path.unlink(missing_ok=True)
        except OSError:
            pass

    def _pump_xray_output(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                line = redact_text_secrets(raw_line.strip())
                if line:
                    with self._lock:
                        self._proc_logs.append(line[:260])
        except Exception:
            pass

    @staticmethod
    def _wait_for_loopback_port(port: int, proc: subprocess.Popen[str], timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def _start_xray(self, parsed: ParsedVless, auto_install: bool = True) -> None:
        # بررسی DNS سرور VLESS برای اطمینان از عدم نگاشت به IP داخلی/خصوصی
        _validate_host_no_ssrf(parsed.address, allow_loopback=False, resolve_dns=True)

        xray_bin = self.find_xray_binary()
        if xray_bin is None:
            if not auto_install:
                raise RuntimeError("هسته Xray نصب نیست؛ ابتدا دکمه «بررسی / نصب خودکار Xray» را بزنید.")
            xray_bin = self.ensure_xray_binary()

        http_port = _find_free_loopback_port()
        socks_port = _find_free_loopback_port(exclude={http_port})
        cfg_obj = build_xray_config(parsed, http_port=http_port, socks_port=socks_port)
        cfg_text = json.dumps(cfg_obj, ensure_ascii=False, indent=2)

        with self._lock:
            self._stop_xray_locked()
            self._proc_logs.clear()
            self._runtime_cfg_path.parent.mkdir(parents=True, exist_ok=True)
            # ساخت فایل با مجوز 0600 (فقط کاربر جاری)
            fd = os.open(
                str(self._runtime_cfg_path),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                0o600,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(cfg_text)

            proc = subprocess.Popen(
                [str(xray_bin), "run", "-c", str(self._runtime_cfg_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self._proc = proc
            self._http_port = http_port
            self._socks_port = socks_port
            threading.Thread(
                target=self._pump_xray_output,
                args=(proc,),
                daemon=True,
                name="dgs-xray-log",
            ).start()

        if not self._wait_for_loopback_port(http_port, proc, timeout=8.0):
            time.sleep(0.15)
            with self._lock:
                tail = " | ".join(list(self._proc_logs)[-4:])
                self._stop_xray_locked()
            detail = f" ({tail})" if tail else ""
            raise RuntimeError(redact_text_secrets(f"هسته Xray روی درگاه محلی بالا نیامد{detail}."))

        self._log(f"Xray started on 127.0.0.1:{http_port} -> {parsed.safe_log_label()}", "OK")

    # ---------- عملیات اصلی عمومی ----------

    def configure(
        self,
        raw_uri: str,
        apply_to_links: bool = True,
        enable: bool = False,
        auto_install_xray: bool = True,
    ) -> dict[str, Any]:
        """ثبت کانفیگ در حافظه موقت (بدون ذخیره روی Drive/لاگ) و در صورت درخواست فعال‌سازی."""
        parsed = parse_proxy_uri(raw_uri)
        with self._lock:
            was_enabled = self._enabled
            self._stop_xray_locked()
            self._parsed = parsed
            self._apply_to_links = bool(apply_to_links)
            self._enabled = False
            self._last_error = None
            self._last_test = None
            note_tls = (
                " (پرچم ناامن allowInsecure برای امنیت TLS نادیده گرفته شد.)"
                if isinstance(parsed, ParsedVless) and parsed.stripped_insecure_flag
                else ""
            )
            self._status_text = f"کانفیگ ذخیره شد (خاموش): {parsed.safe_label()}{note_tls}"

        self._log(f"Proxy configured in memory: {parsed.safe_log_label()}", "INFO")

        if enable or was_enabled:
            return self.set_enabled(True, apply_to_links=apply_to_links, auto_install_xray=auto_install_xray)

        return {
            "message": f"کانفیگ {parsed.safe_label()} فقط در حافظه این جلسه ذخیره شد (فعلاً خاموش است).",
            "state": self.snapshot(),
        }

    def set_enabled(
        self,
        enabled: bool,
        apply_to_links: bool | None = None,
        auto_install_xray: bool = True,
    ) -> dict[str, Any]:
        """روشن یا خاموش کردن کلید تاگل پروکسی."""
        with self._lock:
            if apply_to_links is not None:
                self._apply_to_links = bool(apply_to_links)
            parsed = self._parsed

        if not enabled:
            with self._lock:
                self._stop_xray_locked()
                self._enabled = False
                self._last_error = None
                self._status_text = (
                    f"خاموش — اتصال مستقیم فعال است (کانفیگ ذخیره‌شده: {parsed.safe_label()})."
                    if parsed
                    else "خاموش — تمام درخواست‌ها به‌صورت مستقیم ارسال می‌شوند."
                )
            self._log("Proxy disabled by user toggle; direct connection restored.", "INFO")
            return {"message": "پروکسی خاموش شد؛ تمام دانلودها از اتصال مستقیم انجام می‌شوند.", "state": self.snapshot()}

        if parsed is None:
            raise ValueError("ابتدا یک کانفیگ پروکسی (vless:// یا http/socks5) وارد و ذخیره کنید.")

        if isinstance(parsed, ParsedVless):
            try:
                self._start_xray(parsed, auto_install=auto_install_xray)
            except Exception as exc:
                err = redact_text_secrets(str(exc))
                with self._lock:
                    self._enabled = False
                    self._last_error = err
                    self._status_text = f"خطا در فعال‌سازی: {err}"
                self._log(f"Proxy enable failed: {err}", "ERROR")
                raise RuntimeError(err) from exc
        else:
            # بررسی اینکه برای socks5 بسته socksio نصب باشد
            if parsed.scheme.startswith("socks"):
                try:
                    import socksio  # type: ignore  # noqa: F401
                except Exception as exc:
                    raise RuntimeError(
                        "برای پروکسی SOCKS5 بسته socksio لازم است (pip install 'httpx[socks]')."
                    ) from exc

        with self._lock:
            self._enabled = True
            self._last_error = None
            scope_txt = "فعال برای تحلیل و دانلود لینک‌ها" if self._apply_to_links else "روشن (اعمال روی لینک‌ها غیرفعال)"
            self._status_text = f"پروکسی فعال است — {parsed.safe_label()} ({scope_txt})."

        self._log(f"Proxy enabled: {parsed.safe_log_label()} (apply_to_links={self._apply_to_links})", "OK")
        return {"message": f"پروکسی فعال شد: {parsed.safe_label()}", "state": self.snapshot()}

    def clear_config(self) -> dict[str, Any]:
        """خاموش‌کردن و پاک‌کردن کامل کانفیگ از حافظه و حذف فایل موقت Xray."""
        with self._lock:
            self._stop_xray_locked()
            self._parsed = None
            self._enabled = False
            self._last_error = None
            self._last_test = None
            self._proc_logs.clear()
            self._status_text = "خاموش — کانفیگ پاک شد و اتصال مستقیم برقرار است."
        self._log("Proxy configuration cleared from memory.", "WARN")
        return {"message": "کانفیگ پروکسی به‌طور کامل از حافظه پاک شد.", "state": self.snapshot()}

    def is_running(self) -> bool:
        with self._lock:
            if not self._enabled or self._parsed is None:
                return False
            if isinstance(self._parsed, ParsedStandardProxy):
                return True
            return self._proc is not None and self._proc.poll() is None and self._http_port is not None

    def get_httpx_proxy_for_links(self) -> str | None:
        """نشانی پروکسی داخلی برای پاس دادن به httpx.Client(proxy=...) یا None برای اتصال مستقیم."""
        with self._lock:
            if not self._enabled or not self._apply_to_links or self._parsed is None:
                return None
            if isinstance(self._parsed, ParsedStandardProxy):
                return self._parsed.raw_url
            if self._proc is not None and self._proc.poll() is None and self._http_port is not None:
                return f"http://127.0.0.1:{self._http_port}"
            # پروسس Xray به‌طور غیرمنتظره متوقف شده است
            if self._enabled:
                self._enabled = False
                tail = " | ".join(list(self._proc_logs)[-3:])
                self._last_error = redact_text_secrets(
                    f"هسته Xray به‌طور غیرمنتظره متوقف شد{f' ({tail})' if tail else ''}."
                )
                self._status_text = f"خطا: {self._last_error}"
                self._stop_xray_locked()
            return None

    def active_label(self) -> str:
        with self._lock:
            if self._parsed is None:
                return ""
            return self._parsed.safe_label()

    def active_log_label(self) -> str:
        with self._lock:
            if self._parsed is None:
                return ""
            return self._parsed.safe_log_label()

    def test_connection(
        self,
        test_url: str = "https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf",
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """تست امن اتصال به یک نشانی عمومی از طریق پروکسی فعال (با SSRF و verify=True)."""
        url = (test_url or "").strip()
        if not url:
            url = "https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf"
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError("نشانی تست باید با http:// یا https:// شروع شود.")

        tout = max(5.0, min(45.0, float(timeout)))
        self._ssrf_validator(url)

        with self._lock:
            if not self._enabled or self._parsed is None:
                raise RuntimeError("پروکسی خاموش است؛ ابتدا تاگل پروکسی را روشن کنید و سپس تست بگیرید.")
            if isinstance(self._parsed, ParsedStandardProxy):
                proxy_url = self._parsed.raw_url
            elif self._proc is not None and self._proc.poll() is None and self._http_port is not None:
                proxy_url = f"http://127.0.0.1:{self._http_port}"
            else:
                raise RuntimeError("هسته Xray فعال نیست؛ یک بار تاگل پروکسی را خاموش و روشن کنید.")
            via_label = self._parsed.safe_label()

        t0 = time.monotonic()
        safe_target = redact_url(url)
        try:
            current = url
            seen: set[str] = set()
            status_code = None
            content_type = ""
            redirects = 0
            with httpx.Client(
                proxy=proxy_url,
                verify=True,
                follow_redirects=False,
                timeout=httpx.Timeout(tout, connect=min(tout, 10.0)),
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
                http2=False,
            ) as client:
                while True:
                    self._ssrf_validator(current)
                    if current in seen:
                        raise RuntimeError("حلقه بی‌پایان Redirect.")
                    seen.add(current)
                    resp = client.head(current)
                    if resp.status_code in {405, 501, 400}:
                        with client.stream("GET", current, headers={"Range": "bytes=0-255"}) as gr:
                            status_code = int(gr.status_code)
                            content_type = (gr.headers.get("content-type") or "").split(";", 1)[0].strip()
                            loc = gr.headers.get("location")
                    else:
                        status_code = int(resp.status_code)
                        content_type = (resp.headers.get("content-type") or "").split(";", 1)[0].strip()
                        loc = resp.headers.get("location")

                    if status_code in {301, 302, 303, 307, 308} and loc:
                        if redirects >= 5:
                            break
                        current = urljoin(current, loc.strip())
                        redirects += 1
                        continue
                    break

            elapsed_ms = int((time.monotonic() - t0) * 1000)
            ok = status_code is not None and 200 <= status_code < 400
            result = {
                "ok": ok,
                "tested_at": tehran_iso_str(),
                "url_safe": safe_target,
                "status_code": status_code,
                "content_type": content_type,
                "redirects": redirects,
                "elapsed_ms": elapsed_ms,
                "via": via_label,
                "message": (
                    f"اتصال از طریق پروکسی موفق بود (HTTP {status_code} در {elapsed_ms} میلی‌ثانیه)."
                    if ok
                    else f"سرور از طریق پروکسی پاسخ داد اما کد HTTP {status_code} برگشت ({elapsed_ms} میلی‌ثانیه)."
                ),
            }
            with self._lock:
                self._last_test = result
                self._last_error = None if ok else result["message"]
            self._log(
                f"Proxy test {'OK' if ok else 'WARN'}: {safe_target} -> HTTP {status_code} ({elapsed_ms}ms)",
                "OK" if ok else "WARN",
            )
            return result
        except SSRFBlockedError:
            raise
        except Exception as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            err_msg = redact_text_secrets(f"{type(exc).__name__}: {exc}")
            result = {
                "ok": False,
                "tested_at": tehran_iso_str(),
                "url_safe": safe_target,
                "status_code": None,
                "content_type": "",
                "redirects": 0,
                "elapsed_ms": elapsed_ms,
                "via": via_label,
                "message": f"تست اتصال از طریق پروکسی ناموفق بود ({elapsed_ms}ms): {err_msg}",
            }
            with self._lock:
                self._last_test = result
                self._last_error = result["message"]
            self._log(f"Proxy test FAILED: {safe_target} -> {err_msg}", "ERROR")
            return result

    def snapshot(self) -> dict[str, Any]:
        """نمای لحظه‌ای کاملاً سانسورشده (هرگز UUID، رمز یا کانفیگ خام را برنمی‌گرداند)."""
        xray_bin = self.find_xray_binary()
        with self._lock:
            running = False
            if self._enabled and self._parsed is not None:
                if isinstance(self._parsed, ParsedStandardProxy):
                    running = True
                else:
                    running = self._proc is not None and self._proc.poll() is None and self._http_port is not None
                    if not running and self._proc is not None:
                        # همگام‌سازی وضعیت اگر پروسس خارج شده باشد
                        self._enabled = False
                        tail = " | ".join(list(self._proc_logs)[-3:])
                        self._last_error = redact_text_secrets(
                            f"هسته Xray متوقف شد{f' ({tail})' if tail else ''}."
                        )
                        self._status_text = f"خطا: {self._last_error}"
                        self._stop_xray_locked()

            return {
                "configured": self._parsed is not None,
                "enabled": bool(self._enabled),
                "running": bool(running),
                "apply_to_links": bool(self._apply_to_links),
                "active_for_links": bool(running and self._apply_to_links),
                "kind": ("vless" if isinstance(self._parsed, ParsedVless) else ("standard" if self._parsed else None)),
                "label_safe": self._parsed.safe_label() if self._parsed else "",
                "parsed_safe": self._parsed.safe_dict() if self._parsed else None,
                "local_endpoint": f"127.0.0.1:{self._http_port}" if (running and self._http_port) else None,
                "xray_available": xray_bin is not None,
                "xray_installing": bool(self._installing_xray),
                "xray_version": self.get_xray_version(xray_bin) if xray_bin is not None else None,
                "status_text": self._status_text,
                "last_error": self._last_error,
                "last_test": dict(self._last_test) if self._last_test else None,
                "recent_xray_logs": [redact_proxy_uri(x) if "://" in x else redact_text_secrets(x) for x in list(self._proc_logs)[-15:]],
            }

    def shutdown(self) -> None:
        with self._lock:
            self._stop_xray_locked()
            self._enabled = False
