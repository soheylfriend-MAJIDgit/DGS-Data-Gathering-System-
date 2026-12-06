"""محافظت امنیتی در برابر SSRF، پروتکل‌های غیرمجاز و آدرس‌های داخلی/خصوصی."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


ALLOWED_SCHEMES = {"http", "https"}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)

EXTRA_BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),     # CGNAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local & Cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),      # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),       # Multicast
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved
)


class SSRFBlockedError(ValueError):
    """خطای مسدودسازی امنیتی آدرس (SSRF / IP خصوصی / پروتکل غیرمجاز)."""


class DNSResolutionError(RuntimeError):
    """خطای عدم امکان تبدیل نام دامنه (DNS)."""


def _check_ipv4(ip: ipaddress.IPv4Address) -> bool:
    """بررسی عمومی‌بودن (Public) یک IPv4."""
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    for net in EXTRA_BLOCKED_V4_NETWORKS:
        if ip in net:
            return False
    return True


def is_public_ip(ip_str: str) -> bool:
    """بررسی می‌کند آیا آدرس IP یک IP عمومی و امن برای اتصال خروجی است یا خیر."""
    try:
        # حذف scope-id در IPv6 مثل fe80::1%eth0
        cleaned = ip_str.split("%", 1)[0].strip("[] ")
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv4Address):
        return _check_ipv4(ip)

    # IPv6: بررسی آدرس‌های نگاشت‌شده IPv4 و تونل‌ها
    if ip.ipv4_mapped is not None:
        return _check_ipv4(ip.ipv4_mapped)
    if ip.sixtofour is not None and not _check_ipv4(ip.sixtofour):
        return False
    if ip.teredo is not None:
        server_ip, client_ip = ip.teredo
        if not (_check_ipv4(server_ip) and _check_ipv4(client_ip)):
            return False

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_site_local
        or not ip.is_global
    ):
        return False
    return True


def validate_public_url(url: str) -> list[str]:
    """
    اعتبارسنجی امنیتی URL پیش از هر درخواست شبکه و در هر مرحله Redirect.
    خروجی: فهرست IPهای عمومی حل‌شده.
    در صورت خصوصی/داخلی بودن IP یا پروتکل نامعتبر، SSRFBlockedError پرتاب می‌کند.
    """
    if not url or any(ch in url for ch in ("\r", "\n", "\x00")):
        raise SSRFBlockedError("نشانی URL نامعتبر یا دارای کاراکتر کنترلی است.")

    try:
        parts = urlsplit(url)
    except Exception as exc:
        raise SSRFBlockedError("ساختار نشانی URL نامعتبر است.") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"پروتکل «{scheme or 'نامشخص'}» مجاز نیست؛ فقط HTTP و HTTPS پشتیبانی می‌شود.")

    hostname = (parts.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("نام دامنه یا میزبان در URL مشخص نیست.")

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("شماره پورت URL نامعتبر است.") from exc

    if port < 1 or port > 65535:
        raise SSRFBlockedError("شماره پورت خارج از محدوده مجاز است.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"دسترسی به میزبان داخلی/محلی «{hostname}» مسدود است.")

    # بررسی مستقیم اگر hostname خودش IP literal باشد (از جمله شکل‌های عددی/هگز/IPv6)
    try:
        literal = ipaddress.ip_address(hostname.split("%", 1)[0])
        if not is_public_ip(str(literal)):
            raise SSRFBlockedError(f"اتصال به IP خصوصی یا داخلی ({literal}) مسدود است.")
        return [str(literal)]
    except ValueError:
        pass

    # پشتیبانی از دامنه‌های غیرلاتین (IDN)
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFBlockedError("نام دامنه نامعتبر است.") from exc

    try:
        addrinfos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSResolutionError(f"تبدیل نام دامنه (DNS) ناموفق بود: {hostname}") from exc
    except OSError as exc:
        raise DNSResolutionError(f"خطای شبکه هنگام بررسی DNS برای {hostname}: {exc}") from exc

    resolved_ips: list[str] = []
    for info in addrinfos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(
                f"دامنه «{hostname}» به IP خصوصی یا داخلی ({ip_str}) اشاره دارد و مسدود شد."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise DNSResolutionError(f"هیچ آدرس IP معتبری برای «{hostname}» پیدا نشد.")

    return resolved_ips
