"""توابع کمکی عمومی: ارقام فارسی، حجم خوانا، نام ایمن فایل، سانسور توکن و تشخیص MIME."""

from __future__ import annotations

import mimetypes
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

try:
    from zoneinfo import ZoneInfo
    TEHRAN_TZ = ZoneInfo("Asia/Tehran")
except Exception:
    TEHRAN_TZ = timezone.utc


DIGIT_TRANSLATION_TO_ASCII = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
DIGIT_TRANSLATION_TO_FA = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "refresh_token", "id_token", "auth_token", "api_token",
    "auth", "authorization", "key", "api_key", "apikey", "app_key", "client_secret",
    "secret", "password", "passwd", "pwd", "pass", "pin", "otp", "code",
    "sig", "signature", "hmac", "hash", "mac", "digest", "nonce",
    "session", "session_id", "sessionid", "sid", "phpsessid", "jsessionid", "cookie", "jwt",
    "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "googleaccessid", "awsaccesskeyid",
    "x-oss-signature", "x-oss-security-token", "x-cos-security-token",
    "policy", "key-pair-id", "seckey", "bearer", "private_token", "download_token",
}

SENSITIVE_KEY_SUBSTRINGS = (
    "token", "secret", "passwd", "password", "signature", "apikey", "api_key",
    "credential", "auth", "cookie", "session", "private", "bearer",
)

SIGNED_URL_HINTS = {
    "x-amz-signature", "x-amz-expires", "awsaccesskeyid", "x-amz-credential",
    "x-goog-signature", "x-goog-expires", "googleaccessid",
    "signature", "sig", "expires", "exp", "se", "sp", "sv", "token", "policy",
}

MIME_EXTENSION_MAP: dict[str, str] = {
    "application/pdf": ".pdf",
    "application/x-pdf": ".pdf",
    "application/epub+zip": ".epub",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.ms-excel": ".xls",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.ms-powerpoint": ".ppt",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/vnd.oasis.opendocument.text": ".odt",
    "application/vnd.oasis.opendocument.spreadsheet": ".ods",
    "application/vnd.oasis.opendocument.presentation": ".odp",
    "application/rtf": ".rtf",
    "text/rtf": ".rtf",
    "text/plain": ".txt",
    "text/csv": ".csv",
    "text/tab-separated-values": ".tsv",
    "text/markdown": ".md",
    "application/json": ".json",
    "application/ld+json": ".json",
    "application/x-ndjson": ".jsonl",
    "application/jsonl": ".jsonl",
    "application/xml": ".xml",
    "text/xml": ".xml",
    "application/yaml": ".yaml",
    "text/yaml": ".yaml",
    "application/zip": ".zip",
    "application/x-zip-compressed": ".zip",
    "application/x-rar-compressed": ".rar",
    "application/vnd.rar": ".rar",
    "application/x-7z-compressed": ".7z",
    "application/gzip": ".gz",
    "application/x-gzip": ".gz",
    "application/x-tar": ".tar",
    "application/x-bzip2": ".bz2",
    "application/x-xz": ".xz",
    "application/zstd": ".zst",
    "audio/mpeg": ".mp3",
    "audio/mp3": ".mp3",
    "audio/mp4": ".m4a",
    "audio/x-m4a": ".m4a",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/flac": ".flac",
    "audio/ogg": ".ogg",
    "audio/opus": ".opus",
    "audio/aac": ".aac",
    "audio/webm": ".weba",
    "video/mp4": ".mp4",
    "video/x-matroska": ".mkv",
    "video/quicktime": ".mov",
    "video/x-msvideo": ".avi",
    "video/webm": ".webm",
    "video/mpeg": ".mpeg",
    "video/3gpp": ".3gp",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/svg+xml": ".svg",
    "image/bmp": ".bmp",
    "image/tiff": ".tiff",
    "image/avif": ".avif",
    "image/x-icon": ".ico",
    "application/vnd.android.package-archive": ".apk",
    "application/x-apple-diskimage": ".dmg",
    "application/x-msdownload": ".exe",
    "application/x-iso9660-image": ".iso",
    "application/x-bittorrent": ".torrent",
    "application/x-sqlite3": ".sqlite3",
    "application/vnd.sqlite3": ".sqlite3",
    "application/parquet": ".parquet",
    "application/vnd.apache.parquet": ".parquet",
    "font/woff2": ".woff2",
    "font/woff": ".woff",
    "font/ttf": ".ttf",
    "font/otf": ".otf",
    "text/html": ".html",
    "application/xhtml+xml": ".html",
}

HTML_MIME_TYPES = {
    "text/html",
    "application/xhtml+xml",
}

GENERIC_BINARY_MIMES = {
    "application/octet-stream",
    "binary/octet-stream",
    "application/force-download",
    "application/download",
    "application/x-download",
}

COMMON_EXTENSION_CHOICES = [
    ("PDF", "pdf"),
    ("EPUB", "epub"),
    ("DOC", "doc"),
    ("DOCX", "docx"),
    ("XLS", "xls"),
    ("XLSX", "xlsx"),
    ("PPT", "ppt"),
    ("PPTX", "pptx"),
    ("TXT", "txt"),
    ("CSV", "csv"),
    ("JSON", "json"),
    ("ZIP", "zip"),
    ("RAR", "rar"),
    ("7Z", "7z"),
    ("GZ", "gz"),
    ("MP3", "mp3"),
    ("M4A", "m4a"),
    ("WAV", "wav"),
    ("FLAC", "flac"),
    ("OGG", "ogg"),
    ("OPUS", "opus"),
    ("AAC", "aac"),
    ("MP4", "mp4"),
    ("MKV", "mkv"),
    ("MOV", "mov"),
    ("AVI", "avi"),
    ("WEBM", "webm"),
    ("JPG", "jpg"),
    ("JPEG", "jpeg"),
    ("PNG", "png"),
    ("WEBP", "webp"),
    ("GIF", "gif"),
    ("همه (*)", "*"),
]

URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>'\"`)\]}]+", re.IGNORECASE)
PROXY_URI_IN_TEXT_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|socks5h?|socks4a?)://[^\s<>'\"`)\]}]+",
    re.IGNORECASE,
)
DOUBLE_EXT_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst")


def tehran_now() -> datetime:
    """زمان فعلی به وقت رسمی تهران (Asia/Tehran)."""
    return datetime.now(TEHRAN_TZ)


def tehran_time_str() -> str:
    return tehran_now().strftime("%H:%M:%S")


def tehran_datetime_str() -> str:
    return tehran_now().strftime("%Y-%m-%d %H:%M:%S")


def tehran_iso_str() -> str:
    return tehran_now().isoformat(timespec="seconds")


def ascii_digits(value: object) -> str:
    """تبدیل ارقام فارسی و عربی به ASCII."""
    return str(value if value is not None else "").translate(DIGIT_TRANSLATION_TO_ASCII)


def fa_digits(value: object) -> str:
    """تبدیل ارقام لاتین به ارقام فارسی."""
    return str(value if value is not None else "").translate(DIGIT_TRANSLATION_TO_FA)


def fa_number(value: object, decimals: int | None = None) -> str:
    """قالب‌بندی عدد با جداکننده و ارقام فارسی."""
    if decimals is not None:
        text = f"{float(value):,.{decimals}f}"
    else:
        try:
            text = f"{int(value):,}"
        except Exception:
            text = str(value)
    return fa_digits(text).replace(",", "٬").replace(".", "٫")


def parse_float_input(value: object, default: float = 0.0) -> float:
    """خواندن عدد اعشاری حتی با ارقام فارسی/عربی و ممیز فارسی."""
    if value is None or value == "":
        return default
    cleaned = ascii_digits(value).strip().replace("٬", "").replace(",", "").replace("٫", ".")
    if not cleaned:
        return default
    return float(cleaned)


def parse_int_input(value: object, default: int = 0) -> int:
    if value is None or value == "":
        return default
    cleaned = ascii_digits(value).strip().replace("٬", "").replace(",", "")
    if not cleaned:
        return default
    return int(float(cleaned))


def human_size(size: int | float | None) -> str:
    """نمایش خوانای حجم فایل با ارقام فارسی."""
    if size is None:
        return "نامشخص"
    try:
        value = float(size)
    except Exception:
        return "نامشخص"
    if value < 0:
        return "نامشخص"
    if value < 1024:
        return fa_digits(f"{int(value)} B")
    if value < 1024**2:
        return fa_digits(f"{value / 1024:.1f} KB").replace(".", "٫")
    if value < 1024**3:
        return fa_digits(f"{value / 1024**2:.1f} MB").replace(".", "٫")
    return fa_digits(f"{value / 1024**3:.2f} GB").replace(".", "٫")


def safe_folder_name(value: str | None, fallback: str = "DGS_Archive") -> str:
    """تبدیل نام پوشه به مقدار امن (بدون Path Traversal و کاراکترهای غیرمجاز)."""
    text = (value or "").strip()
    text = text.replace("..", "_")
    text = re.sub(r'[\\/:*?"<>|\x00-\x1f\x7f]', "_", text)
    text = re.sub(r"\s+", " ", text).strip(" .")
    if not text or text in {".", ".."}:
        return fallback
    return text[:100]


def safe_filename(value: str | None, fallback: str = "file", max_bytes: int = 180) -> str:
    """پاک‌سازی نام فایل با حفظ کامل حروف فارسی و جلوگیری از Path Traversal."""
    text = (value or "").strip()
    # فقط بخش آخر در صورت وجود مسیر
    text = text.replace("\\", "/").split("/")[-1]
    text = re.sub(r'[:*?"<>|\x00-\x1f\x7f]', "_", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip(" .")
    if not text or text in {".", ".."}:
        text = fallback

    # جلوگیری از طولانی‌شدن بیش از حد نام فایل‌های فارسی (در UTF-8 هر حرف فارسی 2 بایت است)
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text

    stem, suffix = split_name_extension(text)
    suffix_bytes = suffix.encode("utf-8")
    budget = max(16, max_bytes - len(suffix_bytes))
    trimmed = stem.encode("utf-8")[:budget].decode("utf-8", errors="ignore").rstrip(" ._")
    return (trimmed or "file") + suffix


def split_name_extension(filename: str) -> tuple[str, str]:
    """جداکردن نام و پسوند با پشتیبانی از پسوندهای دوتایی مثل .tar.gz."""
    lower = filename.lower()
    for dbl in DOUBLE_EXT_SUFFIXES:
        if lower.endswith(dbl) and len(filename) > len(dbl):
            return filename[: -len(dbl)], dbl
    p = Path(filename)
    ext = p.suffix.lower()
    if ext and re.fullmatch(r"\.[a-z0-9]{1,10}", ext):
        return p.stem, ext
    return filename, ""


def extract_url_filename(url: str) -> str:
    """استخراج نام احتمالی فایل از مسیر URL با پشتیبانی از نام‌های فارسی percent-encoded."""
    try:
        parts = urlsplit(url)
        raw_path = unquote(parts.path or "")
    except Exception:
        return ""
    segment = raw_path.rstrip("/").split("/")[-1].strip()
    if not segment:
        return ""
    return segment


def extract_url_extension(url: str) -> str:
    """استخراج پسوند احتمالی از مسیر URL."""
    name = extract_url_filename(url)
    if not name:
        return ""
    _, ext = split_name_extension(name)
    return ext


def parse_content_disposition_filename(header_value: str | None) -> str:
    """
    استخراج دقیق نام فایل از هدر Content-Disposition.
    پشتیبانی کامل از:
    - filename*=UTF-8''%D8%AA%D8%B3%D8%AA.pdf (RFC 5987 / 6266)
    - filename="report.pdf"
    - filename=report.pdf
    - نام‌های فایل فارسی در حالت UTF-8 یا percent-encoded
    """
    if not header_value:
        return ""
    header = header_value.strip()

    # 1) اولویت با filename* (RFC 5987)
    star_match = re.search(
        r"filename\*\s*=\s*(?:(?P<charset>[^'\"\s;]+)'(?P<lang>[^']*)'(?P<val>[^;\r\n]+)|\"(?P<qval>[^\"]+)\")",
        header,
        flags=re.IGNORECASE,
    )
    if star_match:
        charset = (star_match.group("charset") or "utf-8").strip().strip("\"'")
        raw_val = (star_match.group("val") or star_match.group("qval") or "").strip().strip("\"'")
        if raw_val:
            try:
                decoded = unquote(raw_val, encoding=charset, errors="replace")
            except LookupError:
                decoded = unquote(raw_val, encoding="utf-8", errors="replace")
            cleaned = safe_filename(decoded, fallback="")
            if cleaned:
                return cleaned

    # 2) filename="..." یا filename=...
    plain_match = re.search(
        r'(?:^|[;\s])filename\s*=\s*(?:"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|([^;\r\n]+))',
        header,
        flags=re.IGNORECASE,
    )
    if plain_match:
        raw_val = plain_match.group(1) or plain_match.group(2) or plain_match.group(3) or ""
        raw_val = raw_val.replace('\\"', '"').replace("\\\\", "\\").strip()
        if raw_val:
            # برخی سرورها UTF-8 خام را به‌صورت latin-1 در هدر HTTP می‌فرستند
            try:
                raw_bytes = raw_val.encode("latin-1")
                raw_val = raw_bytes.decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                pass
            if "%" in raw_val:
                try:
                    raw_val = unquote(raw_val, encoding="utf-8", errors="replace")
                except Exception:
                    pass
            cleaned = safe_filename(raw_val, fallback="")
            if cleaned:
                return cleaned

    return ""


def clean_mime_type(content_type: str | None) -> str:
    """استخراج MIME اصلی از هدر Content-Type بدون charset/parameters."""
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def is_html_mime(mime: str | None) -> bool:
    return clean_mime_type(mime) in HTML_MIME_TYPES


def mime_to_extension(mime: str | None) -> str:
    """تبدیل MIME به پسوند استاندارد (مانند .pdf)."""
    cleaned = clean_mime_type(mime)
    if not cleaned or cleaned in GENERIC_BINARY_MIMES:
        return ""
    if cleaned in MIME_EXTENSION_MAP:
        return MIME_EXTENSION_MAP[cleaned]
    guessed = mimetypes.guess_extension(cleaned, strict=False) or ""
    if guessed == ".jpe":
        return ".jpg"
    if guessed == ".htm":
        return ".html"
    return guessed.lower()


def sniff_magic_bytes(data: bytes | None) -> tuple[str, str]:
    """تشخیص سبک نوع فایل از بایت‌های ابتدایی پاسخ (برگرداندن (mime, ext))."""
    if not data:
        return "", ""
    head = data[:512]
    stripped = head.lstrip()

    if head.startswith(b"%PDF-"):
        return "application/pdf", ".pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", ".png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", ".jpg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif", ".gif"
    if head.startswith(b"RIFF") and len(head) >= 12:
        fourcc = head[8:12]
        if fourcc == b"WEBP":
            return "image/webp", ".webp"
        if fourcc == b"WAVE":
            return "audio/wav", ".wav"
        if fourcc == b"AVI ":
            return "video/x-msvideo", ".avi"
    if head.startswith(b"Rar!\x1a\x07"):
        return "application/vnd.rar", ".rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "application/x-7z-compressed", ".7z"
    if head.startswith(b"\x1f\x8b"):
        return "application/gzip", ".gz"
    if head.startswith(b"fLaC"):
        return "audio/flac", ".flac"
    if head.startswith(b"OggS"):
        return "audio/ogg", ".ogg"
    if head.startswith(b"ID3") or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0):
        return "audio/mpeg", ".mp3"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"M4A ", b"M4B "):
            return "audio/mp4", ".m4a"
        if brand == b"qt  ":
            return "video/quicktime", ".mov"
        return "video/mp4", ".mp4"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        if b"webm" in head.lower():
            return "video/webm", ".webm"
        return "video/x-matroska", ".mkv"
    if head.startswith(b"PK\x03\x04"):
        if b"mimetypeapplication/epub+zip" in head[:96]:
            return "application/epub+zip", ".epub"
        return "application/zip", ".zip"
    if head.startswith(b"SQLite format 3\x00"):
        return "application/x-sqlite3", ".sqlite3"

    # تشخیص پاسخ HTML
    low = stripped[:160].lower()
    if low.startswith((b"<!doctype html", b"<html", b"<head", b"<!--")) and (
        b"<html" in low or b"<!doctype html" in low or b"<head" in low or b"<body" in low or b"<title" in low
    ):
        return "text/html", ".html"

    return "", ""


def looks_like_signed_url(url: str) -> bool:
    """تشخیص تقریبی لینک‌های امضاشده (Signed / Expiring URLs)."""
    try:
        query_keys = {k.lower() for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    except Exception:
        return False
    return bool(query_keys & SIGNED_URL_HINTS)


def _is_sensitive_param(key: str) -> bool:
    low = key.strip().lower()
    if low in SENSITIVE_QUERY_KEYS:
        return True
    return any(sub in low for sub in SENSITIVE_KEY_SUBSTRINGS)


def redact_url(url: str | None) -> str:
    """
    حذف و ماسک‌کردن اطلاعات حساس داخل URL (userinfo و Query Token/Signature/Secret)
    تا هیچ کلید یا توکنی در لاگ، گزارش یا پیش‌نمایش آشکار نشود.
    """
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except Exception:
        return "[URL نامعتبر]"

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"***@{host_part}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = []
        for k, v in pairs:
            if _is_sensitive_param(k):
                redacted_pairs.append((k, "REDACTED"))
            elif len(v) > 80 and re.fullmatch(r"[A-Za-z0-9._~+/=-]+", v):
                # مقادیر بسیار طولانی شبیه توکن/JWT
                redacted_pairs.append((k, f"{v[:6]}...REDACTED"))
            else:
                redacted_pairs.append((k, v))
        query = urlencode(redacted_pairs, doseq=True)

    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def redact_proxy_uri(uri: str | None) -> str:
    """سانسور کامل UUID، نام کاربری، رمز عبور و پارامترهای حساس در URIهای پروکسی (VLESS/SOCKS/HTTP)."""
    if not uri:
        return ""
    raw = str(uri).strip()
    low = raw.lower()
    if low.startswith(("vmess://", "ss://")):
        scheme = raw.split("://", 1)[0].lower()
        return f"{scheme}://REDACTED"
    try:
        parts = urlsplit(raw)
    except Exception:
        return "[PROXY_REDACTED]"
    scheme = (parts.scheme or "").lower()
    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"REDACTED@{host_part}"
    query = parts.query
    if query:
        sensitive_proxy_keys = {"pbk", "sid", "spx", "password", "pass", "pwd", "id", "uuid", "token", "secret", "auth"}
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "REDACTED") if (k.strip().lower() in sensitive_proxy_keys or _is_sensitive_param(k)) else (k, v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs, doseq=True)
    return urlunsplit((scheme, netloc, parts.path, query, ""))


def redact_text_secrets(text: str | None) -> str:
    """سانسور خودکار تمام URLهای دارای توکن و URIهای پروکسی/VLESS در متن لاگ یا پیام خطا."""
    if not text:
        return ""
    step1 = URL_IN_TEXT_RE.sub(lambda m: redact_url(m.group(0)), str(text))
    return PROXY_URI_IN_TEXT_RE.sub(lambda m: redact_proxy_uri(m.group(0)), step1)


def normalize_extension_list(
    selected_extensions: Iterable[str] | None,
    custom_extensions: str | None = "",
) -> set[str]:
    """نرمال‌سازی پسوندهای انتخابی و سفارشی به شکل {'.pdf', '.epub'} یا {'*'}."""
    normalized: set[str] = set()
    for item in selected_extensions or []:
        token = str(item or "").strip().lower()
        if token == "*":
            normalized.add("*")
        elif token:
            normalized.add(token if token.startswith(".") else f".{token}")

    for item in re.split(r"[,;\s،؛]+", str(custom_extensions or "")):
        token = item.strip().lower()
        if not token:
            continue
        if token == "*":
            normalized.add("*")
            continue
        token = re.sub(r"[^a-z0-9_+.-]", "", token).lstrip(".")
        if token:
            normalized.add(f".{token}")
    return normalized
