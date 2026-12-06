"""استخراج سریع و کاملاً آفلاین لینک‌ها از متن نامرتب، نرمال‌سازی و حذف تکراری‌ها."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit, urlunsplit

from dgs.utils import extract_url_extension, extract_url_filename, safe_filename


# کاراکترهای نامرئی جهت‌دهی و کنترل یونیکد که معمولاً در متن‌های فارسی/تلگرامی اطراف URL می‌چسبند
INVISIBLE_CHARS_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")

# علائم نگارشی فارسی و انگلیسی که معمولاً در پایان جمله به URL می‌چسبند
TRAILING_PUNCT = set(".,;:!?`'\"،؛؟۔…»«‹››”’›*")
LEADING_PUNCT = set("`'\"«‹“‘([<{")

# Markdown links: [text](url) یا [text](<url>) یا [text](url "title")
MARKDOWN_ANGLE_RE = re.compile(r"\[[^\]]*\]\(\s*<(https?://[^>\r\n]+)>\s*(?:[\"'][^\"']*[\"']\s*)?\)", re.IGNORECASE)
MARKDOWN_LINK_RE = re.compile(
    r"\[[^\]]*\]\(\s*(https?://(?:[^\s()<>]+|\([^\s()<>]*\))+)\s*(?:[\"'][^\"']*[\"']\s*)?\)",
    re.IGNORECASE,
)

# HTML attributes: href="..." / src='...'
HTML_ATTR_RE = re.compile(
    r"""(?:href|src|data-url|data-href)\s*=\s*(?:"(https?://[^"\r\n]+)"|'(https?://[^'\r\n]+)')""",
    re.IGNORECASE,
)

# Angle bracket autolinks: <https://...>
ANGLE_LINK_RE = re.compile(r"<(https?://[^<>\s]+)>", re.IGNORECASE)

# لینک‌های خام http/https و www (بدون توقف روی حروف فارسی مسیر، ولی توقف روی فاصله، کاراکترهای نامرئی و براکت‌ها)
BARE_URL_RE = re.compile(
    r"""(?<![\w@=])((?:https?://|www\.)[^\s<>\"'`«»\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]+)""",
    re.IGNORECASE,
)

JSON_ESCAPED_URL_RE = re.compile(r"https?:\\\/\\\/", re.IGNORECASE)

VALID_HOST_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9\u00a1-\uffff._-]+)$")


@dataclass
class ExtractedLink:
    original_url: str
    normalized_url: str
    domain: str
    guessed_filename: str
    guessed_extension: str
    duplicate_count: int = 1
    first_seen_order: int = 1


@dataclass
class ExtractionResult:
    raw_total: int = 0
    unique_count: int = 0
    duplicate_total: int = 0
    invalid_count: int = 0
    items: list[ExtractedLink] = field(default_factory=list)


def _trim_unbalanced_brackets(url: str) -> str:
    """
    حذف پرانتز/کروشه/آکولاد اضافی انتهای URL با حفظ جفت‌های متعادل درون URL.
    مثال:
      https://ex.com/a_(1).pdf)  -> https://ex.com/a_(1).pdf
      https://ex.com/a_(1).pdf   -> https://ex.com/a_(1).pdf
    """
    pairs = (("(", ")"), ("[", "]"), ("{", "}"))
    changed = True
    while changed and url:
        changed = False
        while url and url[-1] in TRAILING_PUNCT:
            url = url[:-1]
            changed = True
        for opener, closer in pairs:
            while url.endswith(closer) and url.count(closer) > url.count(opener):
                url = url[:-1]
                changed = True
        # حذف نقطه/ویرگول فارسی بعد از حذف پرانتز
        while url and url[-1] in TRAILING_PUNCT:
            url = url[:-1]
            changed = True
    return url


def clean_raw_url(raw: str) -> str:
    """پاک‌سازی یک کاندید URL خام (تبدیل &amp;، حذف علائم نگارشی فارسی/انگلیسی و کاراکترهای نامرئی)."""
    text = (raw or "").strip()
    if not text:
        return ""
    # تبدیل HTML entities مانند &amp; به &
    text = html.unescape(text)
    # حذف کاراکترهای نامرئی
    text = INVISIBLE_CHARS_RE.sub("", text).strip()
    # حذف کاراکترهای باز اضافی در ابتدا
    while text and text[0] in LEADING_PUNCT:
        text = text[1:]
    # تبدیل www. به https://www.
    if text.lower().startswith("www."):
        text = "https://" + text
    # تبدیل اسلش‌های escapeشده در JSON (مثل https:\/\/example.com\/a.pdf)
    if "\\/" in text:
        text = text.replace("\\/", "/")
    # حذف پرانتز/ویرگول/نقطه/گیومه اضافی از انتها با حفظ پرانتزهای متعادل
    text = _trim_unbalanced_brackets(text)
    # حذف فاصله‌های احتمالی داخل لینک (در صورت وجود در <...>)
    text = text.strip()
    return text


def normalize_url(url: str) -> tuple[str, str, str] | None:
    """
    اعتبارسنجی و نرمال‌سازی URL برای ذخیره و حذف تکرار.
    خروجی: (request_url, normalized_url, domain) یا None در صورت نامعتبر بودن.
    """
    if not url:
        return None
    if any(ch in url for ch in ("\r", "\n", "\t", "\x00")):
        return None

    try:
        parts = urlsplit(url)
    except Exception:
        return None

    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return None

    hostname = (parts.hostname or "").strip().lower().rstrip(".")
    if not hostname or not VALID_HOST_RE.match(hostname):
        return None
    # دامنه عمومی حداقل باید نقطه داشته باشد (مگر IPv6 یا localhost که بعداً SSRF مسدودش می‌کند)
    if "." not in hostname and ":" not in hostname and hostname != "localhost":
        return None

    try:
        port = parts.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    # بازسازی netloc با حفظ userinfo (در صورت وجود) در request_url و حذف پورت پیش‌فرض
    host_display = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    port_suffix = ""
    if port is not None:
        if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            port_suffix = f":{port}"

    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo += f":{parts.password}"
        userinfo += "@"

    netloc_norm = f"{host_display}{port_suffix}"
    netloc_req = f"{userinfo}{host_display}{port_suffix}"

    # حفظ دقیق کاراکترهای معتبر URL و percent-encode کردن حروف فارسی/فضای خالی
    raw_path = parts.path or ""
    encoded_path = quote(raw_path, safe="/:@!$&'()*+,;=-._~%")
    norm_path = encoded_path or "/"

    encoded_query = quote(parts.query or "", safe="=&/:@!$'()*+,;?-._~%")

    request_url = urlunsplit((scheme, netloc_req, encoded_path or "", encoded_query, ""))
    normalized_url = urlunsplit((scheme, netloc_norm, norm_path, encoded_query, ""))
    return request_url, normalized_url, hostname


def _collect_spans(text: str) -> list[tuple[int, str]]:
    """
    استخراج تمام کاندیدهای URL با حفظ ترتیب اولین مشاهده در متن.
    الگوهای ساخت‌یافته (Markdown/HTML/Angle) ابتدا برداشته و ماسک می‌شوند تا دوبار شمرده نشوند!
    """
    # پشتیبانی از JSON-escaped URLs
    working = text
    if JSON_ESCAPED_URL_RE.search(working):
        working = working.replace("\\/", "/")

    hits: list[tuple[int, str]] = []
    occupied: list[tuple[int, int]] = []

    def overlaps(start: int, end: int) -> bool:
        for os_, oe in occupied:
            if start < oe and end > os_:
                return True
        return False

    def register(pattern: re.Pattern[str], group_indices: tuple[int, ...] = (1,)) -> None:
        for match in pattern.finditer(working):
            s, e = match.span()
            if overlaps(s, e):
                continue
            value = ""
            for gi in group_indices:
                g = match.group(gi)
                if g:
                    value = g
                    break
            if value:
                hits.append((s, value))
                occupied.append((s, e))

    register(MARKDOWN_ANGLE_RE, (1,))
    register(MARKDOWN_LINK_RE, (1,))
    register(HTML_ATTR_RE, (1, 2))
    register(ANGLE_LINK_RE, (1,))
    register(BARE_URL_RE, (1,))

    hits.sort(key=lambda item: item[0])
    return hits


def extract_links_from_text(text: str) -> ExtractionResult:
    """
    استخراج سریع و آفلاین تمام لینک‌های HTTP/HTTPS از متن نامرتب.
    - لینک‌های Markdown و HTML
    - تبدیل &amp; و HTML entities
    - حذف علائم نگارشی فارسی و انگلیسی و پرانتزهای نامتعادل
    - حذف تکرار با حفظ ترتیب اولین مشاهده و گزارش دقیق تعداد تکرار هر لینک
    """
    if not text or not text.strip():
        return ExtractionResult()

    candidates = _collect_spans(text)
    result = ExtractionResult(raw_total=len(candidates))
    by_norm: dict[str, ExtractedLink] = {}
    order = 0

    for _, raw in candidates:
        cleaned = clean_raw_url(raw)
        normalized = normalize_url(cleaned)
        if normalized is None:
            result.invalid_count += 1
            continue

        req_url, norm_url, domain = normalized
        existing = by_norm.get(norm_url)
        if existing is not None:
            existing.duplicate_count += 1
            result.duplicate_total += 1
            continue

        order += 1
        raw_name = extract_url_filename(req_url)
        guessed_name = safe_filename(raw_name, fallback="") if raw_name else ""
        guessed_ext = extract_url_extension(req_url)
        item = ExtractedLink(
            original_url=req_url,
            normalized_url=norm_url,
            domain=domain,
            guessed_filename=guessed_name,
            guessed_extension=guessed_ext,
            duplicate_count=1,
            first_seen_order=order,
        )
        by_norm[norm_url] = item
        result.items.append(item)

    result.unique_count = len(result.items)
    return result
