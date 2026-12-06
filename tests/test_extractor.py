"""تست‌های استخراج آفلاین لینک از متن نامرتب و حذف تکراری‌ها."""

from __future__ import annotations

from dgs.extractor import extract_links_from_text


def test_deduplication_and_counts():
    text = """
    https://example.com/files/book.pdf
    https://EXAMPLE.COM:443/files/book.pdf
    https://example.com/files/book.pdf#page=5
    https://example.com/files/other.zip
    """
    res = extract_links_from_text(text)
    assert res.raw_total == 4
    assert res.unique_count == 2
    assert res.duplicate_total == 2
    assert res.items[0].normalized_url == "https://example.com/files/book.pdf"
    assert res.items[0].duplicate_count == 3
    assert res.items[0].first_seen_order == 1
    assert res.items[1].duplicate_count == 1
    assert res.items[1].first_seen_order == 2


def test_markdown_link_to_pdf_and_balanced_parens():
    text = (
        'اینجا [گزارش سالانه](https://cdn.example.org/docs/report_(2025).pdf "title") '
        "و همچنین (https://en.wikipedia.org/wiki/Python_(programming_language))، بررسی شود؟"
    )
    res = extract_links_from_text(text)
    urls = [item.original_url for item in res.items]
    assert urls == [
        "https://cdn.example.org/docs/report_(2025).pdf",
        "https://en.wikipedia.org/wiki/Python_(programming_language)",
    ]
    assert res.items[0].guessed_extension == ".pdf"


def test_html_entities_and_persian_punctuation():
    text = """
    <a href="https://files.example.com/dl?a=1&amp;b=2&amp;fmt=pdf">دانلود</a>
    «https://files.example.com/sample.epub»؛
    لینک با ویرگول فارسی: (https://files.example.com/data.csv)،
    لینک با علامت سؤال فارسی: https://files.example.com/notes.txt؟
    \u200fhttps://files.example.com/clean.png\u200c
    """
    res = extract_links_from_text(text)
    urls = [item.original_url for item in res.items]
    assert "https://files.example.com/dl?a=1&b=2&fmt=pdf" in urls
    assert "https://files.example.com/sample.epub" in urls
    assert "https://files.example.com/data.csv" in urls
    assert "https://files.example.com/notes.txt" in urls
    assert "https://files.example.com/clean.png" in urls
    assert len(urls) == 5


def test_json_escaped_and_non_http_ignored():
    text = r"""
    {"url": "https:\/\/cdn.example.com\/archive\/file.pdf", "bad": "javascript:alert(1)", "mail": "mailto:a@b.com"}
    ftp://old.example.com/file.zip
    www.example.com/guide.pdf.
    """
    res = extract_links_from_text(text)
    urls = [item.original_url for item in res.items]
    assert "https://cdn.example.com/archive/file.pdf" in urls
    assert "https://www.example.com/guide.pdf" in urls
    assert len(urls) == 2


def test_persian_filename_in_url():
    text = "دانلود مستقیم: https://example.com/فایل/کتاب-فارسی.pdf، با تشکر."
    res = extract_links_from_text(text)
    assert res.unique_count == 1
    assert res.items[0].guessed_filename == "کتاب-فارسی.pdf"
    assert res.items[0].guessed_extension == ".pdf"
