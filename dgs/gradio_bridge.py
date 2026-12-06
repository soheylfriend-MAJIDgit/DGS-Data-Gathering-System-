"""پل سازگاری با Gradio: اپلیکیشن همراه در /gradio و راه‌انداز ایمن تونل عمومی gradio.live."""

from __future__ import annotations

import inspect
import secrets
from typing import Any
from urllib.parse import urlparse, urlunparse


def build_gradio_companion(get_status_fn: Any) -> Any | None:
    """ساخت رابط همراه سبک Gradio برای مسیر /gradio."""
    try:
        import gradio as gr
    except Exception:
        return None

    css = """
    :root { color-scheme: dark; }
    body, .gradio-container {
      background: #161511 !important;
      color: #eceade !important;
      direction: rtl !important;
      text-align: right !important;
      font-family: Vazirmatn, Tahoma, sans-serif !important;
      max-width: 780px !important;
      margin: 0 auto !important;
      padding: 28px 18px !important;
    }
    .dgs-card {
      background: #1e1d17;
      border: 1px solid #34322a;
      border-inline-start: 4px solid #3ab5a5;
      border-radius: 16px;
      padding: 20px;
      margin-bottom: 16px;
    }
    .dgs-open-btn {
      display: inline-block;
      margin-top: 12px;
      background: #3ab5a5;
      color: #ffffff !important;
      text-decoration: none;
      padding: 10px 20px;
      border-radius: 10px;
      font-weight: 800;
    }
    footer { display: none !important; }
    """

    def render_summary() -> str:
        info = get_status_fn()
        tg = info.get("telegram", {})
        lk = info.get("links", {})
        return (
            f"### وضعیت زنده سرویس DGS\n"
            f"- **محل ذخیره:** `{info.get('storage_root', '')}` ({info.get('storage_label', '')})\n"
            f"- **آرشیو تلگرام:** {tg.get('status', 'آماده')}\n"
            f"- **استخراج لینک:** {lk.get('status', 'آماده')} "
            f"(یکتا: {lk.get('summary', {}).get('total_unique_fa', '۰')} · "
            f"انتخاب‌شده: {lk.get('summary', {}).get('selected_fa', '۰')})"
        )

    with gr.Blocks(title="DGS — Gradio Companion", css=css, theme=gr.themes.Base()) as demo:
        gr.HTML(
            """
            <div class="dgs-card">
              <h2 style="margin:0 0 6px;">DGS — سیستم جمع‌آوری داده</h2>
              <p style="margin:0;color:#a39e8d;">
                رابط کامل وب‌اپلیکیشن روی ریشه همین آدرس (<code>/</code>) فعال است و مستقیم از طریق تونل Gradio سرو می‌شود.
              </p>
              <a class="dgs-open-btn" href="/">بازکردن رابط اصلی DGS ↗</a>
            </div>
            """
        )
        status_md = gr.Markdown(render_summary())
        refresh_btn = gr.Button("به‌روزرسانی وضعیت", variant="primary")
        refresh_btn.click(fn=render_summary, inputs=[], outputs=[status_md])

    return demo


def mount_gradio_if_available(fastapi_app: Any, get_status_fn: Any, path: str = "/gradio") -> bool:
    """اتصال امن Gradio به اپلیکیشن FastAPI روی مسیر /gradio."""
    try:
        import gradio as gr
        demo = build_gradio_companion(get_status_fn)
        if demo is None:
            return False
        gr.mount_gradio_app(fastapi_app, demo, path=path)
        return True
    except Exception as exc:
        print(f"[DGS] هشدار: اتصال مسیر همراه {path} انجام نشد ({exc}). رابط اصلی / بدون مشکل فعال است.")
        return False


def open_gradio_share_tunnel(local_port: int, local_host: str = "127.0.0.1") -> str:
    """
    بازکردن تونل عمومی رسمی Gradio (*.gradio.live) مستقیم به پورت سرور FastAPI/Gradio.
    با بررسی امضای تابع setup_tunnel، با نسخه‌های مختلف Gradio 5/6 سازگار می‌ماند.
    """
    from gradio import networking  # type: ignore

    token = secrets.token_urlsafe(32)
    fn = networking.setup_tunnel
    sig = inspect.signature(fn)
    params = list(sig.parameters.keys())

    kwargs: dict[str, Any] = {}
    if "local_host" in params:
        kwargs["local_host"] = local_host
    if "local_port" in params:
        kwargs["local_port"] = int(local_port)
    if "share_token" in params:
        kwargs["share_token"] = token
    if "share_server_address" in params:
        kwargs["share_server_address"] = None
    if "share_server_tls_certificate" in params:
        kwargs["share_server_tls_certificate"] = None

    raw_url = str(fn(**kwargs)).strip()
    if not raw_url:
        raise RuntimeError("تونل Gradio آدرس عمومی برنگرداند.")

    parsed = urlparse(raw_url)
    if parsed.scheme != "https" and (parsed.netloc.endswith(".gradio.live") or parsed.scheme == "http"):
        return urlunparse(("https",) + parsed[1:])
    return raw_url


def get_colab_proxy_url(port: int) -> str | None:
    """دریافت لینک پروکسی داخلی Google Colab (به‌عنوان لینک پشتیبان)."""
    try:
        from google.colab import output as colab_output  # type: ignore
        url = colab_output.eval_js(f"google.colab.kernel.proxyPort({int(port)})")
        return str(url).strip() if url else None
    except Exception:
        return None
