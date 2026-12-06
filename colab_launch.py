# -*- coding: utf-8 -*-
"""
راه‌انداز سریع DGS در Google Colab.

روش استفاده در یک سلول Google Colab:
    !rm -rf /content/DGS-Data-Gathering-System-
    !git clone -b arena/565174fd-dgs-data-gathering-system https://github.com/soheylfriend-MAJIDgit/DGS-Data-Gathering-System-.git /content/DGS-Data-Gathering-System-
    %run /content/DGS-Data-Gathering-System-/colab_launch.py
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import subprocess
import sys
from pathlib import Path


REPO_DIR = Path(__file__).resolve().parent
REQ_FILE = REPO_DIR / "requirements.txt"

if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))


def ensure_dependencies() -> None:
    needed = False
    for mod in ("fastapi", "uvicorn", "httpx", "socksio", "gradio", "telethon", "multipart"):
        if importlib.util.find_spec(mod) is None:
            needed = True
            break

    if not needed:
        try:
            ver = importlib.metadata.version("gradio")
            major = int(str(ver).split(".")[0])
            if major != 5:
                needed = True
        except Exception:
            needed = True

    if needed:
        print("[DGS] در حال نصب وابستگی‌ها (فقط چند ثانیه) ...", flush=True)
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-q", "-r", str(REQ_FILE)],
            check=True,
        )
        importlib.invalidate_caches()
        print("[DGS] وابستگی‌ها با موفقیت نصب شدند.", flush=True)


def _purge_cached_project_modules() -> None:
    """
    در Google Colab وقتی کاربر بدون Restart Runtime دستور %run colab_launch.py را
    پس از git clone جدید اجرا می‌کند، IPython ماژول‌های قبلی app و dgs.* را در
    sys.modules کش نگه می‌دارد. پاک‌سازی آن‌ها تضمین می‌کند همیشه کد تازه اجرا شود.
    """
    repo_str = str(REPO_DIR.resolve())
    sys.path[:] = [p for p in sys.path if p != repo_str]
    sys.path.insert(0, repo_str)

    stale = [
        name
        for name in list(sys.modules.keys())
        if name == "app" or name == "dgs" or name.startswith("dgs.")
    ]
    for name in stale:
        sys.modules.pop(name, None)
    importlib.invalidate_caches()
    if stale:
        print(f"[DGS] بازخوانی {len(stale)} ماژول تازه از مخزن (بدون نیاز به Restart Runtime).", flush=True)


def run() -> None:
    ensure_dependencies()
    _purge_cached_project_modules()
    from app import launch_server

    launch_server(
        host="0.0.0.0",
        port=7860,
        share=True,
        auto_port=True,
        auto_mount_drive=True,
        mount_gradio=True,
    )


if __name__ == "__main__":
    run()
