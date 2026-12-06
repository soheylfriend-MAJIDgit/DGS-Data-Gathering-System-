"""تنظیمات محیط اجرا و مسیرهای ذخیره‌سازی (سازگار با Google Colab و اجرای محلی)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STORAGE_SUBFOLDER = "4-DGS(Data-Gathering-System)"


def _get_default_subfolder() -> str:
    raw = os.environ.get("DGS_DRIVE_SUBFOLDER")
    if raw is None:
        return DEFAULT_STORAGE_SUBFOLDER
    cleaned = raw.strip().strip("/\\")
    if not cleaned:
        return ""
    if ".." in Path(cleaned).parts:
        raise ValueError("مقدار DGS_DRIVE_SUBFOLDER نمی‌تواند شامل '..' باشد.")
    return cleaned


def strip_storage_root_prefix(folder_name: str | None, storage_root: Path) -> str:
    """اگر کاربر سهواً نام پوشه والد (مثل 4-DGS(Data-Gathering-System)/Link_Archive) را وارد کرد، پیشوند تکراری را برمی‌دارد."""
    text = (folder_name or "").strip().replace("\\", "/").strip("/")
    if not text:
        return ""
    root_name = storage_root.name
    candidates = [
        f"/content/drive/MyDrive/{root_name}/".strip("/"),
        f"MyDrive/{root_name}/",
        f"{root_name}/",
        f"{DEFAULT_STORAGE_SUBFOLDER}/",
    ]
    for pref in candidates:
        if text.lower().startswith(pref.lower()):
            rest = text[len(pref):].strip("/")
            if rest:
                return rest
    if text.lower() in {root_name.lower(), DEFAULT_STORAGE_SUBFOLDER.lower()}:
        return ""
    return text


def is_colab_environment() -> bool:
    """بررسی اجرای برنامه داخل Google Colab."""
    if os.environ.get("COLAB_RELEASE_TAG") or os.environ.get("COLAB_GPU"):
        return True
    try:
        import google.colab  # type: ignore  # noqa: F401
        return True
    except Exception:
        return False


@dataclass(frozen=True)
class StorageConfig:
    in_colab: bool
    drive_mounted: bool
    storage_root: Path        # پوشه اصلی دائمی (MyDrive/4-DGS(Data-Gathering-System) در Colab یا ./data/4-DGS(Data-Gathering-System) در محلی)
    local_work_root: Path     # دیسک سریع محلی برای SQLite (جلوگیری از قفل شدن روی Drive)
    private_root: Path        # پوشه مخفی نگهداری نسخه پشتیبان نشست تلگرام
    session_local_base: Path  # مسیر پایه فایل نشست Telethon روی دیسک محلی
    session_drive_file: Path  # نسخه دائمی نشست Telethon در Drive/storage

    @property
    def storage_label(self) -> str:
        if self.drive_mounted:
            return "Google Drive متصل"
        if self.in_colab:
            return "حافظه موقت Colab"
        return "فضای ذخیره‌سازی محلی"

    @property
    def session_local_file(self) -> Path:
        return Path(f"{self.session_local_base}.session")

    def restore_telegram_session(self) -> bool:
        """بازیابی نشست ذخیره‌شده تلگرام از Drive به دیسک محلی."""
        if self.session_drive_file.exists() and not self.session_local_file.exists():
            self.session_local_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.session_drive_file, self.session_local_file)
            return True
        return False

    def sync_telegram_session(self) -> None:
        """همگام‌سازی اتمیک نشست Telethon به مسیر دائمی."""
        if not self.session_local_file.exists():
            return
        self.private_root.mkdir(parents=True, exist_ok=True)
        temp_file = self.session_drive_file.with_suffix(".session.tmp")
        shutil.copy2(self.session_local_file, temp_file)
        os.replace(temp_file, self.session_drive_file)


def init_storage_config(auto_mount_drive: bool = True) -> StorageConfig:
    """آماده‌سازی مسیرهای ذخیره‌سازی با پوشه پیش‌فرض 4-DGS(Data-Gathering-System) در Google Drive / محلی."""
    custom_root = os.environ.get("DGS_STORAGE_ROOT", "").strip()
    custom_work = os.environ.get("DGS_WORK_ROOT", "").strip()
    subfolder = _get_default_subfolder()

    in_colab = is_colab_environment()
    drive_mounted = False
    legacy_drive_session: Path | None = None

    if custom_root:
        storage_root = Path(custom_root).expanduser().resolve()
        local_work_root = (
            Path(custom_work).expanduser().resolve()
            if custom_work
            else (storage_root / ".dgs_work")
        )
    elif in_colab:
        drive_mount = Path("/content/drive")
        drive_root = drive_mount / "MyDrive"
        if auto_mount_drive and not drive_root.exists():
            try:
                from google.colab import drive  # type: ignore
                drive.mount(str(drive_mount))
            except Exception as exc:
                print(f"[DGS] هشدار: اتصال خودکار Google Drive انجام نشد ({exc}). از حافظه محلی Colab استفاده می‌شود.")
        if drive_root.exists():
            drive_mounted = True
            storage_root = (drive_root / subfolder) if subfolder else drive_root
            if subfolder:
                legacy_drive_session = drive_root / ".telegram_cloud_archiver" / "telegram_session.session"
        else:
            base_colab = Path("/content/dgs_data")
            storage_root = (base_colab / subfolder) if subfolder else base_colab
        local_work_root = (
            Path(custom_work).expanduser().resolve()
            if custom_work
            else ((Path("/content/dgs_work") / subfolder) if subfolder else Path("/content/dgs_work"))
        )
    else:
        base_local = REPO_ROOT / "data"
        storage_root = (base_local / subfolder) if subfolder else base_local
        local_work_root = (
            Path(custom_work).expanduser().resolve()
            if custom_work
            else (REPO_ROOT / "work")
        )

    storage_root.mkdir(parents=True, exist_ok=True)
    local_work_root.mkdir(parents=True, exist_ok=True)

    # حفظ مسیر سازگار با نسخه 1.5 برای بازیابی خودکار نشست‌های قبلی کاربر
    private_root = storage_root / ".telegram_cloud_archiver"
    private_root.mkdir(parents=True, exist_ok=True)

    session_local_base = (
        Path("/content/telegram_cloud_archiver_session")
        if in_colab and not custom_work
        else (local_work_root / "telegram_cloud_archiver_session")
    )
    session_drive_file = private_root / "telegram_session.session"

    # مهاجرت خودکار نشست قبلی تلگرام اگر هنوز در ریشه MyDrive قرار داشت
    if legacy_drive_session and legacy_drive_session.exists() and not session_drive_file.exists():
        try:
            tmp_sess = session_drive_file.with_suffix(".session.tmp")
            shutil.copy2(legacy_drive_session, tmp_sess)
            os.replace(tmp_sess, session_drive_file)
        except OSError:
            pass

    cfg = StorageConfig(
        in_colab=in_colab,
        drive_mounted=drive_mounted,
        storage_root=storage_root,
        local_work_root=local_work_root,
        private_root=private_root,
        session_local_base=session_local_base,
        session_drive_file=session_drive_file,
    )
    cfg.restore_telegram_session()
    # اگر نشست تلگرام از اجرای قبلی در همین نشست Colab روی دیسک محلی موجود بود، داخل 4-DGS ذخیره شود
    if (
        cfg.session_local_file.exists()
        and cfg.session_local_file.stat().st_size > 0
        and not cfg.session_drive_file.exists()
    ):
        try:
            cfg.sync_telegram_session()
        except OSError:
            pass
    return cfg
