import os
from dataclasses import dataclass, field


def load_api_key() -> bytes:
    key = os.environ.get("BACKEND_API_KEY", "").strip()
    if len(key) < 32 or not key.isascii():
        raise RuntimeError("Set BACKEND_API_KEY to at least 32 ASCII characters.")
    return key.encode("ascii")


@dataclass(frozen=True)
class ProviderSettings:
    """Optional reputation providers. A provider without a key is switched off."""

    safe_browsing_key: str = field(default="", repr=False)
    virustotal_key: str = field(default="", repr=False)
    safe_browsing_url: str = "https://safebrowsing.googleapis.com"
    virustotal_url: str = "https://www.virustotal.com"


def load_database_path() -> str:
    return os.environ.get("DATABASE_PATH", "").strip() or "data/scorer.db"


def load_providers() -> ProviderSettings:
    defaults = ProviderSettings()
    return ProviderSettings(
        safe_browsing_key=os.environ.get("SAFE_BROWSING_API_KEY", "").strip(),
        virustotal_key=os.environ.get("VIRUSTOTAL_API_KEY", "").strip(),
        safe_browsing_url=os.environ.get("SAFE_BROWSING_BASE_URL") or defaults.safe_browsing_url,
        virustotal_url=os.environ.get("VIRUSTOTAL_BASE_URL") or defaults.virustotal_url,
    )
