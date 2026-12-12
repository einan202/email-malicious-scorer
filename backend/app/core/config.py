import os


def load_api_key() -> bytes:
    key = os.environ.get("BACKEND_API_KEY", "").strip()
    if len(key) < 32 or not key.isascii():
        raise RuntimeError("Set BACKEND_API_KEY to at least 32 ASCII characters.")
    return key.encode("ascii")
