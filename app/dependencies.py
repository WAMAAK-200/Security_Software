from functools import lru_cache
from config import Settings, get_settings

__all__ = ["get_settings", "Settings"]

@lru_cache()
def get_config():
    return get_settings