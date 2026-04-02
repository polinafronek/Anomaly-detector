from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from api.config import MODELS_DIR
from api.inference import load_model


@lru_cache(maxsize=16)
def get_cached_model(model_filename: str):
    path = MODELS_DIR / model_filename
    if not path.is_file():
        return None
    return load_model(path)


def clear_model_cache() -> None:
    get_cached_model.cache_clear()
