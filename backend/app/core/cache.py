import functools
import time
from typing import Any, Callable, Dict, Tuple

_CACHE_STORE: Dict[str, Tuple[float, Any]] = {}


def ttl_cache(ttl_seconds: int = 3600):
    def decorator(func: Callable):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            cache_key = f"{func.__module__}.{func.__name__}:{args}:{sorted(kwargs.items())}"
            now = time.monotonic()

            if cache_key in _CACHE_STORE:
                expires_at, cached_value = _CACHE_STORE[cache_key]
                if now < expires_at:
                    return cached_value
                del _CACHE_STORE[cache_key]

            result = await func(*args, **kwargs)
            _CACHE_STORE[cache_key] = (now + ttl_seconds, result)
            return result

        return wrapper

    return decorator


def clear_cache() -> None:
    _CACHE_STORE.clear()