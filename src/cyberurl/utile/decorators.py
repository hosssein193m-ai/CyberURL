"""Decorators for utility functions."""

import time
from functools import wraps


def retry_on_failure(max_retries: int = 3, backoff: float = 1.0,
                     exceptions: tuple = (Exception,)):
    """Decorator for automatic retry on failure."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_retries:
                        raise
                    wait_time = backoff * (2 ** attempt)
                    print(f"⚠️ Attempt {attempt+1} failed, waiting {wait_time}s...")
                    time.sleep(wait_time)
            return None
        return wrapper
    return decorator